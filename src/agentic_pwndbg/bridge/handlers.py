"""RPC method handlers executed on GDB's main thread inside the in-process bridge."""

from __future__ import annotations

import os
import re
import shlex
import threading
import traceback
from typing import Any

import gdb

from agentic_pwndbg import protocol
from agentic_pwndbg.bridge import gdb_fallback as fb
from agentic_pwndbg.bridge import pwndbg_adapter as pwn
from agentic_pwndbg.bridge.addr import format_offset, resolve_address
from agentic_pwndbg.bridge.delta import RegisterDeltaTracker


class AsyncWaitToken:
    """Returned by a main-thread handler when GDB executes asynchronously.

    The RPC background thread waits on `state.stop_event`, then schedules
    `finalize_fn()` on GDB's main thread to build the final response.
    """

    def __init__(self, finalize_fn: Any) -> None:
        self.finalize_fn = finalize_fn


class BridgeState:
    """Mutable state scoped to a single GDB process."""

    def __init__(self) -> None:
        self.delta = RegisterDeltaTracker()
        self.last_stop_event: dict[str, Any] = {"stop_reason": "unknown"}
        self.stop_event = threading.Event()
        self.exited: bool = False
        self.exit_code: int | None = None
        self.session_mode: str = "launch"
        self.target_binary: str | None = None
        self.symbol_files_loaded: set[str] = set()
        self.exec_detected: bool = False
        self.shutdown_requested: bool = False
        self._install_event_hooks()

    def _install_event_hooks(self) -> None:
        gdb.events.stop.connect(self._on_stop)
        gdb.events.exited.connect(self._on_exited)
        try:
            gdb.events.new_objfile.connect(self._on_new_objfile)
        except Exception:
            pass

    def _on_new_objfile(self, event: Any) -> None:
        try:
            obj = getattr(event, "new_objfile", None)
            fname = getattr(obj, "filename", None) if obj else None
            if fname and fname in ("/bin/sh", "/usr/bin/dash", "/bin/bash", "/usr/bin/bash"):
                self.exec_detected = True
                self.delta.reset()
        except Exception:
            pass

    def _on_stop(self, event: Any) -> None:
        self.exited = False
        info: dict[str, Any] = {"stop_reason": "stopped"}
        if isinstance(event, gdb.BreakpointEvent):
            bp_ids = [bp.number for bp in getattr(event, "breakpoints", []) if bp is not None]
            info = {"stop_reason": "breakpoint", "bp_ids": bp_ids}
        elif isinstance(event, gdb.SignalEvent):
            sig = getattr(event, "stop_signal", "UNKNOWN")
            info = {"stop_reason": "signal", "signal": sig}
        else:
            info = {"stop_reason": "step_or_stop"}
        if self.exec_detected:
            info["exec_transition"] = True
            self.exec_detected = False
        self.last_stop_event = info
        self.stop_event.set()

    def _on_exited(self, event: Any) -> None:
        self.exited = True
        code = getattr(event, "exit_code", None)
        self.exit_code = int(code) if code is not None else None
        self.last_stop_event = {"stop_reason": "exited", "exit_code": self.exit_code}
        self.stop_event.set()


def _gdb_eval_int(expr: str) -> int:
    val = gdb.parse_and_eval(expr)
    try:
        return int(val.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
    except Exception:
        return int(val)


def _format_gdb_value(val: gdb.Value, max_depth: int = 2, max_elements: int = 16, depth: int = 0) -> Any:
    """Safely serialize a `gdb.Value` into JSON-friendly Python objects with depth/size caps."""
    try:
        t = val.type.strip_typedefs()
    except Exception:
        return str(val)

    code = t.code
    if code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_BOOL, gdb.TYPE_CODE_ENUM):
        try:
            if code == gdb.TYPE_CODE_BOOL:
                return bool(val)
            if code == gdb.TYPE_CODE_ENUM:
                return f"{val} ({int(val)})"
            return int(val)
        except Exception:
            return str(val)
    if code == gdb.TYPE_CODE_FLT:
        try:
            return float(val)
        except Exception:
            return str(val)
    if code == gdb.TYPE_CODE_PTR:
        try:
            addr = int(val.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
            out: dict[str, Any] = {"ptr": hex(addr)}
            target_t = t.target().strip_typedefs()
            if addr != 0 and target_t.code == gdb.TYPE_CODE_INT and target_t.sizeof == 1:
                try:
                    out["str"] = val.string(length=128, errors="replace").split("\x00", 1)[0]
                except Exception:
                    pass
            elif addr != 0 and pwn.HAS_PWNDBG:
                ch = pwn.format_chain(addr, limit=3)
                if ch:
                    out["chain"] = ch
            return out
        except Exception:
            return str(val)
    if code == gdb.TYPE_CODE_ARRAY:
        # Check for char array (C string)
        try:
            elem_t = t.target().strip_typedefs()
            low, high = t.range()
            length = max(0, high - low + 1)
            if elem_t.code == gdb.TYPE_CODE_INT and elem_t.sizeof == 1:
                try:
                    return val.string(length=min(length, 256), errors="replace").split("\x00", 1)[0]
                except Exception:
                    pass
            if depth >= max_depth:
                return {"array_len": length, "truncated": True}
            items = [
                _format_gdb_value(val[i], max_depth=max_depth, max_elements=max_elements, depth=depth + 1)
                for i in range(low, min(high + 1, low + max_elements))
            ]
            if length > max_elements:
                return {"items": items, "total_len": length, "truncated": True}
            return items
        except Exception:
            return str(val)
    if code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        if depth >= max_depth:
            return {"type": str(t), "truncated": True}
        fields_out: dict[str, Any] = {}
        try:
            for idx, field in enumerate(t.fields()):
                if idx >= max_elements:
                    fields_out["__truncated__"] = True
                    break
                fname = field.name or f"field_{idx}"
                try:
                    fields_out[fname] = _format_gdb_value(
                        val[field], max_depth=max_depth, max_elements=max_elements, depth=depth + 1
                    )
                except Exception as exc:
                    fields_out[fname] = f"<error: {exc}>"
        except Exception:
            return str(val)
        return fields_out

    return str(val)


class BridgeDispatcher:
    """Dispatches protocol methods against GDB and pwndbg."""

    def __init__(self, state: BridgeState) -> None:
        self.state = state
        self._methods = {
            protocol.METHOD_PING: self.handle_ping,
            protocol.METHOD_INIT_TARGET: self.handle_init_target,
            protocol.METHOD_RUN: self.handle_run,
            protocol.METHOD_RESTART: self.handle_restart,
            protocol.METHOD_BREAKPOINTS: self.handle_breakpoints,
            protocol.METHOD_TRACE: self.handle_trace,
            protocol.METHOD_CHECKPOINT: self.handle_checkpoint,
            protocol.METHOD_INSPECT_CONTEXT: self.handle_inspect_context,
            protocol.METHOD_INSPECT_MEMORY: self.handle_inspect_memory,
            protocol.METHOD_INSPECT_LAYOUT: self.handle_inspect_layout,
            protocol.METHOD_INSPECT_HEAP: self.handle_inspect_heap,
            protocol.METHOD_EVAL_BATCH: self.handle_eval_batch,
            protocol.METHOD_EXEC_RAW: self.handle_exec_raw,
            protocol.METHOD_GET_INFERIOR_PID: self.handle_get_inferior_pid,
            protocol.METHOD_SHUTDOWN: self.handle_shutdown,
        }

    def dispatch(self, req: protocol.RpcRequest) -> protocol.RpcResponse | AsyncWaitToken:
        handler = self._methods.get(req.method)
        if handler is None:
            return protocol.RpcResponse.failure(
                req.id, protocol.ERR_UNKNOWN_METHOD, f"Unknown RPC method: {req.method}"
            )
        try:
            result = handler(req.params)
            if isinstance(result, AsyncWaitToken):
                return result
            return protocol.RpcResponse.success(req.id, result)
        except gdb.error as exc:
            return protocol.RpcResponse.failure(req.id, protocol.ERR_GDB_ERROR, str(exc))
        except Exception as exc:
            return protocol.RpcResponse.failure(
                req.id,
                protocol.ERR_INTERNAL,
                str(exc),
                details={"traceback": traceback.format_exc(limit=5)},
            )

    def handle_ping(self, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "pong": True,
            "pwndbg_loaded": pwn.HAS_PWNDBG,
            "pwndbg_version": getattr(pwn.pwndbg, "__version__", None) if pwn.HAS_PWNDBG else None,
            "pid": fb.get_inferior_pid(),
        }

    def handle_get_inferior_pid(self, params: dict[str, Any]) -> dict[str, Any]:
        return {"pid": fb.get_inferior_pid()}

    def handle_shutdown(self, params: dict[str, Any]) -> dict[str, Any]:
        self.state.shutdown_requested = True
        try:
            if fb.is_process_alive():
                if self.state.session_mode in ("attach", "remote", "rr_replay"):
                    gdb.execute("detach", to_string=True)
                else:
                    gdb.execute("kill", to_string=True)
        except Exception:
            pass
        return {"ok": True}

    def handle_init_target(self, params: dict[str, Any]) -> dict[str, Any]:
        mode = str(params.get("mode") or "launch")
        binary = params.get("binary")
        target_binary = params.get("target_binary")
        symbol_files = params.get("symbol_files") or []
        args = params.get("args") or []
        env = params.get("env") or {}
        cwd = params.get("cwd")
        pid = params.get("pid")
        core = params.get("core")
        remote = params.get("remote")
        inferior_tty = params.get("inferior_tty")
        follow_fork = params.get("follow_fork_mode")
        detach_on_fork = params.get("detach_on_fork")
        ignore_signals = params.get("ignore_signals")

        pwn.disable_pwndbg_noise()
        self.state.delta.reset()
        self.state.session_mode = mode
        self.state.target_binary = os.path.realpath(str(target_binary)) if target_binary else None
        self.state.symbol_files_loaded.clear()
        self.state.exec_detected = False

        if cwd:
            cwd_str = str(cwd)
            os.chdir(cwd_str)
            gdb_cwd = cwd_str.replace("\\", "\\\\").replace(" ", "\\ ")
            gdb.execute(f"set cwd {gdb_cwd}", to_string=True)

        if inferior_tty:
            gdb_tty = str(inferior_tty).replace("\\", "\\\\").replace(" ", "\\ ")
            gdb.execute(f"set inferior-tty {gdb_tty}", to_string=True)

        if follow_fork in ("parent", "child"):
            gdb.execute(f"set follow-fork-mode {follow_fork}", to_string=True)
        if detach_on_fork is not None:
            gdb.execute(f"set detach-on-fork {'on' if detach_on_fork else 'off'}", to_string=True)
        if ignore_signals:
            for sig in ignore_signals:
                if re.fullmatch(r"[A-Za-z0-9_]+", str(sig)):
                    gdb.execute(f"handle {sig} nostop noprint pass", to_string=True)

        if binary:
            gdb_bin = str(binary).replace("\\", "\\\\").replace(" ", "\\ ")
            gdb.execute(f"file {gdb_bin}", to_string=True)

        if isinstance(env, dict):
            for k, v in env.items():
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(k)):
                    gdb.execute(f"set environment {k} = {v}", to_string=True)

        if args:
            arg_str = " ".join(shlex.quote(str(a)) for a in args)
            gdb.execute(f"set args {arg_str}", to_string=True)

        if mode == "attach":
            if pid is None:
                raise ValueError("'pid' is required for mode='attach'")
            gdb.execute(f"attach {int(pid)}", to_string=True)
        elif mode == "core":
            if not core:
                raise ValueError("'core' path is required for mode='core'")
            gdb_core = str(core).replace("\\", "\\\\").replace(" ", "\\ ")
            gdb.execute(f"core-file {gdb_core}", to_string=True)
        elif mode == "remote":
            if not remote:
                raise ValueError("'remote' target (host:port) is required for mode='remote'")
            gdb.execute(f"target remote {remote}", to_string=True)
        elif mode == "rr_replay":
            if not remote:
                raise ValueError("'remote' address is required for mode='rr_replay'")
            gdb.execute(f"target extended-remote {remote}", to_string=True)
        elif mode != "launch":
            raise ValueError(f"Unsupported init mode: {mode!r}")

        for sf in symbol_files:
            try:
                gdb_sf = str(sf).replace("\\", "\\\\").replace(" ", "\\ ")
                gdb.execute(f"add-symbol-file {gdb_sf}", to_string=True)
                self.state.symbol_files_loaded.add(os.path.realpath(str(sf)))
            except Exception:
                pass

        profile = pwn.get_binary_profile()
        return {
            "mode": mode,
            "profile": profile,
            "inferior_pid": fb.get_inferior_pid(),
        }

    def _maybe_load_target_symbols(self, mappings: list[dict[str, Any]]) -> None:
        """When launched via a dynamic loader, auto-load symbols for `target_binary` once mapped."""
        target = self.state.target_binary
        if not target or target in self.state.symbol_files_loaded:
            return
        if not os.path.isfile(target):
            return
        progspace = gdb.current_progspace()
        loaded_file = os.path.realpath(progspace.filename) if progspace and progspace.filename else ""
        if loaded_file == target:
            self.state.symbol_files_loaded.add(target)
            return
        target_name = os.path.basename(target)
        base_addr: int | None = None
        for m in mappings:
            obj = m.get("objfile") or ""
            if not obj:
                continue
            if os.path.realpath(obj) == target or os.path.basename(obj) == target_name:
                base_addr = int(m["base"])
                break
        if base_addr is None:
            return
        try:
            gdb_target = target.replace("\\", "\\\\").replace(" ", "\\ ")
            # For PIE/DYN executables `-o <base>` relocates symbols; for non-PIE ET_EXEC `-o 0` keeps static addrs
            cmd = f"add-symbol-file {gdb_target} -o {hex(base_addr)}" if base_addr > 0x40000000 else f"add-symbol-file {gdb_target}"
            gdb.execute(cmd, to_string=True)
            self.state.symbol_files_loaded.add(target)
        except Exception:
            pass

    def _build_snapshot(
        self,
        *,
        profile: str = "standard",
        full_regs: bool = False,
        disasm_lines: int = 6,
        bt_limit: int = 10,
        source_lines: int = 3,
        include_stack: bool = False,
        stack_count: int = 8,
    ) -> dict[str, Any]:
        alive = fb.is_process_alive()
        stop_info = dict(self.state.last_stop_event)
        warnings: list[str] = []
        out: dict[str, Any] = {
            "alive": alive,
            "inferior_pid": fb.get_inferior_pid(),
            **stop_info,
        }
        if not alive:
            return out

        try:
            pc = fb.get_pc()
        except Exception as exc:
            pc = None
            warnings.append(f"pc_unavailable: {exc}")

        try:
            mappings = pwn.get_vmmap()
            self._maybe_load_target_symbols(mappings)
            bases = pwn.get_bases(mappings)
            if self.state.target_binary:
                tname = os.path.basename(self.state.target_binary)
                for m in mappings:
                    obj = m.get("objfile") or ""
                    if obj and (os.path.realpath(obj) == self.state.target_binary or os.path.basename(obj) == tname):
                        bases["pie"] = int(m["base"])
                        break
        except Exception as exc:
            mappings = []
            bases = {}
            warnings.append(f"vmmap_unavailable: {exc}")

        out["pc"] = hex(pc) if pc is not None else None

        # Location summary: symbol + offset + source file:line
        loc_parts: list[str] = []
        if pc is not None:
            loc_parts.append(format_offset(pc, bases, mappings))
        try:
            frame = gdb.selected_frame()
            fname = frame.name()
            if fname:
                loc_parts.append(f"({fname})")
            sal = frame.find_sal()
            if sal and sal.symtab and sal.line:
                loc_parts.append(f"[{sal.symtab.filename}:{sal.line}]")
        except Exception:
            pass
        out["location"] = " ".join(loc_parts)

        try:
            regs, chains = pwn.get_registers_and_chains()
            out["registers"] = self.state.delta.update(regs, chains, full=full_regs)
        except Exception as exc:
            regs = {}
            out["registers"] = {"mode": "error", "error": str(exc)}
            warnings.append(f"regs_unavailable: {exc}")

        if stop_info.get("stop_reason") == "signal" and stop_info.get("signal") == "SIGINT":
            try:
                hint = pwn.detect_stdin_block_hint()
                if hint:
                    out["hint"] = hint
            except Exception:
                pass

        if profile == "minimal":
            try:
                out["disasm"] = pwn.get_disasm(after=3)
            except Exception as exc:
                out["disasm"] = []
                warnings.append(f"disasm_unavailable: {exc}")
            if warnings:
                out["warnings"] = warnings
            return out

        if profile in ("standard", "pwn"):
            try:
                out["disasm"] = pwn.get_disasm(after=disasm_lines)
            except Exception as exc:
                out["disasm"] = []
                warnings.append(f"disasm_unavailable: {exc}")
        if profile in ("standard", "source"):
            try:
                src = fb.get_source_window(context_lines=source_lines)
                if src is not None:
                    out["source"] = src
            except Exception:
                pass
        if profile == "source" and "disasm" not in out:
            try:
                out["disasm"] = pwn.get_disasm(after=3)
            except Exception:
                out["disasm"] = []

        try:
            out["backtrace"] = fb.get_backtrace(limit=bt_limit)
        except Exception as exc:
            out["backtrace"] = []
            warnings.append(f"backtrace_unavailable: {exc}")

        if profile == "pwn" or include_stack:
            sp = regs.get("rsp") or regs.get("esp") or regs.get("sp")
            if sp is not None:
                try:
                    out["stack"] = pwn.telescope(sp, count=stack_count)
                except Exception as exc:
                    out["stack"] = []
                    warnings.append(f"stack_unavailable: {exc}")

        if warnings:
            out["warnings"] = warnings
        return out

    def handle_restart(self, params: dict[str, Any]) -> dict[str, Any] | AsyncWaitToken:
        """Cleanly terminate any current inferior and restart from scratch."""
        start_action = str(params.get("start_action") or "run")
        clear_breakpoints = bool(params.get("clear_breakpoints", False))
        profile = str(params.get("profile") or "standard")

        if fb.is_process_alive():
            try:
                gdb.execute("kill", to_string=True)
            except Exception:
                pass
        if clear_breakpoints:
            try:
                gdb.execute("delete breakpoints", to_string=True)
            except Exception:
                pass

        self.state.delta.reset()
        self.state.exited = False
        self.state.exit_code = None
        self.state.exec_detected = False
        self.state.symbol_files_loaded.clear()
        self.state.last_stop_event = {"stop_reason": "running"}
        self.state.stop_event.clear()

        if start_action == "none":
            return {
                "restarted": True,
                "alive": False,
                "stop_reason": "ready",
                "breakpoints": self._list_breakpoints(),
            }

        cmd = start_action if start_action in ("run", "start", "starti") else "run"
        gdb.execute(cmd, to_string=True)

        def _finish() -> dict[str, Any]:
            snap = self._build_snapshot(profile=profile, full_regs=True)
            snap["restarted"] = True
            return snap

        if self.state.stop_event.is_set():
            return _finish()
        return AsyncWaitToken(_finish)

    def handle_run(self, params: dict[str, Any]) -> dict[str, Any] | AsyncWaitToken:
        action = str(params.get("action") or "continue")
        if action == "restart":
            return self.handle_restart(
                {
                    "start_action": "run",
                    "profile": params.get("profile") or "standard",
                }
            )
        until = params.get("until")
        count = max(1, int(params.get("count") or 1))
        profile = str(params.get("profile") or "standard")
        full_regs = bool(params.get("full_regs", False))

        self.state.exited = False
        self.state.last_stop_event = {"stop_reason": "running"}
        self.state.stop_event.clear()

        # Optional temporary breakpoint before continuing/running
        if until is not None:
            bp_loc = self._format_location_for_gdb(until)
            gdb.execute(f"tbreak {bp_loc}", to_string=True)

        if action == "run":
            if fb.is_process_alive():
                try:
                    gdb.execute("kill", to_string=True)
                except Exception:
                    pass
                self.state.stop_event.clear()
            self.state.delta.reset()
            self.state.exit_code = None
            self.state.exec_detected = False
            gdb.execute("run", to_string=True)
        elif action == "start":
            if fb.is_process_alive():
                try:
                    gdb.execute("kill", to_string=True)
                except Exception:
                    pass
                self.state.stop_event.clear()
            self.state.delta.reset()
            self.state.exit_code = None
            gdb.execute("start", to_string=True)
        elif action == "starti":
            if fb.is_process_alive():
                try:
                    gdb.execute("kill", to_string=True)
                except Exception:
                    pass
                self.state.stop_event.clear()
            self.state.delta.reset()
            self.state.exit_code = None
            gdb.execute("starti", to_string=True)
        elif action == "continue":
            if not fb.is_process_alive():
                self.state.delta.reset()
                gdb.execute("run", to_string=True)
            else:
                gdb.execute("continue", to_string=True)
        elif action == "step_in":
            gdb.execute(f"step {count}" if count > 1 else "step", to_string=True)
        elif action == "step_over":
            gdb.execute(f"next {count}" if count > 1 else "next", to_string=True)
        elif action == "stepi":
            gdb.execute(f"stepi {count}" if count > 1 else "stepi", to_string=True)
        elif action == "nexti":
            gdb.execute(f"nexti {count}" if count > 1 else "nexti", to_string=True)
        elif action == "finish":
            gdb.execute("finish", to_string=True)
        elif action in ("nextcall", "nextret", "nextsyscall"):
            if not pwn.HAS_PWNDBG:
                raise ValueError(f"Action '{action}' requires pwndbg")
            gdb.execute(action, to_string=True)
        elif action == "reverse_continue":
            gdb.execute("reverse-continue", to_string=True)
        elif action == "reverse_step":
            gdb.execute("reverse-step", to_string=True)
        else:
            raise ValueError(f"Unsupported run action: {action!r}")

        def _finish() -> dict[str, Any]:
            return self._build_snapshot(profile=profile, full_regs=full_regs)

        if self.state.stop_event.is_set():
            return _finish()
        return AsyncWaitToken(_finish)

    def _format_location_for_gdb(self, location: str | int) -> str:
        if isinstance(location, int):
            return f"*{hex(location)}"
        text = str(location).strip()
        # Check if symbolic base (`pie+0x...`, `libc+0x...`, etc.) or hex literal
        try:
            int(text, 0)
            return f"*{text}"
        except ValueError:
            pass
        mappings = pwn.get_vmmap()
        bases = pwn.get_bases(mappings)
        from agentic_pwndbg.bridge.addr import parse_symbolic_base

        parsed = parse_symbolic_base(text)
        if parsed is not None:
            addr = resolve_address(text, bases, _gdb_eval_int)
            return f"*{hex(addr)}"
        return text

    def _list_breakpoints(self) -> list[dict[str, Any]]:
        bps = gdb.breakpoints() or ()
        items: list[dict[str, Any]] = []
        for bp in bps:
            items.append(
                {
                    "id": bp.number,
                    "type": bp.type,
                    "enabled": bool(bp.enabled),
                    "location": bp.location or bp.expression,
                    "condition": bp.condition,
                    "hit_count": bp.hit_count,
                    "temporary": bool(bp.temporary),
                }
            )
        return items

    def handle_breakpoints(self, params: dict[str, Any]) -> dict[str, Any]:
        action = str(params.get("action") or "list")
        if action == "list":
            return {"breakpoints": self._list_breakpoints()}

        if action == "add":
            specs = params.get("specs") or []
            added: list[dict[str, Any]] = []
            for spec in specs:
                kind = str(spec.get("kind") or "breakpoint")
                loc = spec.get("location")
                condition = spec.get("condition")
                temporary = bool(spec.get("temporary", False))
                if not loc:
                    raise ValueError("Breakpoint spec missing 'location'")

                if kind == "breakpoint":
                    gdb_loc = self._format_location_for_gdb(loc)
                    bp = gdb.Breakpoint(gdb_loc, type=gdb.BP_BREAKPOINT, temporary=temporary)
                elif kind in ("watch", "rwatch", "awatch"):
                    wp_map = {
                        "watch": gdb.WP_WRITE,
                        "rwatch": gdb.WP_READ,
                        "awatch": gdb.WP_ACCESS,
                    }
                    bp = gdb.Breakpoint(str(loc), type=gdb.BP_WATCHPOINT, wp_class=wp_map[kind])
                elif kind == "catch":
                    before_nums = {b.number for b in (gdb.breakpoints() or ())}
                    catch_cmd = "tcatch" if temporary else "catch"
                    gdb.execute(f"{catch_cmd} {loc}", to_string=True)
                    after_bps = [b for b in (gdb.breakpoints() or ()) if b.number not in before_nums]
                    if after_bps:
                        new_bp = after_bps[-1]
                        if condition:
                            new_bp.condition = str(condition)
                        added.append(
                            {
                                "id": new_bp.number,
                                "enabled": bool(new_bp.enabled),
                                "location": new_bp.location or new_bp.expression,
                                "condition": new_bp.condition,
                                "temporary": bool(new_bp.temporary),
                            }
                        )
                    continue
                else:
                    raise ValueError(f"Unknown breakpoint kind: {kind!r}")

                if condition:
                    bp.condition = str(condition)
                added.append(
                    {
                        "id": bp.number,
                        "enabled": bool(bp.enabled),
                        "location": bp.location or bp.expression,
                        "condition": bp.condition,
                        "temporary": bool(bp.temporary),
                    }
                )
            return {"added": added, "breakpoints": self._list_breakpoints()}

        if action == "remove":
            ids = params.get("ids") or []
            if not ids:
                gdb.execute("delete breakpoints", to_string=True)
            else:
                id_str = " ".join(str(int(i)) for i in ids)
                gdb.execute(f"delete breakpoints {id_str}", to_string=True)
            return {"breakpoints": self._list_breakpoints()}

        if action == "toggle":
            ids = params.get("ids") or []
            enabled = bool(params.get("enabled", True))
            cmd = "enable" if enabled else "disable"
            if ids:
                id_str = " ".join(str(int(i)) for i in ids)
                gdb.execute(f"{cmd} breakpoints {id_str}", to_string=True)
            else:
                gdb.execute(f"{cmd} breakpoints", to_string=True)
            return {"breakpoints": self._list_breakpoints()}

        raise ValueError(f"Unsupported breakpoints action: {action!r}")

    def handle_trace(self, params: dict[str, Any]) -> dict[str, Any] | AsyncWaitToken:
        locations = params.get("locations") or []
        if not locations:
            raise ValueError("'locations' must be a non-empty list")
        collect = params.get("collect") or []
        max_hits = max(1, min(int(params.get("max_hits") or 20), 500))
        start_action = str(params.get("start_action") or "continue")

        hits: list[dict[str, Any]] = []
        created_bps: list[gdb.Breakpoint] = []

        class _TraceBp(gdb.Breakpoint):
            def __init__(self, spec: str, label: str) -> None:
                super().__init__(spec, type=gdb.BP_BREAKPOINT, internal=True)
                self.trace_label = label

            def stop(self) -> bool:
                pc = fb.get_pc()
                frame = gdb.selected_frame()
                record: dict[str, Any] = {
                    "hit": len(hits) + 1,
                    "location": self.trace_label,
                    "pc": hex(pc) if pc is not None else None,
                    "func": frame.name() or "??",
                }
                values: dict[str, Any] = {}
                for expr in collect:
                    try:
                        val = gdb.parse_and_eval(str(expr))
                        values[str(expr)] = _format_gdb_value(val, max_depth=1, max_elements=8)
                    except Exception as exc:
                        values[str(expr)] = f"<error: {exc}>"
                if values:
                    record["values"] = values
                hits.append(record)
                # Return True to stop execution once max_hits is reached; False to auto-continue
                return len(hits) >= max_hits

        def _cleanup_and_build() -> dict[str, Any]:
            for bp in created_bps:
                try:
                    bp.delete()
                except Exception:
                    pass
            reason = (
                "max_hits_reached"
                if len(hits) >= max_hits
                else self.state.last_stop_event.get("stop_reason", "stopped")
            )
            return {
                "hit_count": len(hits),
                "max_hits": max_hits,
                "stopped_reason": reason,
                "alive": fb.is_process_alive(),
                "inferior_pid": fb.get_inferior_pid(),
                "hits": hits,
            }

        try:
            for loc in locations:
                gdb_loc = self._format_location_for_gdb(loc)
                created_bps.append(_TraceBp(gdb_loc, str(loc)))

            self.state.exited = False
            self.state.last_stop_event = {"stop_reason": "running"}
            self.state.stop_event.clear()

            if start_action == "run" or not fb.is_process_alive():
                self.state.delta.reset()
                gdb.execute("run", to_string=True)
            else:
                gdb.execute("continue", to_string=True)
        except Exception:
            for bp in created_bps:
                try:
                    bp.delete()
                except Exception:
                    pass
            raise

        if self.state.stop_event.is_set():
            return _cleanup_and_build()
        return AsyncWaitToken(_cleanup_and_build)

    @staticmethod
    def _parse_checkpoints() -> list[dict[str, Any]]:
        out = fb.strip_ansi(gdb.execute("info checkpoints", to_string=True)).strip()
        items: list[dict[str, Any]] = []
        for line in out.splitlines():
            m = re.match(r"^\s*(\*?)\s*(\d+)\s+(.*)$", line)
            if m:
                items.append(
                    {
                        "id": int(m.group(2)),
                        "active": m.group(1) == "*",
                        "detail": m.group(3).strip(),
                    }
                )
        return items

    def handle_checkpoint(self, params: dict[str, Any]) -> dict[str, Any]:
        action = str(params.get("action") or "list")
        cid = params.get("checkpoint_id")

        if action == "save":
            before_ids = {c["id"] for c in self._parse_checkpoints()}
            out = fb.strip_ansi(gdb.execute("checkpoint", to_string=True)).strip()
            after = self._parse_checkpoints()
            new_ids = sorted(c["id"] for c in after if c["id"] not in before_ids)
            saved_id = new_ids[-1] if new_ids else None
            if saved_id is None:
                m = re.search(r"checkpoint\s+(\d+)", out, re.IGNORECASE)
                if m:
                    saved_id = int(m.group(1))
            return {
                "action": "save",
                "checkpoint_id": saved_id,
                "checkpoints": after,
                "output": out,
            }
        if action == "restore":
            if cid is None:
                raise ValueError("'checkpoint_id' is required for action='restore'")
            out = fb.strip_ansi(gdb.execute(f"restart {int(cid)}", to_string=True)).strip()
            self.state.delta.reset()
            snap = self._build_snapshot(profile="minimal", full_regs=True)
            return {"action": "restore", "checkpoint_id": int(cid), "output": out, "snapshot": snap}
        if action == "delete":
            if cid is None:
                raise ValueError("'checkpoint_id' is required for action='delete'")
            out = fb.strip_ansi(gdb.execute(f"delete checkpoint {int(cid)}", to_string=True)).strip()
            return {"action": "delete", "checkpoint_id": int(cid), "output": out}
        if action == "list":
            items = self._parse_checkpoints()
            return {"action": "list", "checkpoints": items}
        raise ValueError(f"Unsupported checkpoint action: {action!r}")

    def handle_inspect_context(self, params: dict[str, Any]) -> dict[str, Any]:
        return self._build_snapshot(
            profile="standard",
            full_regs=bool(params.get("full_regs", False)),
            disasm_lines=int(params.get("disasm_lines") or 8),
            bt_limit=int(params.get("bt_limit") or 12),
            source_lines=int(params.get("source_lines") or 3),
            include_stack=bool(params.get("include_stack", False)),
            stack_count=int(params.get("stack_count") or 8),
        )

    def handle_inspect_memory(self, params: dict[str, Any]) -> dict[str, Any]:
        mode = str(params.get("mode") or "telescope")
        mappings = pwn.get_vmmap()
        bases = pwn.get_bases(mappings)

        if mode == "search":
            pattern_str = params.get("pattern")
            if pattern_str is None:
                raise ValueError("'pattern' is required for mode='search'")
            ptype = str(params.get("pattern_type") or "string")
            if ptype == "string":
                pattern_bytes = str(pattern_str).encode("utf-8")
            elif ptype == "hex":
                raw_hex = str(pattern_str).strip()
                if raw_hex.lower().startswith("0x"):
                    raw_hex = raw_hex[2:]
                cleaned = re.sub(r"\s+", "", raw_hex)
                pattern_bytes = bytes.fromhex(cleaned)
            elif ptype == "int":
                val = int(str(pattern_str), 0)
                ptrsize = fb.get_arch_info()["ptrsize"]
                endian = fb.get_arch_info()["endian"]
                pattern_bytes = val.to_bytes(ptrsize, endian)
            else:
                raise ValueError(f"Unsupported pattern_type: {ptype!r}")
            return pwn.search_memory(
                pattern_bytes,
                perms_filter=params.get("perms"),
                mapping_filter=params.get("mapping"),
                limit=max(1, min(int(params.get("limit") or 50), 200)),
            )

        addr_expr = params.get("address")
        if addr_expr is None:
            # Default to $rsp for telescope/hexdump, $pc for disasm
            regs = fb.get_registers()
            if mode == "disasm":
                addr = fb.get_pc()
            else:
                addr = regs.get("rsp") or regs.get("esp") or regs.get("sp") or fb.get_pc()
            if addr is None:
                raise ValueError("No active process to derive default address")
        else:
            addr = resolve_address(addr_expr, bases, _gdb_eval_int)

        if mode == "telescope":
            count = max(1, min(int(params.get("count") or 8), 64))
            return {
                "mode": "telescope",
                "address": hex(addr),
                "rows": pwn.telescope(addr, count=count),
            }
        if mode == "hexdump":
            size = max(1, min(int(params.get("size") or 64), 4096))
            raw = fb.read_memory(addr, size)
            lines: list[dict[str, Any]] = []
            for off in range(0, len(raw), 16):
                chunk = raw[off : off + 16]
                ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                lines.append(
                    {
                        "addr": hex(addr + off),
                        "hex": " ".join(f"{b:02x}" for b in chunk),
                        "ascii": ascii_s,
                    }
                )
            return {"mode": "hexdump", "address": hex(addr), "size": len(raw), "lines": lines}
        if mode == "disasm":
            count = max(1, min(int(params.get("count") or 12), 100))
            return {
                "mode": "disasm",
                "address": hex(addr),
                "instructions": pwn.get_disasm(address=addr, after=count),
            }
        raise ValueError(f"Unsupported inspect_memory mode: {mode!r}")

    def handle_inspect_layout(self, params: dict[str, Any]) -> dict[str, Any]:
        view = str(params.get("view") or "vmmap")
        mappings = pwn.get_vmmap()
        bases = pwn.get_bases(mappings)

        if view == "bases":
            return {"view": "bases", "bases": {k: hex(v) for k, v in bases.items()}}

        if view == "vmmap":
            filt = params.get("filter")
            perms = params.get("perms")
            limit = max(1, min(int(params.get("limit") or 60), 200))
            out: list[dict[str, Any]] = []
            for m in mappings:
                if filt and str(filt).lower() not in (m["objfile"] or "").lower():
                    continue
                if perms and any(c not in m["perms"] for c in str(perms) if c != "-"):
                    continue
                out.append(
                    {
                        "start": hex(m["start"]),
                        "end": hex(m["end"]),
                        "size": hex(m["size"]),
                        "perms": m["perms"],
                        "offset": hex(m["offset"]),
                        "objfile": m["objfile"],
                    }
                )
                if len(out) >= limit:
                    break
            return {"view": "vmmap", "total": len(mappings), "returned": len(out), "mappings": out}

        if view == "addr_info":
            addresses = params.get("addresses") or []
            results: list[dict[str, Any]] = []
            for expr in addresses:
                try:
                    addr = resolve_address(expr, bases, _gdb_eval_int)
                    match = None
                    for m in mappings:
                        if m["start"] <= addr < m["end"]:
                            match = m
                            break
                    entry: dict[str, Any] = {
                        "query": str(expr),
                        "addr": hex(addr),
                        "symbolic": format_offset(addr, bases, mappings),
                    }
                    if match:
                        entry["perms"] = match["perms"]
                        entry["objfile"] = match["objfile"]
                        entry["offset_from_base"] = hex(addr - match["base"])
                    else:
                        entry["mapped"] = False
                    results.append(entry)
                except Exception as exc:
                    results.append({"query": str(expr), "error": str(exc)})
            return {"view": "addr_info", "results": results}

        if view == "got_plt":
            limit = max(1, min(int(params.get("limit") or 60), 200))
            return {"view": "got_plt", **pwn.get_got_plt(limit=limit, name_filter=params.get("filter"))}

        if view == "libc":
            return {"view": "libc", **pwn.get_libc_info()}

        raise ValueError(f"Unsupported inspect_layout view: {view!r}")

    def handle_inspect_heap(self, params: dict[str, Any]) -> dict[str, Any]:
        view = str(params.get("view") or "summary")
        addr_expr = params.get("address")
        addr: int | None = None
        if addr_expr is not None:
            mappings = pwn.get_vmmap()
            bases = pwn.get_bases(mappings)
            addr = resolve_address(addr_expr, bases, _gdb_eval_int)
        return pwn.inspect_heap(
            view=view,
            address=addr,
            bin_types=params.get("bin_types"),
            limit=max(1, min(int(params.get("limit") or 32), 128)),
            offset=max(0, int(params.get("offset") or 0)),
        )

    def handle_eval_batch(self, params: dict[str, Any]) -> dict[str, Any]:
        expressions = params.get("expressions") or []
        frame_idx = int(params.get("frame") or 0)
        max_depth = max(1, min(int(params.get("max_depth") or 2), 6))
        max_elements = max(1, min(int(params.get("max_elements") or 16), 128))

        orig_frame = None
        if fb.is_process_alive():
            if frame_idx < 0:
                raise ValueError(f"frame index must be >= 0, got {frame_idx}")
            orig_frame = gdb.selected_frame()
            target_frame = gdb.newest_frame()
            for step in range(frame_idx):
                older = target_frame.older()
                if older is None:
                    raise ValueError(f"frame index {frame_idx} out of range (max available: {step})")
                target_frame = older
            target_frame.select()

        cli_cmd_re = re.compile(
            r"^\s*(x/\S*|p/\S*|info\s+|telescope\b|hexdump\b|vmmap\b|heap\b|bins\b|disass\w*\b|bt\b|context\b)",
            re.IGNORECASE,
        )
        results: dict[str, Any] = {}
        try:
            for expr in expressions:
                expr_s = str(expr).strip()
                if cli_cmd_re.match(expr_s):
                    results[expr_s] = {
                        "ok": False,
                        "error": f"'{expr_s}' looks like a GDB/pwndbg CLI command, not a C/GDB expression.",
                        "hint": "Use `inspect_memory` (for memory/strings/disasm) or `exec_raw` (for arbitrary GDB commands). For a C string pointer in `eval_batch`, pass `(char*)$rax`.",
                    }
                    continue
                try:
                    val = gdb.parse_and_eval(expr_s)
                    results[expr_s] = {
                        "ok": True,
                        "type": str(val.type),
                        "value": _format_gdb_value(val, max_depth=max_depth, max_elements=max_elements),
                    }
                except Exception as exc:
                    results[expr_s] = {"ok": False, "error": str(exc)}
        finally:
            if orig_frame is not None:
                try:
                    orig_frame.select()
                except Exception:
                    pass

        return {"frame": frame_idx, "results": results}

    def handle_exec_raw(self, params: dict[str, Any]) -> dict[str, Any]:
        command = params.get("command")
        python_code = params.get("python_code")
        if command:
            out = gdb.execute(str(command), to_string=True)
            return {"kind": "gdb_command", "command": str(command), "output": fb.strip_ansi(out)}
        if python_code:
            import contextlib
            import io

            buf = io.StringIO()
            ns: dict[str, Any] = {"gdb": gdb, "pwndbg": pwn.pwndbg}
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                exec(str(python_code), ns, ns)  # noqa: S102
            return {"kind": "python", "output": fb.strip_ansi(buf.getvalue())}
        raise ValueError("Either 'command' or 'python_code' must be provided")
