"""RPC method handlers executed on GDB's main thread inside the in-process bridge."""

from __future__ import annotations

import array
import base64
import fcntl
import fnmatch
import os
import re
import shlex
import termios
import threading
import traceback
from typing import Any

import gdb

from agentic_pwndbg import protocol
from agentic_pwndbg.bridge import gdb_fallback as fb
from agentic_pwndbg.bridge import pwndbg_adapter as pwn
from agentic_pwndbg.bridge.addr import (
    expand_symbolic_tokens,
    format_offset,
    parse_module_symbol,
    parse_symbolic_base,
    resolve_address,
)
from agentic_pwndbg.bridge.delta import RegisterDeltaTracker


class AsyncWaitToken:
    """Returned by a main-thread handler when GDB executes asynchronously.

    The RPC background thread waits on `state.stop_event`, then schedules
    `finalize_fn()` on GDB's main thread to build the final response.
    """

    def __init__(self, finalize_fn: Any) -> None:
        self.finalize_fn = finalize_fn


class _AgenticStdinEmptyFunc(gdb.Function):
    """GDB convenience function `$agentic_stdin_empty()` -> 1 if slave PTY input queue is empty."""

    def __init__(self, state: BridgeState) -> None:
        super().__init__("agentic_stdin_empty")
        self._state = state

    def invoke(self) -> int:
        fd = self._state.inferior_tty_probe_fd
        if fd is None:
            return 1
        try:
            buf = array.array("i", [0])
            fcntl.ioctl(fd, termios.FIONREAD, buf)
            return 1 if buf[0] == 0 else 0
        except OSError:
            return 1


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
        self.launched_via_loader: bool = False
        self.symbol_files_loaded: set[str] = set()
        self.user_symbol_files: list[str] = []
        self.libc_debuginfo_path: str | None = None
        self.libc_debuginfo_build_id: str | None = None
        self.libc_debuginfo_loaded_base: int | None = None
        self.main_arena_addr_expr: str | None = None
        self.discovered_main_arena: tuple[int, int] | None = None  # (libc_base, main_arena_addr)
        self.heap_snapshots: dict[str, dict[str, Any]] = {}
        self.heap_snap_seq: int = 0
        self.exec_detected: bool = False
        self.shutdown_requested: bool = False
        self.inferior_tty: str | None = None
        self.inferior_tty_probe_fd: int | None = None
        self._stdin_empty_fn: Any = None
        try:
            self._stdin_empty_fn = _AgenticStdinEmptyFunc(self)
        except Exception:
            self._stdin_empty_fn = None
        self._install_event_hooks()

    def close_tty_probe(self) -> None:
        fd = self.inferior_tty_probe_fd
        self.inferior_tty_probe_fd = None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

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
            protocol.METHOD_HEAP_TRACE: self.handle_heap_trace,
            protocol.METHOD_CHECKPOINT: self.handle_checkpoint,
            protocol.METHOD_INSPECT_CONTEXT: self.handle_inspect_context,
            protocol.METHOD_INSPECT_MEMORY: self.handle_inspect_memory,
            protocol.METHOD_INSPECT_LAYOUT: self.handle_inspect_layout,
            protocol.METHOD_INSPECT_HEAP: self.handle_inspect_heap,
            protocol.METHOD_EVAL_BATCH: self.handle_eval_batch,
            protocol.METHOD_EXEC_RAW: self.handle_exec_raw,
            protocol.METHOD_GET_INFERIOR_PID: self.handle_get_inferior_pid,
            protocol.METHOD_GET_MODULES: self.handle_get_modules,
            protocol.METHOD_READ_MEMORY_BATCH: self.handle_read_memory_batch,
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
            details: dict[str, Any] = {}
            if os.environ.get("AGENTIC_PWNDBG_DEBUG") == "1" or req.params.get("debug"):
                details["traceback"] = traceback.format_exc(limit=5)
            return protocol.RpcResponse.failure(
                req.id,
                protocol.ERR_INTERNAL,
                str(exc),
                details=details,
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

    def handle_get_modules(self, params: dict[str, Any]) -> dict[str, Any]:
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)
        grouped: dict[str, dict[str, Any]] = {}
        for m in mappings:
            obj = m.get("objfile") or ""
            if not obj or obj.startswith("["):
                continue
            entry = grouped.get(obj)
            if entry is None:
                entry = {
                    "path": obj,
                    "base": int(m.get("base", m["start"])),
                    "mappings": [],
                }
                grouped[obj] = entry
            entry["mappings"].append(
                {
                    "start": int(m["start"]),
                    "end": int(m["end"]),
                    "size": int(m.get("size", int(m["end"]) - int(m["start"]))),
                    "offset": int(m.get("offset", 0)),
                    "perms": str(m.get("perms", "")),
                }
            )
        return {
            "target_binary": self.state.target_binary,
            "bases": {k: hex(v) for k, v in bases.items() if isinstance(v, int)},
            "modules": list(grouped.values()),
        }

    def handle_read_memory_batch(self, params: dict[str, Any]) -> dict[str, Any]:
        reads = params.get("reads")
        if not isinstance(reads, list):
            raise ValueError("'reads' must be a list of {addr, size} objects")
        if len(reads) > 256:
            raise ValueError("At most 256 reads are allowed per call")
        total = 0
        results: list[dict[str, Any]] = []
        for item in reads:
            if not isinstance(item, dict):
                results.append({"ok": False, "error": "invalid read item"})
                continue
            try:
                addr_raw = item.get("addr")
                if isinstance(addr_raw, int):
                    addr = addr_raw
                else:
                    addr = int(str(addr_raw), 0)
                size = int(item.get("size", 0))
            except Exception as exc:
                results.append({"ok": False, "error": f"invalid addr/size: {exc}"})
                continue
            if not 0 <= size <= 4096:
                results.append({"ok": False, "error": "size out of range (0..4096)"})
                continue
            if total + size > 16384:
                results.append({"ok": False, "error": "total read budget (16384 bytes) exceeded"})
                continue
            total += size
            try:
                raw = fb.read_memory(addr, size)
                results.append({"ok": True, "hex": bytes(raw).hex()})
            except Exception as exc:
                results.append({"ok": False, "error": str(exc)})
        return {"results": results}


    def handle_shutdown(self, params: dict[str, Any]) -> dict[str, Any]:
        self.state.shutdown_requested = True
        self.state.close_tty_probe()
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
        libc_debuginfo_path = params.get("libc_debuginfo_path")
        libc_debuginfo_build_id = params.get("libc_debuginfo_build_id")
        main_arena_addr = params.get("main_arena_addr")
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
        self.state.launched_via_loader = bool(
            binary and re.match(r"^ld-(?:linux.*|\d+\.\d+).*\.so", os.path.basename(str(binary)))
        )
        self.state.symbol_files_loaded.clear()
        self.state.user_symbol_files = [str(sf) for sf in symbol_files]
        self.state.libc_debuginfo_path = (
            os.path.realpath(str(libc_debuginfo_path)) if libc_debuginfo_path else None
        )
        self.state.libc_debuginfo_build_id = (
            str(libc_debuginfo_build_id).lower() if libc_debuginfo_build_id else None
        )
        self.state.libc_debuginfo_loaded_base = None
        self.state.main_arena_addr_expr = str(main_arena_addr) if main_arena_addr is not None else None
        self.state.discovered_main_arena = None
        self.state.heap_snapshots.clear()
        self.state.exec_detected = False

        if cwd:
            cwd_str = str(cwd)
            os.chdir(cwd_str)
            gdb_cwd = cwd_str.replace("\\", "\\\\").replace(" ", "\\ ")
            gdb.execute(f"set cwd {gdb_cwd}", to_string=True)

        if inferior_tty:
            tty_str = str(inferior_tty)
            self.state.inferior_tty = tty_str
            self.state.close_tty_probe()
            try:
                self.state.inferior_tty_probe_fd = os.open(
                    tty_str, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY
                )
            except OSError:
                self.state.inferior_tty_probe_fd = None
            gdb_tty = tty_str.replace("\\", "\\\\").replace(" ", "\\ ")
            gdb.execute(f"set inferior-tty {gdb_tty}", to_string=True)

        follow_fork = params.get("follow_fork_mode") or "parent"
        if follow_fork not in ("parent", "child"):
            raise ValueError(
                f"Unsupported follow_fork_mode: {follow_fork!r} (expected 'parent' or 'child')"
            )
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

        attach_info: dict[str, Any] = {}
        if mode == "attach":
            if pid is None:
                raise ValueError("'pid' is required for mode='attach'")
            gdb.execute(f"attach {int(pid)}", to_string=True)
            mappings = pwn.get_vmmap()
            self._maybe_load_target_symbols(mappings)
            self._maybe_load_libc_debuginfo(mappings)
            bases = self._get_bases(mappings)
            pc = fb.get_pc()
            attach_info = {
                "bases": {key: hex(value) for key, value in bases.items()},
                "pc": hex(pc) if pc is not None else None,
                "location": format_offset(pc, bases, mappings) if pc is not None else None,
                "inferior_state": "paused",
            }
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

        effective_follow_fork = follow_fork
        effective_detach_on_fork: bool | None = detach_on_fork
        try:
            param_ff = gdb.parameter("follow-fork-mode")
            if isinstance(param_ff, str) and param_ff:
                effective_follow_fork = param_ff
        except Exception:
            pass
        try:
            param_dof = gdb.parameter("detach-on-fork")
            if isinstance(param_dof, bool):
                effective_detach_on_fork = param_dof
        except Exception:
            pass

        profile = pwn.get_binary_profile()
        return {
            "mode": mode,
            "profile": profile,
            "inferior_pid": fb.get_inferior_pid(),
            "follow_fork_mode": effective_follow_fork,
            "detach_on_fork": effective_detach_on_fork,
            **attach_info,
        }

    def _maybe_load_target_symbols(self, mappings: list[dict[str, Any]]) -> None:
        """When launched via a dynamic loader, auto-load symbols for `target_binary` once mapped."""
        target = self.state.target_binary
        if not target or target in self.state.symbol_files_loaded:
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
            if not obj or pwn.is_deleted_mapping(obj):
                continue
            if os.path.realpath(obj) == target or os.path.basename(obj) == target_name:
                base_addr = int(m["base"])
                break
        if base_addr is None or not os.path.isfile(target):
            return
        try:
            gdb_target = target.replace("\\", "\\\\").replace(" ", "\\ ")
            # For PIE/DYN executables `-o <base>` relocates symbols; for non-PIE ET_EXEC `-o 0` keeps static addrs
            cmd = f"add-symbol-file {gdb_target} -o {hex(base_addr)}" if base_addr > 0x40000000 else f"add-symbol-file {gdb_target}"
            gdb.execute(cmd, to_string=True)
            self.state.symbol_files_loaded.add(target)
        except Exception:
            pass

    def _maybe_load_libc_debuginfo(self, mappings: list[dict[str, Any]]) -> None:
        """Auto-load matched `.debug` symbols for the loaded libc once mapped and Build-ID verified."""
        dbg = self.state.libc_debuginfo_path
        if not dbg or not self._has_local_module_files():
            return
        libc_base: int | None = None
        libc_obj = ""
        for m in mappings:
            obj = m.get("objfile") or ""
            if pwn.is_libc_path(obj):
                libc_base = int(m["base"])
                libc_obj = obj
                break
        if (
            libc_base is None
            or self.state.libc_debuginfo_loaded_base == libc_base
            or pwn.is_deleted_mapping(libc_obj)
        ):
            return
        # Verify the configured debug image against the actually mapped libc.
        elf = pwn.get_local_elf(libc_obj, local=True)
        debug = pwn.get_local_elf(dbg, local=True)
        if debug is None:
            return
        mapped_id = elf.build_id if elf is not None else None
        if self.state.libc_debuginfo_build_id and mapped_id != self.state.libc_debuginfo_build_id:
            return
        if mapped_id and debug.build_id != mapped_id:
            return
        libc_maps = [m for m in mappings if m.get("objfile") == libc_obj]
        bias = pwn.module_load_bias(elf, libc_maps)
        try:
            gdb_dbg = dbg.replace("\\", "\\\\").replace(" ", "\\ ")
            gdb.execute(f"add-symbol-file {gdb_dbg} -o {hex(bias)}", to_string=True)
            self.state.libc_debuginfo_loaded_base = libc_base
            self.state.symbol_files_loaded.add(dbg)
        except Exception:
            pass

    def _get_bases(self, mappings: list[dict[str, Any]] | None = None) -> dict[str, int]:
        return pwn.get_bases(mappings, target_binary=self.state.target_binary)

    def _has_local_module_files(self) -> bool:
        return self.state.session_mode not in ("remote", "rr_replay") and (
            self.state.session_mode == "core" or fb.is_local_native_target()
        )

    def _module_path(
        self, module_key: str, mappings: list[dict[str, Any]], bases: dict[str, int]
    ) -> str | None:
        paths = dict.fromkeys(
            m["objfile"] for m in mappings if m.get("objfile") and not m["objfile"].startswith("[")
        )
        key = module_key.lower()
        if key == "libc":
            return next((path for path in paths if pwn.is_libc_path(path)), None)
        if key in ("ld", "loader"):
            return next((path for path in paths if pwn.is_loader_path(path)), None)
        if key in ("pie", "exe", "binary"):
            target = self.state.target_binary
            if target:
                for path in paths:
                    if path.removesuffix(" (deleted)") == target:
                        return path
                if self._has_local_module_files():
                    for path in paths:
                        if os.path.realpath(path.removesuffix(" (deleted)")) == target:
                            return path
            for m in mappings:
                if m.get("objfile") in paths and m.get("base", m["start"]) == bases.get("pie"):
                    return m["objfile"]
            if target:
                return next(
                    (path for path in paths if os.path.basename(path.removesuffix(" (deleted)")) == os.path.basename(target)),
                    None,
                )
            return None

        candidates = [(path, os.path.basename(path.removesuffix(" (deleted)")).lower()) for path in paths]
        match = min(
            ((path, name) for path, name in candidates if key in name),
            key=lambda item: (item[1] != key, not item[1].startswith(key)),
            default=None,
        )
        return match[0] if match is not None else None

    def _resolve_module_symbol(
        self, module_key: str, symbol_name: str, mappings: list[dict[str, Any]], bases: dict[str, int]
    ) -> int | None:
        path = self._module_path(module_key, mappings, bases)
        if path is None:
            return None
        mod_mappings = [m for m in mappings if m.get("objfile") == path]
        local = self._has_local_module_files()
        elf = pwn.get_local_elf(path, local=local)
        bias = pwn.module_load_bias(elf, mod_mappings)
        start, end = pwn.module_address_range(mod_mappings, mappings, elf, bias)
        if pwn.is_deleted_mapping(path):
            return pwn.module_gdb_symbol(symbol_name, start, end)

        libc = pwn.is_libc_path(path)
        try:
            if (match := pwn.module_elf_symbol(symbol_name, elf, bias, start, end, module_key=module_key)) is not None:
                return match[0]
            if libc:
                debug = pwn.get_libc_debuginfo(
                    path,
                    elf,
                    local=local,
                    debug_path=self.state.libc_debuginfo_path,
                    build_id=self.state.libc_debuginfo_build_id,
                )
                if (match := pwn.module_elf_symbol(
                    symbol_name, debug, bias, start, end, module_key=module_key,
                )) is not None:
                    return match[0]
        except pwn.ThreadLocalSymbolError:
            addr = pwn.module_tls_symbol(symbol_name, path)
            if addr is not None:
                return addr
            raise

        if libc and symbol_name == "main_arena":
            discovered = self.state.discovered_main_arena
            if (
                discovered is not None
                and discovered[0] == bases.get("libc", start)
                and start <= discovered[1] < end
            ):
                return discovered[1]
            configured = self.state.main_arena_addr_expr
            if configured is not None:
                try:
                    # The configured expression cannot use main_arena to resolve itself.
                    addr = resolve_address(
                        configured,
                        bases,
                        _gdb_eval_int,
                        symbol_resolver=lambda module, name: (
                            self._resolve_module_symbol(module, name, mappings, bases)
                            if name != "main_arena" else None
                        ),
                    )
                    if start <= addr < end:
                        return addr
                except (gdb.error, TypeError, ValueError):
                    pass
        return pwn.module_gdb_symbol(symbol_name, start, end)

    def _resolve_addr(
        self,
        expr: str | int,
        mappings: list[dict[str, Any]] | None = None,
        bases: dict[str, int] | None = None,
    ) -> int:
        mappings = pwn.get_vmmap() if mappings is None else mappings
        bases = self._get_bases(mappings) if bases is None else bases
        return resolve_address(
            expr,
            bases,
            _gdb_eval_int,
            symbol_resolver=lambda module, name: self._resolve_module_symbol(module, name, mappings, bases),
        )

    def _expand_addr_expr(
        self, expr: str, mappings: list[dict[str, Any]], bases: dict[str, int]
    ) -> str:
        return expand_symbolic_tokens(
            expr,
            bases,
            lambda module, name: self._resolve_module_symbol(module, name, mappings, bases),
        )

    @staticmethod
    def _nearest_symbol(addr: int) -> str | None:
        try:
            output = fb.strip_ansi(gdb.execute(f"info symbol {hex(addr)}", to_string=True)).strip()
        except gdb.error:
            return None
        if "\n" not in output and " in section " in output:
            return output.split(" in section ", 1)[0] or None
        return None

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
        include: list[str] | None = None,
        verbose_on_wait: bool = False,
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
            self._maybe_load_libc_debuginfo(mappings)
            bases = self._get_bases(mappings)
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

        # Detect stdin wait early so we can emit an ultra-compact snapshot when waiting for input
        stdin_hint: str | None = None
        if stop_info.get("stop_reason") == "waiting_stdin":
            stdin_hint = "inferior_waiting_for_stdin"
            out["waiting"] = "stdin"
            out["paused_reason"] = "waiting_stdin"
            out["needs_continue"] = True
        elif stop_info.get("stop_reason") == "signal" and stop_info.get("signal") == "SIGINT":
            try:
                stdin_hint = pwn.detect_stdin_block_hint()
                if stdin_hint:
                    out["hint"] = stdin_hint
                    out["waiting"] = "stdin"
                    out["paused_reason"] = "waiting_stdin"
                    out["waiting_mechanism"] = "sigint_fallback"
                    out["needs_continue"] = True
            except Exception:
                pass

        if "paused_reason" not in out:
            sr = out.get("stop_reason")
            if sr == "breakpoint":
                out["paused_reason"] = "breakpoint"
            elif sr == "signal":
                out["paused_reason"] = "signal"
            else:
                out["paused_reason"] = "stopped"
            out["needs_continue"] = True

        if stdin_hint and not verbose_on_wait and not include:
            if warnings:
                out["warnings"] = warnings
            return out

        inc_set = set(include) if include else None

        def _want(section: str, default: bool) -> bool:
            if inc_set is not None:
                return section in inc_set
            return default

        regs: dict[str, int] = {}
        if _want("registers", True) or _want("changed_regs", False) or _want("stack", profile == "pwn" or include_stack):
            try:
                regs, chains = pwn.get_registers_and_chains()
                if _want("registers", True) or _want("changed_regs", False):
                    out["registers"] = self.state.delta.update(regs, chains, full=full_regs)
            except Exception as exc:
                if _want("registers", True):
                    out["registers"] = {"mode": "error", "error": str(exc)}
                warnings.append(f"regs_unavailable: {exc}")

        if _want("disasm", profile in ("minimal", "standard", "pwn", "source")):
            lines_n = 3 if profile in ("minimal", "source") else disasm_lines
            try:
                out["disasm"] = pwn.get_disasm(after=lines_n)
            except Exception as exc:
                out["disasm"] = []
                warnings.append(f"disasm_unavailable: {exc}")

        if _want("source", profile in ("standard", "source")):
            try:
                src = fb.get_source_window(context_lines=source_lines)
                if src is not None:
                    out["source"] = src
            except Exception:
                pass

        if _want("backtrace", profile != "minimal"):
            try:
                out["backtrace"] = fb.get_backtrace(limit=bt_limit)
            except Exception as exc:
                out["backtrace"] = []
                warnings.append(f"backtrace_unavailable: {exc}")

        if _want("stack", profile == "pwn" or include_stack):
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
        self.state.libc_debuginfo_loaded_base = None
        self.state.discovered_main_arena = None
        for sf in self.state.user_symbol_files:
            try:
                gdb_sf = str(sf).replace("\\", "\\\\").replace(" ", "\\ ")
                gdb.execute(f"add-symbol-file {gdb_sf}", to_string=True)
                self.state.symbol_files_loaded.add(os.path.realpath(str(sf)))
            except Exception:
                pass
        self.state.last_stop_event = {"stop_reason": "running"}
        self.state.stop_event.clear()

        if start_action == "none":
            return {
                "restarted": True,
                "alive": False,
                "stop_reason": "ready",
                "breakpoints": self._list_breakpoints(),
            }

        stop_on_stdin = params.get("until_stdin")
        use_until_stdin = (
            True
            if start_action == "until_stdin"
            else (bool(stop_on_stdin) if stop_on_stdin is not None else start_action == "run")
        )
        if start_action in ("run", "until_stdin") and use_until_stdin:
            res = self.handle_run(
                {
                    "action": "run",
                    "until_stdin": True,
                    "profile": profile,
                    "full_regs": True,
                }
            )
            if isinstance(res, AsyncWaitToken):
                orig_fn = res.finalize_fn

                def _finish_restarted() -> dict[str, Any]:
                    snap = orig_fn()
                    snap["restarted"] = True
                    return snap

                return AsyncWaitToken(_finish_restarted)
            res["restarted"] = True
            return res

        cmd = start_action if start_action in ("run", "start", "starti") else "run"
        gdb.execute(cmd, to_string=True)

        def _finish() -> dict[str, Any]:
            snap = self._build_snapshot(profile=profile, full_regs=True)
            snap["restarted"] = True
            return snap

        if self.state.stop_event.is_set():
            return _finish()
        return AsyncWaitToken(_finish)

    def _install_stdin_syscall_catchpoint(self) -> int | None:
        """Install a temporary GDB `catch syscall read` filtered to fd==0 entry (zero SIGINT)."""
        try:
            arch_info = fb.get_arch_info()
            arch_name = str(arch_info.get("arch") or "").lower()
            ptrsize = int(arch_info.get("ptrsize") or 8)
            empty_check = " && $agentic_stdin_empty()" if self.state._stdin_empty_fn is not None else ""
            if "aarch64" in arch_name or "arm64" in arch_name:
                # On AArch64, x0 holds fd on entry AND return value on exit (0 on EOF), so a bare
                # `catch syscall read` condition `$x0 == 0` would false-trigger on non-stdin EOF.
                # Prefer a function-entry breakpoint on `__libc_read`/`read` (only fires on entry!).
                before_ids = {bp.number for bp in (gdb.breakpoints() or ())}
                for sym in ("__libc_read", "read"):
                    try:
                        gdb.execute(f"break {sym} if ($x0 == 0{empty_check})", to_string=True)
                        after_bps = gdb.breakpoints() or ()
                        new_bp = next((bp for bp in after_bps if bp.number not in before_ids), None)
                        if new_bp is not None:
                            return int(new_bp.number)
                    except Exception:
                        continue
                return None

            before_ids = {bp.number for bp in (gdb.breakpoints() or ())}
            gdb.execute("catch syscall read", to_string=True)
            after_bps = gdb.breakpoints() or ()
            new_bp = next((bp for bp in after_bps if bp.number not in before_ids), None)
            if new_bp is None:
                return None
            if ptrsize == 4 and ("i386" in arch_name or "x86" in arch_name):
                cond = f"($ebx == 0 && (int)$eax == -38{empty_check})"
            else:
                cond = f"($rdi == 0 && (long)$rax == -38{empty_check})"
            try:
                new_bp.condition = cond
            except Exception:
                gdb.execute(f"condition {new_bp.number} {cond}", to_string=True)
            return int(new_bp.number)
        except Exception:
            return None

    @staticmethod
    def _delete_breakpoint_quiet(bp_id: int | None) -> None:
        if bp_id is None:
            return
        try:
            gdb.execute(f"delete breakpoints {int(bp_id)}", to_string=True)
        except Exception:
            pass

    def handle_run(self, params: dict[str, Any]) -> dict[str, Any] | AsyncWaitToken:
        action = str(params.get("action") or "continue")
        if action == "restart":
            return self.handle_restart(
                {
                    "start_action": "run",
                    "profile": params.get("profile") or "standard",
                }
            )
        until_stdin = bool(params.get("until_stdin", False))
        if action == "continue_until_stdin":
            action = "continue"
            until_stdin = True
        raw_until = params.get("until")
        raw_until_pc = params.get("until_pc")
        if raw_until_pc is None and isinstance(raw_until, str) and raw_until.strip().lower() in (
            "waiting_stdin",
            "stdin",
            "io",
        ):
            until_stdin = True
            until = None
        else:
            until = raw_until_pc if raw_until_pc is not None else raw_until
        count = max(1, int(params.get("count") or 1))
        profile = str(params.get("profile") or "standard")
        full_regs = bool(params.get("full_regs", False))
        include = params.get("include")
        verbose_on_wait = bool(params.get("verbose_on_wait", False))

        self.state.exited = False
        self.state.last_stop_event = {"stop_reason": "running"}
        self.state.stop_event.clear()

        stdin_catch_bp_id: int | None = None
        if until_stdin:
            stdin_catch_bp_id = self._install_stdin_syscall_catchpoint()

        # Optional temporary breakpoint before continuing/running
        if until is not None:
            try:
                bp_loc = self._format_location_for_gdb(until)
                gdb.execute(f"tbreak {bp_loc}", to_string=True)
            except Exception:
                self._delete_breakpoint_quiet(stdin_catch_bp_id)
                raise

        try:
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
        except Exception:
            self._delete_breakpoint_quiet(stdin_catch_bp_id)
            raise

        def _finish() -> dict[str, Any]:
            try:
                if stdin_catch_bp_id is not None:
                    bp_ids = list(self.state.last_stop_event.get("bp_ids") or [])
                    if stdin_catch_bp_id in bp_ids:
                        remaining_bps = [b for b in bp_ids if b != stdin_catch_bp_id]
                        if remaining_bps:
                            self.state.last_stop_event["bp_ids"] = remaining_bps
                        else:
                            self.state.last_stop_event = {
                                "stop_reason": "waiting_stdin",
                                "waiting_mechanism": "syscall_entry",
                            }
            finally:
                self._delete_breakpoint_quiet(stdin_catch_bp_id)
            return self._build_snapshot(
                profile=profile,
                full_regs=full_regs,
                include=include,
                verbose_on_wait=verbose_on_wait,
            )

        if self.state.stop_event.is_set():
            return _finish()
        return AsyncWaitToken(_finish)

    def _format_location_for_gdb(
        self,
        location: str | int,
        mappings: list[dict[str, Any]] | None = None,
        bases: dict[str, int] | None = None,
        *,
        watch: bool = False,
    ) -> str:
        text = str(location).strip()
        try:
            addr = location if isinstance(location, int) else int(text, 0)
        except ValueError:
            module_symbol = parse_module_symbol(text)
            if (
                module_symbol is not None
                and module_symbol[0] == "pie"
                and not watch
                and self.state.session_mode == "launch"
                and not fb.is_process_alive()
            ):
                _, symbol, offset = module_symbol
                if offset == 0:
                    return symbol
                sign = "+" if offset > 0 else "-"
                return f"*((char *)&'{symbol}' {sign} {hex(abs(offset))})"
            if parse_symbolic_base(text) or module_symbol is not None:
                addr = self._resolve_addr(text, mappings, bases)
            elif watch:
                return str(location)
            else:
                # Keep GDB linespecs, including pending symbols and file:line locations.
                expr = text.removeprefix("*").strip()
                mappings = pwn.get_vmmap() if mappings is None else mappings
                bases = self._get_bases(mappings) if bases is None else bases
                expanded = self._expand_addr_expr(expr, mappings, bases)
                if expanded == expr:
                    return text
                addr = self._resolve_addr(expanded, mappings, bases)
        if watch:
            word_type = "unsigned int" if fb.get_arch_info()["ptrsize"] == 4 else "unsigned long"
            return f"*({word_type}*){hex(addr)}"
        return f"*{hex(addr)}"

    @staticmethod
    def _breakpoint_address(bp: gdb.Breakpoint) -> int | None:
        address = re.fullmatch(r"\*(0x[0-9a-fA-F]+)", bp.location or "")
        if address:
            return int(address[1], 16)
        try:
            locations = bp.locations
            if len(locations) == 1 and locations[0].address is not None:
                return int(locations[0].address)
        except (AttributeError, RuntimeError, gdb.error):
            pass
        return None

    def _list_breakpoints(
        self,
        mappings: list[dict[str, Any]] | None = None,
        bases: dict[str, int] | None = None,
    ) -> list[dict[str, Any]]:
        bps = gdb.breakpoints() or ()
        if not bps:
            return []
        mappings = pwn.get_vmmap() if mappings is None else mappings
        bases = self._get_bases(mappings) if bases is None else bases
        items: list[dict[str, Any]] = []
        for bp in bps:
            item = {
                "id": bp.number,
                "type": bp.type,
                "enabled": bool(bp.enabled),
                "location": bp.location or bp.expression,
                "condition": bp.condition,
                "hit_count": bp.hit_count,
                "temporary": bool(bp.temporary),
            }
            addr = self._breakpoint_address(bp)
            if addr is not None:
                item["symbolic"] = format_offset(addr, bases, mappings)
            items.append(item)
        return items

    def handle_breakpoints(self, params: dict[str, Any]) -> dict[str, Any]:
        action = str(params.get("action") or "list")
        if action == "list":
            return {"breakpoints": self._list_breakpoints()}

        if action == "add":
            specs = params.get("specs") or []
            added: list[dict[str, Any]] = []
            mappings = pwn.get_vmmap()
            bases = self._get_bases(mappings)
            for spec in specs:
                kind = str(spec.get("kind") or "breakpoint")
                loc = spec.get("location")
                condition = spec.get("condition")
                temporary = bool(spec.get("temporary", False))
                if loc is None or loc == "":
                    raise ValueError("Breakpoint spec missing 'location'")

                if kind == "breakpoint":
                    gdb_loc = self._format_location_for_gdb(loc, mappings, bases)
                    bp = gdb.Breakpoint(gdb_loc, type=gdb.BP_BREAKPOINT, temporary=temporary)
                elif kind in ("watch", "rwatch", "awatch"):
                    wp_map = {
                        "watch": gdb.WP_WRITE,
                        "rwatch": gdb.WP_READ,
                        "awatch": gdb.WP_ACCESS,
                    }
                    gdb_loc = self._format_location_for_gdb(loc, mappings, bases, watch=True)
                    bp = gdb.Breakpoint(gdb_loc, type=gdb.BP_WATCHPOINT, wp_class=wp_map[kind])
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
                item = {
                    "id": bp.number,
                    "enabled": bool(bp.enabled),
                    "location": bp.location or bp.expression,
                    "condition": bp.condition,
                    "temporary": bool(bp.temporary),
                }
                if kind == "breakpoint" and (addr := self._breakpoint_address(bp)) is not None:
                    item["resolved_addr"] = hex(addr)
                    item["symbolic"] = format_offset(addr, bases, mappings)
                added.append(item)
            return {"added": added, "breakpoints": self._list_breakpoints(mappings, bases)}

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
            mappings = pwn.get_vmmap()
            bases = self._get_bases(mappings)
            for loc in locations:
                gdb_loc = self._format_location_for_gdb(loc, mappings, bases)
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

    def handle_heap_trace(self, params: dict[str, Any]) -> dict[str, Any] | AsyncWaitToken:
        """Trace malloc/calloc/realloc/free calls with sizes, returned pointers, callers, and tcache counts."""
        max_events = max(1, min(int(params.get("max_events") or 50), 500))
        start_action = str(params.get("start_action") or "continue")
        skip_loader = bool(params.get("skip_loader", True))
        caller_filter = params.get("caller_filter")
        ops_req = params.get("ops") or ["malloc", "calloc", "realloc", "free"]
        ops = [str(o) for o in ops_req if str(o) in ("malloc", "calloc", "realloc", "free")]
        if not ops:
            raise ValueError("'ops' must include at least one of malloc, calloc, realloc, free")

        events: list[dict[str, Any]] = []
        created_bps: list[gdb.Breakpoint] = []
        finish_bps: list[gdb.FinishBreakpoint] = []
        skipped_loader = 0
        skipped_by_filter = 0
        ptrsize = int(fb.get_arch_info()["ptrsize"])
        endian = str(fb.get_arch_info()["endian"])

        def _is_loader_obj(objfile: str) -> bool:
            bname = objfile.rsplit("/", 1)[-1].lower()
            return bname.startswith(("ld-linux", "ld-"))

        def _objfile_for_pc(pc_val: int | None, mappings: list[dict[str, Any]]) -> str:
            if pc_val is None:
                return ""
            for m in mappings:
                if m["start"] <= pc_val < m["end"]:
                    return str(m.get("objfile") or "")
            return ""

        def _addr_in_mappings(val: int, mappings: list[dict[str, Any]]) -> bool:
            for m in mappings:
                if m["start"] <= val < m["end"]:
                    return True
            return False

        def _is_plausible_alloc_size(val: int | None, mappings: list[dict[str, Any]]) -> bool:
            if val is None or val < 0 or val >= (1 << 36):
                return False
            if val >= 0x10000 and _addr_in_mappings(val, mappings):
                return False
            return True

        def _build_caller_matcher(pattern: Any) -> Any:
            if pattern is None:
                return None
            pat = str(pattern).strip()
            if not pat:
                return None
            pat_low = pat.lower()
            has_glob = ("*" in pat or "?" in pat) and not any(
                tok in pat for tok in (".*", ".+", "^", "$", "(", ")", "[", "]", "|", "\\")
            )
            regex_obj = None
            if not has_glob:
                try:
                    regex_obj = re.compile(pat, re.IGNORECASE)
                except re.error:
                    regex_obj = None

            def _match(caller_str: str | None, caller_obj: str) -> bool:
                cands = [caller_str or ""]
                if caller_obj:
                    cands.append(caller_obj)
                    bname = caller_obj.rsplit("/", 1)[-1]
                    if bname and bname != caller_obj:
                        cands.append(bname)
                for cand in cands:
                    cand_low = cand.lower()
                    if pat_low in cand_low:
                        return True
                    if has_glob and fnmatch.fnmatchcase(cand_low, pat_low):
                        return True
                    if regex_obj is not None and regex_obj.search(cand) is not None:
                        return True
                return False

            return _match

        caller_matcher = _build_caller_matcher(caller_filter)

        def _read_arg(idx: int) -> int | None:
            regs = fb.get_registers()
            # x86_64 SysV ABI: rdi, rsi, rdx; aarch64: x0, x1, x2
            if "rdi" in regs:
                names = ("rdi", "rsi", "rdx")
            else:
                names = ("x0", "x1", "x2")
            return regs.get(names[idx]) if idx < len(names) else None

        def _read_ret() -> int | None:
            regs = fb.get_registers()
            if "rax" in regs:
                return regs.get("rax")
            return regs.get("x0")

        def _caller_info(mappings: list[dict[str, Any]]) -> tuple[str | None, str]:
            try:
                f = gdb.selected_frame().older()
                if f is None:
                    return None, ""
                pc = int(f.pc())
                bases = self._get_bases(mappings)
                loc = format_offset(pc, bases, mappings)
                name = f.name()
                summary = f"{loc} ({name})" if name else loc
                return summary, _objfile_for_pc(pc, mappings)
            except Exception:
                return None, ""

        cached_glibc_ver: str | None = None
        cached_has_tcache: bool | None = None
        cached_libc_key: tuple[str, ...] | None = None

        def _resolve_glibc_tcache(mappings: list[dict[str, Any]] | None = None) -> tuple[str | None, bool]:
            nonlocal cached_glibc_ver, cached_has_tcache, cached_libc_key
            libc_key = tuple(
                sorted(
                    {
                        str(m.get("objfile") or "")
                        for m in (mappings or [])
                        if (m.get("objfile") or "").rsplit("/", 1)[-1].lower().startswith(("libc.so", "libc-"))
                    }
                )
            )
            if cached_has_tcache is not None and (cached_glibc_ver is not None or libc_key == cached_libc_key):
                return cached_glibc_ver, cached_has_tcache
            from agentic_pwndbg.bridge import heap_nosym as nosym

            ver = pwn._detect_glibc_version()
            if ver is None and mappings:
                for m in mappings:
                    obj = m.get("objfile") or ""
                    base = obj.rsplit("/", 1)[-1]
                    if base.lower().startswith(("libc.so", "libc-")):
                        mv = re.search(r"libc-(\d+\.\d+(?:[-.\w]+)?)", base)
                        if mv:
                            ver = mv.group(1)
                            break
            has_tc = nosym.has_tcache_support(ver)
            if ver is not None or libc_key:
                cached_glibc_ver = ver
                cached_has_tcache = has_tc
                cached_libc_key = libc_key
            return ver, has_tc

        def _tcache_idx_for_size(
            chunk_size: int | None, mappings: list[dict[str, Any]] | None = None
        ) -> int | None:
            _, has_tc = _resolve_glibc_tcache(mappings)
            if not has_tc:
                return None
            if chunk_size is None or chunk_size < 2 * ptrsize:
                return None
            step = 2 * ptrsize
            idx = (chunk_size - 2 * step) // step
            return idx if 0 <= idx < 64 else None

        def _tcache_count_for_idx(idx: int | None) -> int | None:
            """Read live tcache count directly via `/proc/<pid>/maps` + `fb.read_memory` (safe inside Breakpoint.stop)."""
            if idx is None:
                return None
            try:
                from agentic_pwndbg.bridge import heap_nosym as nosym

                mappings = fb.get_vmmap()
                glibc_ver, has_tc = _resolve_glibc_tcache(mappings)
                if not has_tc:
                    return None
                hr = pwn._find_heap_region(mappings)
                if hr is None:
                    return None
                tc = nosym.inspect_tcache(
                    fb.read_memory,
                    hr[0],
                    hr[1],
                    glibc_version=glibc_ver,
                    ptrsize=ptrsize,
                    endian=endian,
                    include_empty=True,
                    vma_starts=hr[2],
                )
                for b in tc.get("bins", []):
                    if b.get("idx") == idx:
                        return int(b.get("count", 0))
            except Exception:
                pass
            return None

        class _AllocFinishBp(gdb.FinishBreakpoint):
            def __init__(self, record: dict[str, Any], *, read_ptmalloc_meta: bool = True) -> None:
                super().__init__(gdb.selected_frame(), internal=True)
                self.record = record
                self.read_ptmalloc_meta = read_ptmalloc_meta

            def stop(self) -> bool:
                ret = _read_ret()
                self.record["ptr"] = hex(ret) if ret is not None else None
                if self.read_ptmalloc_meta and ret and ret > 0x1000:
                    try:
                        hdr = fb.read_memory(ret - ptrsize, ptrsize)
                        csize = int.from_bytes(hdr, endian) & ~7
                        self.record["chunk_size"] = hex(csize)
                        tidx = _tcache_idx_for_size(csize)
                        if tidx is not None:
                            self.record["tcache_idx"] = tidx
                            tcnt = _tcache_count_for_idx(tidx)
                            if tcnt is not None:
                                self.record["tcache_count_after"] = tcnt
                    except Exception:
                        pass
                return len(events) >= max_events

        class _FreeFinishBp(gdb.FinishBreakpoint):
            def __init__(self, record: dict[str, Any], tidx: int | None) -> None:
                super().__init__(gdb.selected_frame(), internal=True)
                self.record = record
                self.tidx = tidx

            def stop(self) -> bool:
                if self.tidx is not None:
                    tcnt = _tcache_count_for_idx(self.tidx)
                    if tcnt is not None:
                        self.record["tcache_count_after"] = tcnt
                return len(events) >= max_events

        class _HeapOpBp(gdb.Breakpoint):
            def __init__(self, spec: str, op_name: str) -> None:
                super().__init__(spec, type=gdb.BP_BREAKPOINT, internal=True)
                self.op_name = op_name

            def stop(self) -> bool:
                nonlocal skipped_loader, skipped_by_filter
                if len(events) >= max_events:
                    return True
                # Skip PLT trampoline stubs so each malloc/free call is recorded once at the real implementation
                try:
                    cur_frame = gdb.selected_frame()
                    cur_name = cur_frame.name() or ""
                    if cur_name.endswith("@plt"):
                        return False
                    cur_pc = int(cur_frame.pc())
                except Exception:
                    cur_pc = None

                mappings = fb.get_vmmap()
                cur_obj = _objfile_for_pc(cur_pc, mappings)
                cur_is_loader = bool(cur_obj and _is_loader_obj(cur_obj))
                if skip_loader and cur_is_loader:
                    skipped_loader += 1
                    return False

                caller_str, caller_obj = _caller_info(mappings)
                caller_is_loader = bool(caller_obj and _is_loader_obj(caller_obj))
                if skip_loader and caller_is_loader:
                    skipped_loader += 1
                    return False
                if caller_matcher is not None and not caller_matcher(caller_str, caller_obj):
                    skipped_by_filter += 1
                    return False

                is_loader_event = cur_is_loader or caller_is_loader
                rec: dict[str, Any] = {
                    "seq": len(events) + 1,
                    "op": self.op_name,
                    "caller": caller_str,
                }
                if is_loader_event:
                    rec["loader_internal"] = True
                    if cur_is_loader and (
                        cur_name.startswith("__minimal_") or "rtld" in cur_name.lower()
                    ):
                        rec["allocator"] = "rtld_minimal"

                if not cur_is_loader:
                    _resolve_glibc_tcache(mappings)

                if self.op_name == "malloc":
                    sz = _read_arg(0)
                    if cur_is_loader:
                        if _is_plausible_alloc_size(sz, mappings):
                            rec["size"] = hex(sz)
                        else:
                            rec["args_note"] = "rtld internal allocator (size omitted: non-standard ABI/prologue)"
                    else:
                        rec["size"] = hex(sz) if sz is not None else None
                    events.append(rec)
                    try:
                        finish_bps.append(_AllocFinishBp(rec, read_ptmalloc_meta=not cur_is_loader))
                    except Exception:
                        pass
                elif self.op_name == "calloc":
                    nmemb = _read_arg(0)
                    elem_sz = _read_arg(1)
                    if cur_is_loader:
                        if (
                            _is_plausible_alloc_size(nmemb, mappings)
                            and _is_plausible_alloc_size(elem_sz, mappings)
                            and nmemb is not None
                            and elem_sz is not None
                            and nmemb * elem_sz < (1 << 36)
                        ):
                            rec["nmemb"] = nmemb
                            rec["elem_size"] = hex(elem_sz)
                            rec["size"] = hex(nmemb * elem_sz)
                        else:
                            rec["args_note"] = "rtld internal allocator (args omitted: non-standard ABI/prologue)"
                    else:
                        nm = nmemb or 0
                        es = elem_sz or 0
                        rec["nmemb"] = nm
                        rec["elem_size"] = hex(es)
                        if nm < (1 << 40) and es < (1 << 40):
                            rec["size"] = hex(nm * es)
                    events.append(rec)
                    try:
                        finish_bps.append(_AllocFinishBp(rec, read_ptmalloc_meta=not cur_is_loader))
                    except Exception:
                        pass
                elif self.op_name == "realloc":
                    old_ptr = _read_arg(0)
                    sz = _read_arg(1)
                    rec["old_ptr"] = hex(old_ptr) if old_ptr is not None else None
                    if cur_is_loader:
                        if _is_plausible_alloc_size(sz, mappings):
                            rec["size"] = hex(sz)
                        else:
                            rec["args_note"] = "rtld internal allocator (size omitted: non-standard ABI/prologue)"
                    else:
                        rec["size"] = hex(sz) if sz is not None else None
                    events.append(rec)
                    try:
                        finish_bps.append(_AllocFinishBp(rec, read_ptmalloc_meta=not cur_is_loader))
                    except Exception:
                        pass
                elif self.op_name == "free":
                    ptr = _read_arg(0)
                    rec["ptr"] = hex(ptr) if ptr is not None else None
                    tidx = None
                    if not cur_is_loader and ptr and ptr > 0x1000:
                        try:
                            hdr = fb.read_memory(ptr - ptrsize, ptrsize)
                            csize = int.from_bytes(hdr, endian) & ~7
                            rec["chunk_size"] = hex(csize)
                            tidx = _tcache_idx_for_size(csize, mappings)
                            if tidx is not None:
                                rec["tcache_idx"] = tidx
                        except Exception:
                            pass
                    events.append(rec)
                    if tidx is not None:
                        try:
                            finish_bps.append(_FreeFinishBp(rec, tidx))
                        except Exception:
                            pass
                return len(events) >= max_events and self.op_name == "free" and rec.get("tcache_idx") is None

        def _cleanup_and_build() -> dict[str, Any]:
            for bp in created_bps + list(finish_bps):
                try:
                    if bp.is_valid():
                        bp.delete()
                except Exception:
                    pass
            alive = fb.is_process_alive()
            last_stop = self.state.last_stop_event
            raw_stop_reason = last_stop.get("stop_reason", "stopped")
            reason = "max_events_reached" if len(events) >= max_events else raw_stop_reason
            glibc_ver_out, has_tcache_out = _resolve_glibc_tcache(fb.get_vmmap() if alive else None)
            res: dict[str, Any] = {
                "event_count": len(events),
                "max_events": max_events,
                "stopped_reason": reason,
                "stop_reason": raw_stop_reason,
                "alive": alive,
                "inferior_pid": fb.get_inferior_pid(),
                "skip_loader": skip_loader,
                "has_tcache": has_tcache_out,
                "events": events,
            }
            if glibc_ver_out:
                res["glibc_version"] = glibc_ver_out
            if alive and reason == "signal":
                sig = last_stop.get("signal")
                if sig:
                    res["signal"] = sig
                if sig in (None, "SIGINT"):
                    waiting_hint = pwn.detect_stdin_block_hint()
                    if waiting_hint:
                        res["waiting"] = "stdin"
                        res["paused_reason"] = "waiting_stdin"
                        res["waiting_mechanism"] = "sigint_fallback"
            if skipped_loader > 0:
                res["skipped_loader"] = skipped_loader
            if caller_filter:
                res["caller_filter"] = str(caller_filter)
                res["skipped_by_filter"] = skipped_by_filter
            return res

        try:
            live = fb.is_process_alive()
            mappings_now = fb.get_vmmap() if (live and start_action != "run") else []
            for op in ops:
                spec = op
                if live and start_action != "run":
                    # Pin exact `*addr` for verified allocator entry points (preserving ABI regs on local,
                    # remote, and custom-allocator targets), but fall back to symbolic `op` when `&op`
                    # resolves to a PLT stub or dynamic loader (`ld.so`) before libc loads.
                    try:
                        addr = _gdb_eval_int(f"&{op}")
                        if addr > 0x1000:
                            obj = _objfile_for_pc(addr, mappings_now)
                            sym_info = ""
                            try:
                                sym_info = fb.strip_ansi(gdb.execute(f"info symbol {hex(addr)}", to_string=True))
                            except Exception:
                                pass
                            sym_low = sym_info.lower()
                            is_plt = "@plt" in sym_low or "section .plt" in sym_low
                            is_ld = _is_loader_obj(obj) or "ld-linux" in sym_low
                            if not is_plt and not is_ld and "no symbol matches" not in sym_low:
                                spec = f"*{hex(addr)}"
                    except Exception:
                        spec = op
                created_bps.append(_HeapOpBp(spec, op))

            self.state.exited = False
            self.state.last_stop_event = {"stop_reason": "running"}
            self.state.stop_event.clear()

            if start_action == "run" or not live:
                if live:
                    try:
                        gdb.execute("kill", to_string=True)
                    except Exception:
                        pass
                    self.state.stop_event.clear()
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
            include=params.get("include"),
            verbose_on_wait=True,
        )

    def handle_inspect_memory(self, params: dict[str, Any]) -> dict[str, Any]:
        mode = str(params.get("mode") or "telescope")
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)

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
            addr = self._resolve_addr(addr_expr, mappings, bases)

        address_info = {"address": hex(addr), "symbolic": format_offset(addr, bases, mappings)}
        if (nearest := self._nearest_symbol(addr)) is not None:
            address_info["nearest_symbol"] = nearest

        if mode == "telescope":
            count = max(1, min(int(params.get("count") or 8), 64))
            return {
                "mode": "telescope",
                **address_info,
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
            return {"mode": "hexdump", **address_info, "size": len(raw), "lines": lines}
        if mode == "raw":
            size = max(1, min(int(params.get("size") or 64), 4096))
            raw = fb.read_memory(addr, size)
            arch_info = fb.get_arch_info()
            word_size = int(arch_info.get("ptrsize") or 8)
            endian = str(arch_info.get("endian") or "little")
            words_hex = [
                hex(int.from_bytes(raw[off : off + word_size], endian))
                for off in range(0, len(raw) - (len(raw) % word_size), word_size)
            ]
            return {
                "mode": "raw",
                **address_info,
                "size": len(raw),
                "word_size": word_size,
                "endian": endian,
                "bytes_hex": raw.hex(),
                "bytes_b64": base64.b64encode(raw).decode("ascii"),
                "words_hex": words_hex,
            }
        if mode == "disasm":
            count = max(1, min(int(params.get("count") or 12), 100))
            return {
                "mode": "disasm",
                **address_info,
                "instructions": pwn.get_disasm(address=addr, after=count),
            }
        raise ValueError(f"Unsupported inspect_memory mode: {mode!r}")

    def handle_inspect_layout(self, params: dict[str, Any]) -> dict[str, Any]:
        view = str(params.get("view") or "vmmap")
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)

        if view == "bases":
            return {
                "view": "bases",
                "launched_via_loader": self.state.launched_via_loader,
                "target_binary": self.state.target_binary,
                "bases": {k: hex(v) for k, v in bases.items()},
            }

        if view == "vmmap":
            filt = params.get("filter")
            perms = params.get("perms")
            limit = max(1, min(int(params.get("limit") or 60), 200))
            filt_lower = str(filt).strip().lower() if filt else None
            exact_bracket_specials = {"heap": "[heap]", "stack": "[stack]", "vdso": "[vdso]", "vvar": "[vvar]"}
            out: list[dict[str, Any]] = []
            for m in mappings:
                obj_lower = (m["objfile"] or "").lower()
                if filt_lower:
                    if filt_lower in exact_bracket_specials:
                        if obj_lower != exact_bracket_specials[filt_lower]:
                            continue
                    elif filt_lower not in obj_lower:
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
                    addr = self._resolve_addr(expr, mappings, bases)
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
            return {
                "view": "libc",
                **pwn.get_libc_info(
                    mappings,
                    debug_path=self.state.libc_debuginfo_path,
                    build_id=self.state.libc_debuginfo_build_id,
                    local=self._has_local_module_files(),
                ),
            }

        raise ValueError(f"Unsupported inspect_layout view: {view!r}")

    def handle_inspect_heap(self, params: dict[str, Any]) -> dict[str, Any]:
        view = str(params.get("view") or "summary")
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)

        self._maybe_load_libc_debuginfo(mappings)

        addr_expr = params.get("address")
        addr: int | None = None
        if addr_expr is not None:
            addr = self._resolve_addr(addr_expr, mappings, bases)

        libc_base = bases.get("libc")
        main_arena_expr = params.get("main_arena_addr")
        main_arena_addr: int | None = None
        if main_arena_expr is not None:
            main_arena_addr = self._resolve_addr(main_arena_expr, mappings, bases)
            # Persist caller-supplied main_arena_addr for subsequent inspect_heap calls
            self.state.main_arena_addr_expr = str(main_arena_expr)
            if libc_base is not None:
                self.state.discovered_main_arena = (libc_base, main_arena_addr)
        elif self.state.main_arena_addr_expr is not None:
            try:
                main_arena_addr = self._resolve_addr(self.state.main_arena_addr_expr, mappings, bases)
            except Exception:
                main_arena_addr = None
        elif (
            self.state.discovered_main_arena is not None
            and libc_base is not None
            and self.state.discovered_main_arena[0] == libc_base
        ):
            main_arena_addr = self.state.discovered_main_arena[1]

        heap_start_val = (
            self._resolve_addr(params["heap_start"], mappings, bases)
            if params.get("heap_start") is not None
            else None
        )
        heap_end_val = (
            self._resolve_addr(params["heap_end"], mappings, bases)
            if params.get("heap_end") is not None
            else None
        )

        if view == "diff":
            from agentic_pwndbg.bridge import heap_nosym as nosym

            diff_from = params.get("diff_from") or params.get("checkpoint")
            if not diff_from or str(diff_from) not in self.state.heap_snapshots:
                return {
                    "supported": True,
                    "error": f"Unknown heap snapshot id: {diff_from!r}",
                    "available_snapshots": sorted(self.state.heap_snapshots.keys()),
                    "hint": "Call inspect_heap(view='chunks' or 'tcache', save_snapshot=true) first.",
                }
            old_snap = self.state.heap_snapshots[str(diff_from)]
            cur_chunks = pwn.inspect_heap(view="chunks", limit=512, offset=0)
            cur_tcache = pwn.inspect_heap(view="tcache", include_empty=False)
            new_snap = {
                "chunks": cur_chunks.get("chunks", []),
                "tcache": cur_tcache.get("tcache", {}),
            }
            diff_res = nosym.diff_heap_snapshots(old_snap, new_snap)
            out: dict[str, Any] = {
                "supported": True,
                "view": "diff",
                "diff_from": str(diff_from),
                **diff_res,
            }
            snap_req = params.get("save_snapshot")
            if snap_req is True or isinstance(snap_req, str):
                snap_id = self._save_heap_snapshot(snap_req, new_snap)
                out["snapshot_id"] = snap_id
            return out

        res = pwn.inspect_heap(
            view=view,
            address=addr,
            bin_types=params.get("bin_types"),
            limit=max(1, min(int(params.get("limit") or 32), 256)),
            offset=max(0, int(params.get("offset") or 0)),
            main_arena_addr=main_arena_addr,
            symbol_files=params.get("symbol_files"),
            heap_start=heap_start_val,
            heap_end=heap_end_val,
            include_empty=bool(params.get("include_empty", False)),
            table_count=int(params.get("table_count") or 16),
            stride=int(params["stride"]) if params.get("stride") is not None else None,
            field_offset=int(params.get("field_offset") or 0),
        )

        if libc_base is not None and isinstance(res.get("main_arena"), str):
            try:
                self.state.discovered_main_arena = (libc_base, int(res["main_arena"], 16))
            except Exception:
                pass

        snap_req = params.get("save_snapshot")
        if (snap_req is True or isinstance(snap_req, str)) and res.get("initialized", True) and not res.get("error"):
            snap_chunks = res.get("chunks") if view == "chunks" else pwn.inspect_heap(view="chunks", limit=512).get("chunks", [])
            snap_tcache = res.get("tcache") if view == "tcache" else pwn.inspect_heap(view="tcache").get("tcache", {})
            snap_id = self._save_heap_snapshot(
                snap_req,
                {"chunks": snap_chunks or [], "tcache": snap_tcache or {}},
            )
            res["snapshot_id"] = snap_id
        return res

    def _save_heap_snapshot(self, label: Any, snap: dict[str, Any]) -> str:
        if isinstance(label, str) and label.strip():
            snap_id = label.strip()
        else:
            self.state.heap_snap_seq += 1
            snap_id = f"heap_{self.state.heap_snap_seq}"
        self.state.heap_snapshots[snap_id] = snap
        return snap_id

    def _eval_helper_expr(
        self, expr: str, mappings: list[dict[str, Any]], bases: dict[str, int]
    ) -> dict[str, Any] | None:
        """Evaluate composable Python/memory expressions containing u64/u32/i64/ptr_at/cstr/bytes_at/sym.

        Supports arbitrary nesting and arithmetic such as:
        - `u64(notebook[0])`
        - `u64(ptr_at('notebook', 0))`
        - `ptr_at('notebook', 0) + 0x18`
        - `bytes_at(ptr_at('notebook', 0), 8)`
        - `cstr(u64($rsp + 8))`
        """
        helper_token_re = re.compile(r"\b(u64|u32|i64|ptr_at|cstr|bytes_at|sym)\s*\(")
        if not helper_token_re.search(expr):
            return None

        arch_info = fb.get_arch_info()
        ptrsize = int(arch_info["ptrsize"])
        endian = str(arch_info["endian"])
        regs = fb.get_registers() if fb.is_process_alive() else {}

        def _to_addr(val: Any) -> int:
            if isinstance(val, int):
                return val
            if isinstance(val, str):
                s = val.strip()
                try:
                    return self._resolve_addr(s, mappings, bases)
                except (gdb.error, TypeError):
                    return _gdb_eval_int(f"&{s}")
            raise TypeError(f"Expected integer address or symbol name, got {type(val).__name__}")

        def sym(name: str) -> int:
            if parse_module_symbol(name):
                return self._resolve_addr(name, mappings, bases)
            return _gdb_eval_int(f"&{name}")

        def u64(addr: Any) -> int:
            a = _to_addr(addr)
            return int.from_bytes(pwn._read_mem_bytes(a, 8), endian, signed=False)

        def u32(addr: Any) -> int:
            a = _to_addr(addr)
            return int.from_bytes(pwn._read_mem_bytes(a, 4), endian, signed=False)

        def i64(addr: Any) -> int:
            a = _to_addr(addr)
            return int.from_bytes(pwn._read_mem_bytes(a, 8), endian, signed=True)

        def ptr_at(base_or_sym: Any, index: int = 0, byte_offset: int | None = None) -> int:
            base_addr = _to_addr(base_or_sym)
            off = byte_offset if byte_offset is not None else int(index) * ptrsize
            return int.from_bytes(pwn._read_mem_bytes(base_addr + off, ptrsize), endian, signed=False)

        def cstr(addr: Any, max_len: int = 128) -> str:
            a = _to_addr(addr)
            raw = pwn._read_mem_bytes(a, min(int(max_len), 1024))
            nul = raw.find(b"\x00")
            if nul != -1:
                raw = raw[:nul]
            return raw.decode("utf-8", errors="replace")

        def bytes_at(addr: Any, size: int = 16) -> bytes:
            a = _to_addr(addr)
            return bytes(pwn._read_mem_bytes(a, min(int(size), 512)))

        class _SymArrayProxy:
            """Lazy proxy for untyped global symbols used inside helper expressions (e.g. `notebook[0]`)."""

            def __init__(self, name: str, base_addr: int) -> None:
                self._name = name
                self._addr = base_addr

            def __getitem__(self, idx: int) -> int:
                return ptr_at(self._addr, int(idx))

            def __int__(self) -> int:
                return self._addr

            def __add__(self, other: int) -> int:
                return self._addr + int(other)

            def __sub__(self, other: int) -> int:
                return self._addr - int(other)

        # Rewrite GDB-style syntax (`$rax`, `&sym`, `*(void**)&sym`) into valid Python expressions
        py_expr = self._expand_addr_expr(expr, mappings, bases)
        # Handle simple `*(type*)&sym` or `*(type*)addr` -> `u64(&sym)` / `u64(addr)`
        py_expr = re.sub(r"\*\s*\([^)]*\*+\s*\)\s*(&?[A-Za-z0-9_$]+)", r"u64(\1)", py_expr)
        # Replace `$reg` tokens with register integer values
        def _repl_reg(m: re.Match[str]) -> str:
            rname = m.group(1)
            if rname in regs:
                return hex(regs[rname])
            return str(_gdb_eval_int(f"${rname}"))

        py_expr = re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)", _repl_reg, py_expr)
        # Replace `&symbol` with `sym('symbol')` (only unary `&`, not bitwise `a & b`)
        py_expr = re.sub(r"(?<![A-Za-z0-9_)\]])&([A-Za-z_][A-Za-z0-9_]*)", r"sym('\1')", py_expr)

        # Build dynamic namespace that resolves bare ELF/GDB symbols on lookup
        builtin_ns: dict[str, Any] = {
            "__builtins__": {
                "int": int,
                "hex": hex,
                "len": len,
                "bytes": bytes,
                "str": str,
                "min": min,
                "max": max,
            },
            "u64": u64,
            "u32": u32,
            "i64": i64,
            "ptr_at": ptr_at,
            "cstr": cstr,
            "bytes_at": bytes_at,
            "sym": sym,
        }
        class _DynamicSymNamespace(dict):
            def __missing__(self, key: str) -> Any:
                # Try resolving as a GDB variable or symbol
                try:
                    val = gdb.parse_and_eval(key)
                    t = val.type.strip_typedefs()
                    if t.code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_ENUM):
                        return int(val.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
                    if t.code == gdb.TYPE_CODE_ARRAY:
                        addr = int(val.address.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
                        return _SymArrayProxy(key, addr)
                except Exception:
                    pass
                # Untyped ELF global symbol (e.g. `notebook` in stripped/non-DWARF target)
                try:
                    addr = _gdb_eval_int(f"&{key}")
                    return _SymArrayProxy(key, addr)
                except Exception as exc:
                    if key in ("pie", "target_pie", "libc", "ld", "loader", "heap", "stack") and key in bases:
                        return bases[key]
                    raise NameError(f"Unknown symbol or variable: {key!r}") from exc

        ns = _DynamicSymNamespace(builtin_ns)
        result = eval(py_expr, builtin_ns, ns)  # noqa: S307

        if isinstance(result, _SymArrayProxy):
            result = int(result)

        if isinstance(result, (bytes, bytearray)):
            raw = bytes(result)
            return {
                "ok": True,
                "type": "bytes",
                "size": len(raw),
                "hex": raw.hex(),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in raw),
            }
        if isinstance(result, str):
            return {
                "ok": True,
                "type": "cstr",
                "value": result,
            }
        if isinstance(result, int):
            is_ptr_like = result > 0x1000
            out_dict: dict[str, Any] = {
                "ok": True,
                "type": "int",
                "value": hex(result) if expr.strip().startswith("ptr_at(") else result,
                "int": result,
                "hex": hex(result & ((1 << 64) - 1)),
            }
            if is_ptr_like and pwn.HAS_PWNDBG:
                ch = pwn.format_chain(result, limit=3)
                if ch:
                    out_dict["chain"] = ch
            return out_dict
        return {"ok": True, "type": type(result).__name__, "value": result}

    def handle_eval_batch(self, params: dict[str, Any]) -> dict[str, Any]:
        expressions = params.get("expressions") or []
        frame_idx = int(params.get("frame") or 0)
        max_depth = max(1, min(int(params.get("max_depth") or 2), 6))
        max_elements = max(1, min(int(params.get("max_elements") or 16), 128))
        auto_cast_unknown = bool(params.get("auto_cast_unknown_symbols", True))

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
            r"^\s*(x/\S*|p/\S*|info\s+|telescope\b|hexdump\b|vmmap\b|heap(?:$|\s+(?=[\w$]))|bins\b|disass\w*\b|bt\b|context\b)",
            re.IGNORECASE,
        )
        index_sym_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]\s*$")
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)
        ptrsize = int(fb.get_arch_info()["ptrsize"])
        endian = str(fb.get_arch_info()["endian"])

        results: dict[str, Any] = {}
        try:
            for expr in expressions:
                expr_s = str(expr).strip()
                if cli_cmd_re.match(expr_s) and not (expr_s == "heap" and "heap" in bases):
                    results[expr_s] = {
                        "ok": False,
                        "error": f"'{expr_s}' looks like a GDB/pwndbg CLI command, not a C/GDB expression.",
                        "hint": "Use `inspect_memory` or `exec_raw`. In `eval_batch`, use `cstr($rax)`, `u64($rsp)`, or `ptr_at('sym', 0)`.",
                    }
                    continue
                # Check compact memory helper expressions first
                try:
                    helper_res = self._eval_helper_expr(expr_s, mappings, bases)
                    if helper_res is not None:
                        results[expr_s] = helper_res
                        continue
                except Exception as exc:
                    results[expr_s] = {"ok": False, "error": str(exc)}
                    continue

                try:
                    val = gdb.parse_and_eval(self._expand_addr_expr(expr_s, mappings, bases))
                    results[expr_s] = {
                        "ok": True,
                        "type": str(val.type),
                        "value": _format_gdb_value(val, max_depth=max_depth, max_elements=max_elements),
                    }
                except Exception as exc:
                    err_msg = str(exc)
                    if "has unknown type" in err_msg:
                        # Auto-resolve `sym[idx]` as pointer array when enabled, or emit direct cast hint
                        m_idx = index_sym_re.match(expr_s)
                        if m_idx and auto_cast_unknown:
                            sym_name = m_idx.group(1)
                            idx_val = int(m_idx.group(2), 0)
                            try:
                                sym_addr = _gdb_eval_int(f"&{sym_name}")
                                slot_addr = sym_addr + idx_val * ptrsize
                                raw = pwn._read_mem_bytes(slot_addr, ptrsize)
                                ptr_val = int.from_bytes(raw, endian)
                                entry: dict[str, Any] = {
                                    "ok": True,
                                    "type": "inferred_ptr_array_elem",
                                    "inferred_cast": True,
                                    "slot_addr": hex(slot_addr),
                                    "value": hex(ptr_val),
                                    "int": ptr_val,
                                }
                                if ptr_val > 0x1000 and pwn.HAS_PWNDBG:
                                    ch = pwn.format_chain(ptr_val, limit=3)
                                    if ch:
                                        entry["chain"] = ch
                                results[expr_s] = entry
                                continue
                            except Exception:
                                pass
                        m_sym = re.search(r"'([^']+)'\s+has unknown type", err_msg)
                        sym = m_sym.group(1) if m_sym else expr_s
                        results[expr_s] = {
                            "ok": False,
                            "error": err_msg,
                            "hint": (
                                f"Symbol '{sym}' lacks DWARF type info. Use `u64(&{sym})`, `ptr_at('{sym}', 0)`, "
                                f"or `*(unsigned long*)((char*)&{sym} + 8)`."
                            ),
                        }
                    else:
                        results[expr_s] = {"ok": False, "error": err_msg}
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
