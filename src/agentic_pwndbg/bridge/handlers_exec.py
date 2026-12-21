"""Target lifecycle, execution, breakpoints, and checkpoints."""

from __future__ import annotations

import os
import re
import shlex
from typing import TYPE_CHECKING, Any

import gdb

from agentic_pwndbg.bridge import gdb_fallback as fb
from agentic_pwndbg.bridge import pwndbg_adapter as pwn
from agentic_pwndbg.bridge.addr import format_offset, parse_module_symbol, parse_symbolic_base

if TYPE_CHECKING:
    from agentic_pwndbg.bridge.handlers import AsyncWaitToken


_LOADER_ENV_VARS = frozenset(
    {
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_ORIGIN_PATH",
        "LD_DYNAMIC_WEAK",
        "LD_PROFILE",
        "LD_USE_LOAD_BIAS",
        "LD_HWCAP_MASK",
        "GLIBC_TUNABLES",
        "GCONV_PATH",
    }
)


def _can_disable_startup_shell(args: list[Any]) -> bool:
    return all(
        arg and not any(ch.isspace() or ch in ("'", '"', "\\") for ch in arg)
        for arg in map(str, args)
    )


class ExecHandlersMixin:
    """Target lifecycle, execution, breakpoints, and checkpoints."""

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

        valid_env = (
            {str(k): v for k, v in env.items() if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(k))}
            if isinstance(env, dict)
            else {}
        )
        has_loader_env = any(key in _LOADER_ENV_VARS for key in valid_env)
        use_shell = True
        if mode == "launch" and has_loader_env:
            use_shell = not _can_disable_startup_shell(args)
            gdb.execute(f"set startup-with-shell {'on' if use_shell else 'off'}", to_string=True)
            if use_shell:
                # Let the shell and env start before setting variables that affect loading.
                loader_assignments = [
                    shlex.quote(f"{key}={valid_env.pop(key)}")
                    for key in list(valid_env)
                    if key in _LOADER_ENV_VARS
                ]
                wrapper = "/usr/bin/env " + " ".join(loader_assignments)
                gdb.execute(f"set exec-wrapper {wrapper}", to_string=True)
            else:
                gdb.execute("unset exec-wrapper", to_string=True)

        for k, v in valid_env.items():
            gdb.execute(f"set environment {k} = {v}", to_string=True)
        if args:
            # With no shell GDB splits on whitespace and passes quotes literally.
            arg_str = " ".join(shlex.quote(str(a)) if use_shell else str(a) for a in args)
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
        from agentic_pwndbg.bridge import handlers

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
            if isinstance(res, handlers.AsyncWaitToken):
                orig_fn = res.finalize_fn

                def _finish_restarted() -> dict[str, Any]:
                    snap = orig_fn()
                    snap["restarted"] = True
                    return snap

                return handlers.AsyncWaitToken(_finish_restarted)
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
        return handlers.AsyncWaitToken(_finish)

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

    _arm_stdin_catchpoint = _install_stdin_syscall_catchpoint

    @staticmethod
    def _delete_breakpoint_quiet(bp_id: int | None) -> None:
        if bp_id is None:
            return
        try:
            gdb.execute(f"delete breakpoints {int(bp_id)}", to_string=True)
        except Exception:
            pass

    def handle_run(self, params: dict[str, Any]) -> dict[str, Any] | AsyncWaitToken:
        from agentic_pwndbg.bridge import handlers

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
        return handlers.AsyncWaitToken(_finish)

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
        from agentic_pwndbg.bridge import handlers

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
                        values[str(expr)] = handlers._format_gdb_value(val, max_depth=1, max_elements=8)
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
        return handlers.AsyncWaitToken(_cleanup_and_build)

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
