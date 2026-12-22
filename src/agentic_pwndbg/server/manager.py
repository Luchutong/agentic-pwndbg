"""Thread-safe registry for GDB sessions and debugger workflows."""

from __future__ import annotations

import atexit
import os
import threading
import time
from typing import Any

from agentic_pwndbg import protocol
from agentic_pwndbg.server import io_interact, scenario
from agentic_pwndbg.server.attach_sync import (
    ManagedDriver,
    validate_release_driver,
    wait_for_target_pid,
)
from agentic_pwndbg.server.launch_spec import (
    _build_startup_result,
    _inspect_launch_metadata,
    _resolve_launch_spec,
    _resolve_run_mode,
    _run_initial_launch,
    _split_startup_breakpoints,
)
from agentic_pwndbg.server.session import GdbSession

# Keep the original module-level scenario imports available to callers.
_eval_data_expr = scenario.eval_data_expr
_normalize_extract_rules = scenario.normalize_extract_rules
_extract_scenario_vars = scenario.extract_scenario_vars


class SessionManager:
    """Manages active `GdbSession` instances keyed by `session_id`."""

    def __init__(self, *, gdb_binary: str = "gdb") -> None:
        self._gdb_binary = gdb_binary
        self._sessions: dict[str, GdbSession] = {}
        self._lock = threading.Lock()
        self._gadget_prebuild: dict[str, dict[str, Any]] = {}
        self._prebuild_lock = threading.Lock()
        atexit.register(self.close_all)

    def create_session(
        self,
        *,
        mode: str = "launch",
        binary: str | None = None,
        target_binary: str | None = None,
        ld_path: str | None = None,
        library_path: str | None = None,
        libc_path: str | None = None,
        symbol_files: list[str] | None = None,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        pid: int | None = None,
        pid_file: str | None = None,
        process_name: str | None = None,
        attach_timeout_ms: int = 5000,
        driver_cmd: list[str] | None = None,
        driver_cwd: str | None = None,
        driver_env: dict[str, str] | None = None,
        driver_ready_regex: str | None = None,
        driver_timeout_ms: int = 10000,
        breakpoints: list[dict[str, Any]] | None = None,
        core: str | None = None,
        remote: str | None = None,
        gdbinit_mode: str = "pwndbg_only",
        pwndbg_path: str | None = None,
        follow_fork_mode: str | None = "parent",
        detach_on_fork: bool | None = None,
        ignore_signals: list[str] | None = None,
        main_arena_addr: str | None = None,
        auto_run: bool | str = False,
        auto_run_timeout_ms: int = 10000,
        pty_raw: bool = True,
        gdb_binary: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        effective_follow_fork = follow_fork_mode or "parent"
        if effective_follow_fork not in ("parent", "child"):
            raise ValueError(
                f"Unsupported follow_fork_mode: {effective_follow_fork!r} (expected 'parent' or 'child')"
            )

        registered = False
        session = None
        try:
            session = GdbSession(
                session_id=session_id,
                gdb_binary=gdb_binary or self._gdb_binary,
                gdbinit_mode=gdbinit_mode,
                pwndbg_path=pwndbg_path,
                pty_raw=pty_raw,
            )
            (
                launch_binary,
                real_target,
                eff_args,
                eff_lib_path,
                eff_ld_path,
                loader_match_info,
            ) = _resolve_launch_spec(
                binary=binary,
                target_binary=target_binary,
                ld_path=ld_path,
                library_path=library_path,
                libc_path=libc_path,
                args=args,
                cwd=cwd,
                staging_dir=session.scratch_dir / "libstage",
            )
            run_mode = _resolve_run_mode(mode, launch_binary=launch_binary, auto_run=auto_run)
            metadata = _inspect_launch_metadata(
                launch_binary=launch_binary,
                real_target=real_target,
                cwd=cwd,
                libc_path=libc_path,
                library_path=library_path,
                eff_lib_path=eff_lib_path,
                eff_ld_path=eff_ld_path,
            )
            resolved_target = metadata.target_binary
            auto_matched_debuginfo = metadata.auto_matched_debuginfo

            init_payload: dict[str, Any] = {
                "mode": mode,
                "binary": launch_binary,
                "target_binary": resolved_target,
                "symbol_files": list(symbol_files or []),
                "libc_debuginfo_path": auto_matched_debuginfo["path"] if auto_matched_debuginfo else None,
                "libc_debuginfo_build_id": auto_matched_debuginfo.get("build_id") if auto_matched_debuginfo else metadata.libc_build_id,
                "main_arena_addr": main_arena_addr,
                "args": eff_args,
                "env": dict(env or {}),
                "cwd": cwd,
                "pid": pid,
                "core": core,
                "remote": remote,
                "inferior_tty": session.io.slave_path,
                "follow_fork_mode": effective_follow_fork,
                "detach_on_fork": detach_on_fork,
                "ignore_signals": list(ignore_signals) if ignore_signals else None,
            }
            session.init_params = {
                "mode": mode,
                "binary": binary,
                "target_binary": target_binary,
                "ld_path": ld_path,
                "library_path": library_path,
                "libc_path": libc_path,
                "symbol_files": list(symbol_files or []),
                "main_arena_addr": main_arena_addr,
                "args": list(args or []),
                "env": dict(env or {}),
                "cwd": cwd,
                "pid": pid,
                "pid_file": pid_file,
                "process_name": process_name,
                "attach_timeout_ms": attach_timeout_ms,
                "driver_cmd": list(driver_cmd) if driver_cmd is not None else None,
                "driver_cwd": driver_cwd,
                "driver_env": dict(driver_env) if driver_env is not None else None,
                "driver_ready_regex": driver_ready_regex,
                "driver_timeout_ms": driver_timeout_ms,
                "breakpoints": [dict(spec) for spec in breakpoints] if breakpoints is not None else None,
                "core": core,
                "remote": remote,
                "gdbinit_mode": gdbinit_mode,
                "pwndbg_path": pwndbg_path,
                "gdb_binary": gdb_binary,
                "pty_raw": pty_raw,
                "follow_fork_mode": effective_follow_fork,
                "detach_on_fork": detach_on_fork,
                "ignore_signals": list(ignore_signals) if ignore_signals else None,
            }

            driver = None
            if mode == "attach":
                if driver_cmd is not None:
                    driver = ManagedDriver(driver_cmd, cwd=driver_cwd or cwd, env=driver_env)
                    session.driver = driver
                    if pid is None:
                        ready = driver.wait_ready(
                            ready_regex=driver_ready_regex,
                            target_name=process_name or (os.path.basename(resolved_target) if resolved_target else None),
                            pid_file=pid_file,
                            timeout_ms=driver_timeout_ms,
                        )
                        init_payload["pid"] = ready["pid"]
                    elif driver_ready_regex is not None:
                        driver.wait_ready(
                            ready_regex=driver_ready_regex,
                            timeout_ms=driver_timeout_ms,
                            require_pid=False,
                        )
                elif pid is None and (pid_file or process_name):
                    init_payload["pid"] = wait_for_target_pid(
                        pid_file=pid_file, process_name=process_name, timeout_ms=attach_timeout_ms
                    )

            session.start()
            init_res = session.call(
                protocol.METHOD_INIT_TARGET,
                init_payload,
                timeout_ms=15000,
                apply_budget=False,
            )
            if not init_res.get("ok", True):
                if isinstance(init_res.get("error"), dict):
                    init_res["error"].setdefault("gdb_log_tail", session.recent_gdb_logs())
                return init_res

            added_breakpoints = []
            early_breakpoints, deferred_breakpoints = breakpoints, []
            if run_mode is not None and breakpoints:
                early_breakpoints, deferred_breakpoints = _split_startup_breakpoints(
                    breakpoints, executable_loaded=not metadata.launched_via_loader
                )
            if early_breakpoints is not None and (early_breakpoints or not deferred_breakpoints):
                bp_res = session.call(
                    protocol.METHOD_BREAKPOINTS,
                    {"action": "add", "specs": early_breakpoints},
                    apply_budget=False,
                )
                if not bp_res.get("ok", True):
                    return bp_res
                added_breakpoints.extend(bp_res.get("added", []))

            out = _build_startup_result(
                session,
                init_res,
                metadata,
                gdbinit_mode=gdbinit_mode,
                effective_follow_fork=effective_follow_fork,
                driver=driver,
                requested_libc=libc_path or library_path,
                eff_ld_path=eff_ld_path,
                loader_match_info=loader_match_info,
            )

            # Optional auto_run on launch so caller gets a live inferior_pid & initial prompt in 1 call
            if run_mode is not None:
                initial_run = _run_initial_launch(
                    session, out, run_mode=run_mode, auto_run_timeout_ms=auto_run_timeout_ms
                )
                out["inferior_tty_raw"] = session.io.is_raw()
                if deferred_breakpoints and initial_run.get("ok", True):
                    bp_res = session.call(
                        protocol.METHOD_BREAKPOINTS,
                        {"action": "add", "specs": deferred_breakpoints},
                        apply_budget=False,
                    )
                    if not bp_res.get("ok", True):
                        return bp_res
                    added_breakpoints.extend(bp_res.get("added", []))
            if breakpoints is not None:
                out["breakpoints"] = added_breakpoints
            with self._lock:
                self._sessions[session.session_id] = session
                registered = True
            return out
        finally:
            if session is not None and not registered:
                session.close()

    @staticmethod
    def _validate_expect_patterns(
        *,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
    ) -> None:
        io_interact.validate_expect_patterns(
            expect_text=expect_text, expect_regex=expect_regex, expect_b64=expect_b64
        )

    @staticmethod
    def _output_matches_expect(
        raw_bytes: bytes,
        *,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
    ) -> bool:
        return io_interact.output_matches_expect(
            raw_bytes, expect_text=expect_text, expect_regex=expect_regex, expect_b64=expect_b64
        )

    def io_interact(
        self,
        session_id: str,
        *,
        data: str | None = None,
        encoding: str = "utf-8",
        append_newline: bool = False,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
        expect_timeout_ms: int = 3000,
        read_timeout_ms: int = 100,
        max_bytes: int = 8192,
        auto_continue: bool | str = "auto",
        until_idle_ms: int | None = None,
        continue_timeout_ms: int = 5000,
        raw_mode: bool | None = None,
    ) -> dict[str, Any]:
        """Unified PTY interaction with `auto_continue='auto'|True|False` and structured pause diagnostics."""
        return io_interact.io_interact(
            self.get_session(session_id),
            data=data,
            encoding=encoding,
            append_newline=append_newline,
            expect_text=expect_text,
            expect_regex=expect_regex,
            expect_b64=expect_b64,
            expect_timeout_ms=expect_timeout_ms,
            read_timeout_ms=read_timeout_ms,
            max_bytes=max_bytes,
            auto_continue=auto_continue,
            until_idle_ms=until_idle_ms,
            continue_timeout_ms=continue_timeout_ms,
            raw_mode=raw_mode,
            _validate_patterns=self._validate_expect_patterns,
            _matches_expect=self._output_matches_expect,
        )

    def restart_session(
        self,
        session_id: str,
        *,
        start_action: str = "run",
        clear_breakpoints: bool = False,
        profile: str = "standard",
        timeout_ms: int = 10000,
        until_stdin: bool | None = None,
        release_driver: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Restart the inferior cleanly, or self-heal by recycling GDB if the session desynced."""
        release_spec = validate_release_driver(release_driver) if release_driver is not None else None
        effective_until_stdin = (
            True
            if start_action == "until_stdin"
            else (bool(until_stdin) if until_stdin is not None else start_action == "run")
        )
        session = self.get_session(session_id)
        if session.is_healthy:
            session.io.reset_cursor_and_drain()
            try:
                res = session.call(
                    protocol.METHOD_RESTART,
                    {
                        "start_action": start_action,
                        "clear_breakpoints": clear_breakpoints,
                        "profile": profile,
                        "until_stdin": effective_until_stdin,
                    },
                    timeout_ms=timeout_ms,
                    interrupt_on_timeout=(start_action != "none"),
                    release_driver=release_spec,
                )
                if res.get("ok", True):
                    res["recovered_gdb"] = False
                    res["stdout_offset_mode"] = "session_global"
                    return res
            except Exception:
                pass

        saved_params = dict(session.init_params)
        session.close()
        recreated = self.create_session(session_id=session_id, **saved_params)
        if not recreated.get("ok", True):
            return recreated

        new_session = self.get_session(session_id)
        if start_action == "none":
            return {
                "ok": True,
                "session_id": session_id,
                "restarted": True,
                "recovered_gdb": True,
                "alive": False,
                "stop_reason": "ready",
                "stdout_offset_mode": "reset_on_recovery",
                "profile": recreated.get("profile", {}),
            }

        run_params: dict[str, Any] = {
            "action": "run" if start_action in ("run", "until_stdin") else start_action,
            "until_stdin": effective_until_stdin if start_action in ("run", "until_stdin") else False,
            "profile": profile,
            "full_regs": True,
        }
        run_res = new_session.call(
            protocol.METHOD_RUN,
            run_params,
            timeout_ms=timeout_ms,
            interrupt_on_timeout=True,
            release_driver=release_spec,
        )
        run_res["restarted"] = True
        run_res["recovered_gdb"] = True
        run_res["stdout_offset_mode"] = "reset_on_recovery"
        return run_res

    def run_scenario(
        self,
        session_id: str,
        steps: list[dict[str, Any]],
        *,
        stop_on_error: bool = True,
        initial_vars: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a sequence of debugging, I/O, variable extraction, and assertion steps server-side."""
        return scenario.run_scenario(
            self, session_id, steps, stop_on_error=stop_on_error, initial_vars=initial_vars
        )

    def _resolve_send_payload(
        self, step: dict[str, Any], scenario_vars: dict[str, Any], *, allow_text_alias: bool = True
    ) -> tuple[str | None, str]:
        """Resolve unified data aliases (`data_expr` / `data_b64_expr` / `data` / `write_data` / `send_data` / `text`)."""
        return scenario.resolve_send_payload(step, scenario_vars, allow_text_alias=allow_text_alias)

    def _exec_scenario_step(
        self,
        session: GdbSession,
        session_id: str,
        op: str,
        step: dict[str, Any],
        scenario_vars: dict[str, Any],
        *,
        step_outputs: dict[int, bytes] | None = None,
        last_output_step: tuple[int, bytes] | None = None,
        scenario_state: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return scenario.exec_scenario_step(
            self,
            session,
            session_id,
            op,
            step,
            scenario_vars,
            step_outputs=step_outputs,
            last_output_step=last_output_step,
            scenario_state=scenario_state,
        )

    def get_session(self, session_id: str) -> GdbSession:
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise KeyError(f"Unknown debug session_id: {session_id!r}")
        return session

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._sessions.values())
        return [
            {
                "session_id": s.session_id,
                "gdbinit_mode": s.gdbinit_mode,
                "pwndbg_loaded": s.pwndbg_loaded,
                "inferior_pid": s.inferior_pid,
                "inferior_state": s.inferior_state,
                "healthy": s.is_healthy,
                "created_at": s.created_at,
            }
            for s in items
        ]

    @staticmethod
    def _snapshot_prebuild(status: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": status["status"],
            "session_id": status["session_id"],
            "depth": status["depth"],
            "targets": list(status["targets"]),
            "completed": [dict(item) for item in status["completed"]],
            "errors": [dict(item) for item in status["errors"]],
            "started_at": status["started_at"],
            "finished_at": status["finished_at"],
        }

    def schedule_gadget_prebuild(
        self,
        session_id: str,
        *,
        depth: int = 6,
        modules: tuple[str, ...] | list[str] = ("libc", "pie", "ld"),
    ) -> dict[str, Any]:
        """Build/cache gadget indexes for loaded session modules in a background thread."""
        session = self.get_session(session_id)
        if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 10:
            raise ValueError("prebuild depth must be an integer between 1 and 10")
        targets = [str(m).strip() for m in modules if str(m).strip()]
        if not targets:
            raise ValueError("prebuild modules list must not be empty")
        status: dict[str, Any] = {
            "status": "scheduled",
            "session_id": session_id,
            "depth": depth,
            "targets": targets,
            "completed": [],
            "errors": [],
            "started_at": time.time(),
            "finished_at": None,
        }
        with self._prebuild_lock:
            self._gadget_prebuild[session_id] = status
        thread = threading.Thread(
            target=self._run_gadget_prebuild,
            args=(session, status),
            name=f"gadget-prebuild-{session_id}",
            daemon=True,
        )
        with self._prebuild_lock:
            status["status"] = "running"
        thread.start()
        return self._snapshot_prebuild(status)

    def _run_gadget_prebuild(self, session: GdbSession, status: dict[str, Any]) -> None:
        from agentic_pwndbg.server.gadgets import cache as gadget_cache
        from agentic_pwndbg.server.gadgets import resolver as gadget_resolver
        from agentic_pwndbg.server.gadgets import scanner as gadget_scanner

        depth = int(status["depth"])
        try:
            for token in status["targets"]:
                if session.closed:
                    raise RuntimeError("session closed before prebuild finished")
                try:
                    warnings: list[str] = []
                    info = gadget_resolver.resolve_module(
                        session=session,
                        module=token,
                        path=None,
                        warnings=warnings,
                    )
                    gadgets, meta = gadget_cache.load_or_build(
                        info.elf,
                        depth=depth,
                        policy=gadget_scanner.DEFAULT_POLICY,
                    )
                    entry = {
                        "module": token,
                        "resolved_module": info.name,
                        "path": info.path,
                        "gadget_count": len(gadgets),
                        "cache_hit": bool(meta.get("hit")),
                        "build_depth": meta.get("build_depth"),
                    }
                    with self._prebuild_lock:
                        status["completed"].append(entry)
                except Exception as exc:
                    with self._prebuild_lock:
                        status["errors"].append({"module": token, "message": str(exc)})
            with self._prebuild_lock:
                if status["completed"] and not status["errors"]:
                    status["status"] = "completed"
                elif status["completed"]:
                    status["status"] = "completed_with_errors"
                else:
                    status["status"] = "failed"
                status["finished_at"] = time.time()
        except Exception as exc:
            with self._prebuild_lock:
                status["errors"].append({"module": "*", "message": str(exc)})
                status["status"] = "failed"
                status["finished_at"] = time.time()

    def gadget_prebuild_status(self, session_id: str) -> dict[str, Any]:
        with self._prebuild_lock:
            status = self._gadget_prebuild.get(session_id)
            if status is None:
                return {"status": "idle", "session_id": session_id}
            return self._snapshot_prebuild(status)

    def close_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            session = self._sessions.pop(session_id, None)
        with self._prebuild_lock:
            self._gadget_prebuild.pop(session_id, None)
        if session is None:
            return {
                "ok": False,
                "error": {
                    "code": protocol.ERR_INVALID_REQUEST,
                    "stage": "debug_stop",
                    "message": f"Unknown debug session_id: {session_id!r}",
                    "recoverable": False,
                },
            }
        session.close()
        return {"ok": True, "session_id": session_id, "closed": True}

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        with self._prebuild_lock:
            self._gadget_prebuild.clear()
        for s in sessions:
            try:
                s.close()
            except Exception:
                pass
