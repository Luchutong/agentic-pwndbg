"""Thread-safe multi-session registry with loader detection, self-healing restart, and batch scenarios."""

from __future__ import annotations

import atexit
import os
import threading
from pathlib import Path
from typing import Any

from agentic_pwndbg import protocol
from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.session import GdbSession


def _resolve_launch_spec(
    *,
    binary: str | None,
    target_binary: str | None,
    ld_path: str | None,
    library_path: str | None,
    args: list[str] | None,
) -> tuple[str | None, str | None, list[str], str | None]:
    """Normalize direct launch vs dynamic-loader launch parameters.

    Returns `(launch_binary, resolved_target_binary, effective_args, effective_library_path)`.
    """
    raw_args = list(args or [])
    eff_lib_path = library_path

    # Case 1: Explicit `ld_path` + (`target_binary` or `binary`)
    if ld_path:
        real_target = target_binary or binary
        if not real_target:
            raise ValueError("'target_binary' or 'binary' is required when 'ld_path' is specified")
        loader_args: list[str] = []
        if eff_lib_path:
            loader_args.extend(["--library-path", eff_lib_path])
        loader_args.append(real_target)
        loader_args.extend(raw_args)
        return ld_path, real_target, loader_args, eff_lib_path

    # Case 2: User passed loader directly as `binary` with target inside `args`
    if binary and elf_inspect.is_dynamic_loader(binary):
        extracted_target, _ = elf_inspect.extract_loader_target(binary, raw_args)
        real_target = target_binary or extracted_target
        if not eff_lib_path:
            for idx, arg in enumerate(raw_args):
                if arg == "--library-path" and idx + 1 < len(raw_args):
                    eff_lib_path = raw_args[idx + 1]
                    break
                if arg.startswith("--library-path="):
                    eff_lib_path = arg.split("=", 1)[1]
                    break
        return binary, real_target, raw_args, eff_lib_path

    # Case 3: Normal direct binary launch
    return binary, target_binary or binary, raw_args, eff_lib_path


class SessionManager:
    """Manages active `GdbSession` instances keyed by `session_id`."""

    def __init__(self, *, gdb_binary: str = "gdb") -> None:
        self._gdb_binary = gdb_binary
        self._sessions: dict[str, GdbSession] = {}
        self._lock = threading.Lock()
        atexit.register(self.close_all)

    def create_session(
        self,
        *,
        mode: str = "launch",
        binary: str | None = None,
        target_binary: str | None = None,
        ld_path: str | None = None,
        library_path: str | None = None,
        symbol_files: list[str] | None = None,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        pid: int | None = None,
        core: str | None = None,
        remote: str | None = None,
        gdbinit_mode: str = "pwndbg_only",
        pwndbg_path: str | None = None,
        follow_fork_mode: str | None = None,
        detach_on_fork: bool | None = None,
        ignore_signals: list[str] | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        launch_binary, real_target, eff_args, eff_lib_path = _resolve_launch_spec(
            binary=binary,
            target_binary=target_binary,
            ld_path=ld_path,
            library_path=library_path,
            args=args,
        )

        # Resolve relative target_binary against cwd when provided
        resolved_target = real_target
        if resolved_target and cwd and not os.path.isabs(resolved_target):
            candidate = Path(cwd) / resolved_target
            if candidate.exists():
                resolved_target = str(candidate.resolve())

        target_elf_info: dict[str, Any] | None = None
        glibc_compat: dict[str, Any] | None = None
        if resolved_target and os.path.isfile(resolved_target):
            target_elf_info = elf_inspect.inspect_elf_file(resolved_target)
            if eff_lib_path:
                glibc_compat = elf_inspect.check_glibc_compatibility(resolved_target, eff_lib_path)

        session = GdbSession(
            session_id=session_id,
            gdb_binary=self._gdb_binary,
            gdbinit_mode=gdbinit_mode,
            pwndbg_path=pwndbg_path,
        )
        init_payload: dict[str, Any] = {
            "mode": mode,
            "binary": launch_binary,
            "target_binary": resolved_target,
            "symbol_files": list(symbol_files or []),
            "args": eff_args,
            "env": dict(env or {}),
            "cwd": cwd,
            "pid": pid,
            "core": core,
            "remote": remote,
            "inferior_tty": session.io.slave_path,
            "follow_fork_mode": follow_fork_mode,
            "detach_on_fork": detach_on_fork,
            "ignore_signals": list(ignore_signals) if ignore_signals else None,
        }
        # Save creation spec (minus ephemeral inferior_tty) for self-healing restarts
        session.init_params = {
            "mode": mode,
            "binary": binary,
            "target_binary": target_binary,
            "ld_path": ld_path,
            "library_path": library_path,
            "symbol_files": list(symbol_files or []),
            "args": list(args or []),
            "env": dict(env or {}),
            "cwd": cwd,
            "pid": pid,
            "core": core,
            "remote": remote,
            "gdbinit_mode": gdbinit_mode,
            "pwndbg_path": pwndbg_path,
            "follow_fork_mode": follow_fork_mode,
            "detach_on_fork": detach_on_fork,
            "ignore_signals": list(ignore_signals) if ignore_signals else None,
        }

        try:
            session.start()
            init_res = session.call(
                protocol.METHOD_INIT_TARGET,
                init_payload,
                timeout_ms=15000,
                apply_budget=False,
            )
            if not init_res.get("ok", True):
                logs = session.recent_gdb_logs()
                session.close()
                if isinstance(init_res.get("error"), dict):
                    init_res["error"].setdefault("gdb_log_tail", logs)
                return init_res
        except Exception:
            session.close()
            raise

        with self._lock:
            self._sessions[session.session_id] = session

        profile = dict(init_res.get("profile") or {})
        launched_via_loader = bool(launch_binary and elf_inspect.is_dynamic_loader(launch_binary))
        if target_elf_info and not target_elf_info.get("error"):
            if launched_via_loader:
                profile["loader_binary"] = profile.get("binary")
                profile["loader_checksec"] = profile.get("checksec", {})
                profile["binary"] = target_elf_info.get("path") or resolved_target
                if target_elf_info.get("checksec"):
                    profile["checksec"] = target_elf_info["checksec"]
                if target_elf_info.get("entry_point"):
                    profile["entry_point"] = target_elf_info["entry_point"]
            elif not profile.get("checksec") and target_elf_info.get("checksec"):
                profile["checksec"] = target_elf_info["checksec"]
            profile["target_elf"] = target_elf_info

        out: dict[str, Any] = {
            "ok": True,
            "session_id": session.session_id,
            "gdbinit_mode": gdbinit_mode,
            "pwndbg_loaded": session.pwndbg_loaded,
            "pwndbg_version": session.pwndbg_version,
            "launched_via_loader": launched_via_loader,
            "target_binary": resolved_target,
            "inferior_tty": session.io.slave_path,
            "inferior_pid": init_res.get("inferior_pid"),
            "profile": profile,
        }
        if glibc_compat is not None:
            out["glibc_compatibility"] = glibc_compat
        return out

    def restart_session(
        self,
        session_id: str,
        *,
        start_action: str = "run",
        clear_breakpoints: bool = False,
        profile: str = "standard",
        timeout_ms: int = 10000,
    ) -> dict[str, Any]:
        """Restart the inferior cleanly, or self-heal by recycling GDB if the session desynced."""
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
                    },
                    timeout_ms=timeout_ms,
                    interrupt_on_timeout=(start_action != "none"),
                )
                if res.get("ok", True):
                    res["recovered_gdb"] = False
                    return res
            except Exception:
                pass

        # Self-healing path: recycle the underlying GDB process under the same session_id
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
                "profile": recreated.get("profile", {}),
            }

        run_res = new_session.call(
            protocol.METHOD_RUN,
            {"action": start_action, "profile": profile, "full_regs": True},
            timeout_ms=timeout_ms,
            interrupt_on_timeout=True,
        )
        run_res["restarted"] = True
        run_res["recovered_gdb"] = True
        return run_res

    def run_scenario(
        self,
        session_id: str,
        steps: list[dict[str, Any]],
        *,
        stop_on_error: bool = True,
    ) -> dict[str, Any]:
        """Execute a sequence of debugging & I/O steps server-side in a single MCP turn."""
        if not isinstance(steps, list) or not steps:
            return {
                "ok": False,
                "error": {
                    "code": protocol.ERR_INVALID_REQUEST,
                    "stage": "scenario",
                    "message": "'steps' must be a non-empty list of step objects",
                    "recoverable": True,
                },
            }

        results: list[dict[str, Any]] = []
        all_ok = True

        for idx, raw_step in enumerate(steps):
            if not isinstance(raw_step, dict) or not raw_step.get("op"):
                step_out: dict[str, Any] = {
                    "step": idx,
                    "ok": False,
                    "error": {"code": protocol.ERR_INVALID_REQUEST, "message": "Step missing 'op' field"},
                }
                results.append(step_out)
                all_ok = False
                if stop_on_error:
                    break
                continue

            op = str(raw_step["op"])
            try:
                session = self.get_session(session_id)
                res = self._exec_scenario_step(session, session_id, op, raw_step)
            except Exception as exc:
                res = {
                    "ok": False,
                    "error": {
                        "code": protocol.ERR_INTERNAL,
                        "stage": f"scenario_step_{idx}:{op}",
                        "message": str(exc),
                        "recoverable": True,
                    },
                }

            step_ok = bool(res.get("ok", True))
            results.append({"step": idx, "op": op, **res})
            if not step_ok:
                all_ok = False
                if stop_on_error:
                    break

        return {
            "ok": all_ok,
            "session_id": session_id,
            "steps_executed": len(results),
            "steps_total": len(steps),
            "results": results,
        }

    def _exec_scenario_step(
        self,
        session: GdbSession,
        session_id: str,
        op: str,
        step: dict[str, Any],
    ) -> dict[str, Any]:
        if op in ("run", "start", "starti", "continue", "step_in", "step_over", "stepi", "nexti", "finish", "nextcall", "nextret", "nextsyscall"):
            return session.call(
                protocol.METHOD_RUN,
                {
                    "action": op,
                    "until": step.get("until"),
                    "count": int(step.get("count") or 1),
                    "profile": str(step.get("profile") or "minimal"),
                    "full_regs": bool(step.get("full_regs", False)),
                },
                timeout_ms=int(step.get("timeout_ms") or 10000),
                interrupt_on_timeout=True,
            )
        if op == "restart":
            return self.restart_session(
                session_id,
                start_action=str(step.get("start_action") or "run"),
                clear_breakpoints=bool(step.get("clear_breakpoints", False)),
                profile=str(step.get("profile") or "minimal"),
                timeout_ms=int(step.get("timeout_ms") or 10000),
            )
        if op == "breakpoint":
            specs = step.get("specs")
            if specs is None and step.get("location"):
                specs = [
                    {
                        "location": step["location"],
                        "kind": step.get("kind", "breakpoint"),
                        "condition": step.get("condition"),
                        "temporary": bool(step.get("temporary", False)),
                    }
                ]
            return session.call(
                protocol.METHOD_BREAKPOINTS,
                {
                    "action": str(step.get("action") or "add"),
                    "specs": specs or [],
                    "ids": step.get("ids") or [],
                    "enabled": bool(step.get("enabled", True)),
                },
            )
        if op == "send":
            data = step.get("data") if "data" in step else step.get("write_data")
            if data is None:
                raise ValueError("'send' step requires 'data' (or 'write_data')")
            written = session.io.write(
                str(data),
                encoding=step.get("encoding", "utf-8"),
                append_newline=bool(step.get("append_newline", False)),
            )
            return {"ok": True, "bytes_written": written}
        if op in ("expect", "expect_and_send"):
            exp = session.io.expect(
                expect_text=step.get("expect_text"),
                expect_regex=step.get("expect_regex"),
                expect_b64=step.get("expect_b64"),
                timeout_ms=int(step.get("timeout_ms") or step.get("expect_timeout_ms") or 3000),
                max_bytes=int(step.get("max_bytes") or 65536),
            )
            out: dict[str, Any] = {"ok": bool(exp.get("matched", False)), **exp}
            send_data = step.get("send_data") if "send_data" in step else step.get("write_data")
            if exp.get("matched") and send_data is not None:
                out["bytes_written"] = session.io.write(
                    str(send_data),
                    encoding=step.get("encoding", "utf-8"),
                    append_newline=bool(step.get("append_newline", False)),
                )
            return out
        if op == "read_io":
            delta = session.io.read_delta(
                timeout_ms=int(step.get("timeout_ms") or 100),
                max_bytes=int(step.get("max_bytes") or 8192),
            )
            return {"ok": True, **delta}
        if op == "inspect_context":
            return session.call(
                protocol.METHOD_INSPECT_CONTEXT,
                {
                    "full_regs": bool(step.get("full_regs", False)),
                    "disasm_lines": int(step.get("disasm_lines") or 8),
                    "bt_limit": int(step.get("bt_limit") or 12),
                    "source_lines": int(step.get("source_lines") or 3),
                    "include_stack": bool(step.get("include_stack", False)),
                    "stack_count": int(step.get("stack_count") or 8),
                },
            )
        if op == "inspect_memory":
            return session.call(
                protocol.METHOD_INSPECT_MEMORY,
                {
                    "mode": str(step.get("mode") or "telescope"),
                    "address": step.get("address"),
                    "count": int(step.get("count") or 8),
                    "size": int(step.get("size") or 64),
                    "pattern": step.get("pattern"),
                    "pattern_type": str(step.get("pattern_type") or "string"),
                    "perms": step.get("perms"),
                    "mapping": step.get("mapping"),
                    "limit": int(step.get("limit") or 50),
                },
            )
        if op == "inspect_layout":
            return session.call(
                protocol.METHOD_INSPECT_LAYOUT,
                {
                    "view": str(step.get("view") or "bases"),
                    "filter": step.get("filter"),
                    "perms": step.get("perms"),
                    "addresses": step.get("addresses") or [],
                    "limit": int(step.get("limit") or 60),
                },
            )
        if op == "inspect_heap":
            return session.call(
                protocol.METHOD_INSPECT_HEAP,
                {
                    "view": str(step.get("view") or "summary"),
                    "address": step.get("address"),
                    "bin_types": step.get("bin_types"),
                    "limit": int(step.get("limit") or 32),
                    "offset": int(step.get("offset") or 0),
                },
            )
        if op == "eval_batch":
            return session.call(
                protocol.METHOD_EVAL_BATCH,
                {
                    "expressions": step.get("expressions") or [],
                    "frame": int(step.get("frame") or 0),
                    "max_depth": int(step.get("max_depth") or 2),
                    "max_elements": int(step.get("max_elements") or 16),
                },
            )
        if op == "exec_raw":
            return session.call(
                protocol.METHOD_EXEC_RAW,
                {"command": step.get("command"), "python_code": step.get("python_code")},
            )
        raise ValueError(f"Unsupported scenario op: {op!r}")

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
                "healthy": s.is_healthy,
                "created_at": s.created_at,
            }
            for s in items
        ]

    def close_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            session = self._sessions.pop(session_id, None)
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
        for s in sessions:
            try:
                s.close()
            except Exception:
                pass
