"""Thread-safe multi-session registry with automatic process cleanup."""

from __future__ import annotations

import atexit
import threading
from typing import Any

from agentic_pwndbg import protocol
from agentic_pwndbg.server.session import GdbSession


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
    ) -> dict[str, Any]:
        session = GdbSession(
            gdb_binary=self._gdb_binary,
            gdbinit_mode=gdbinit_mode,
            pwndbg_path=pwndbg_path,
        )
        try:
            session.start()
            init_res = session.call(
                protocol.METHOD_INIT_TARGET,
                {
                    "mode": mode,
                    "binary": binary,
                    "args": args or [],
                    "env": env or {},
                    "cwd": cwd,
                    "pid": pid,
                    "core": core,
                    "remote": remote,
                    "inferior_tty": session.io.slave_path,
                    "follow_fork_mode": follow_fork_mode,
                    "detach_on_fork": detach_on_fork,
                    "ignore_signals": ignore_signals,
                },
                timeout_ms=15000,
                apply_budget=False,
            )
            if not init_res.get("ok", True):
                session.close()
                return init_res
        except Exception:
            session.close()
            raise

        with self._lock:
            self._sessions[session.session_id] = session

        return {
            "ok": True,
            "session_id": session.session_id,
            "gdbinit_mode": gdbinit_mode,
            "pwndbg_loaded": session.pwndbg_loaded,
            "pwndbg_version": session.pwndbg_version,
            "inferior_tty": session.io.slave_path,
            "inferior_pid": init_res.get("inferior_pid"),
            "profile": init_res.get("profile", {}),
        }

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
                "created_at": s.created_at,
            }
            for s in items
        ]

    def close_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            session = self._sessions.pop(session_id, None)
        if session is None:
            return {"ok": False, "error": f"Unknown debug session_id: {session_id!r}"}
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
