"""On-demand per-user Unix-socket daemon and auto-spawning client for `apwn`."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from agentic_pwndbg import __version__, protocol
from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.gadgets import find_gadgets as find_gadgets_service
from agentic_pwndbg.server.manager import SessionManager

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_DEFAULT_IDLE_TIMEOUT_S = 120.0
_MAX_FRAME_BYTES = 16 * 1024 * 1024


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text)


def default_idle_timeout_s() -> float:
    raw = os.environ.get("AGENTIC_PWNDBG_IDLE_TIMEOUT")
    if raw is None or not raw.strip():
        return _DEFAULT_IDLE_TIMEOUT_S
    try:
        return max(0.0, float(raw))
    except ValueError:
        return _DEFAULT_IDLE_TIMEOUT_S


def resolve_runtime_dir(runtime_dir: str | Path | None = None) -> Path:
    """Resolve the per-user runtime directory path without creating or mutating it."""
    if runtime_dir is not None:
        return Path(runtime_dir).expanduser()
    if env_dir := os.environ.get("AGENTIC_PWNDBG_SOCK_DIR"):
        return Path(env_dir).expanduser()
    if (xdg := os.environ.get("XDG_RUNTIME_DIR")) and os.path.isdir(xdg) and os.access(xdg, os.W_OK):
        return Path(xdg) / "agentic-pwndbg"
    return Path(f"/tmp/agentic-pwndbg-{os.getuid()}")


def resolve_socket_path(
    *, runtime_dir: str | Path | None = None, socket_path: str | Path | None = None
) -> Path:
    """Resolve the daemon Unix socket path without filesystem side effects."""
    if socket_path is not None:
        return Path(socket_path).expanduser()
    return resolve_runtime_dir(runtime_dir) / "daemon.sock"


def _ensure_socket_parent(sock_path: Path, *, managed_dir: bool) -> None:
    """Validate and prepare the daemon socket's parent directory.

    When `managed_dir` is True (dedicated runtime directory), creates the directory
    with mode 0700 and rejects symlinks, non-directories, wrong ownership, or
    group/world-accessible permissions. When False (custom `--socket`), avoids
    mutating the parent's permissions while still rejecting symlinks owned by
    another user or non-directories.
    """
    parent = sock_path.parent
    uid = os.getuid()
    if managed_dir:
        try:
            st = os.lstat(parent)
        except FileNotFoundError:
            os.makedirs(parent, mode=0o700, exist_ok=True)
            st = os.lstat(parent)
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"Refusing to use symlink as daemon runtime directory: {parent}")
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Daemon runtime path is not a directory: {parent}")
        if st.st_uid != uid:
            raise PermissionError(
                f"Daemon runtime directory {parent} is owned by UID {st.st_uid}, expected {uid}"
            )
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.chmod(parent, 0o700)
            st = os.lstat(parent)
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise PermissionError(
                    f"Daemon runtime directory {parent} must not be group/world-accessible"
                )
        return

    try:
        st = os.lstat(parent)
    except FileNotFoundError:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        return
    if stat.S_ISLNK(st.st_mode):
        if st.st_uid != uid:
            raise PermissionError(
                f"Refusing to use foreign symlink parent for custom socket: {parent}"
            )
        target_st = os.stat(parent)
        if not stat.S_ISDIR(target_st.st_mode):
            raise PermissionError(f"Custom socket parent is not a directory: {parent}")
        return
    if not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Custom socket parent is not a directory: {parent}")


def _remove_stale_socket_if_safe(sock_path: Path) -> None:
    """Unlink `sock_path` only after verifying it is a stale Unix socket with no live listener."""
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
        raise RuntimeError(f"Refusing to overwrite non-socket path: {sock_path}")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.5)
        probe.connect(str(sock_path))
    except (ConnectionRefusedError, FileNotFoundError):
        pass
    except OSError as exc:
        # Unexpected connect failure (e.g. permission denied or busy) — do not clobber.
        raise RuntimeError(f"Cannot safely replace existing socket at {sock_path}") from exc
    else:
        raise RuntimeError(f"Another apwn daemon is already listening on {sock_path}")
    finally:
        with contextlib.suppress(OSError):
            probe.close()
    sock_path.unlink()


def _sidecar_paths(sock_path: Path) -> tuple[Path, Path, Path, Path]:
    stem = sock_path.stem or "daemon"
    parent = sock_path.parent
    return (
        parent / f"{stem}.pid",
        parent / f"{stem}.lock",
        parent / f"{stem}.log",
        parent / f"{stem}.serve.lock",
    )


def _format_exception(
    stage: str,
    exc: Exception,
    mgr: SessionManager,
    session_id: str | None = None,
) -> dict[str, Any]:
    gdb_logs: list[str] = []
    recoverable = True
    suggested_action = "Inspect error details and retry."
    code = protocol.ERR_INTERNAL

    if isinstance(exc, KeyError):
        code = protocol.ERR_INVALID_REQUEST
        recoverable = False
        suggested_action = "Start a new session with `apwn start ...`."
    elif isinstance(exc, ValueError):
        code = protocol.ERR_INVALID_REQUEST
        suggested_action = "Check command arguments and retry."
    elif isinstance(exc, TimeoutError):
        code = protocol.ERR_TIMEOUT
        suggested_action = "Run `apwn restart` if the session is unresponsive."
    elif isinstance(exc, RuntimeError):
        code = protocol.ERR_BRIDGE_DISCONNECTED
        suggested_action = "Run `apwn restart` to auto-recover the GDB process."

    if session_id:
        with contextlib.suppress(Exception):
            sess = mgr.get_session(session_id)
            gdb_logs = [_strip_ansi(str(line)) for line in sess.recent_gdb_logs(10)]

    err: dict[str, Any] = {
        "code": code,
        "stage": stage,
        "message": _strip_ansi(str(exc)),
        "recoverable": recoverable,
        "suggested_action": suggested_action,
    }
    if isinstance(exc, KeyError):
        with contextlib.suppress(Exception):
            err["active_sessions"] = [s["session_id"] for s in mgr.list_sessions()]
    if gdb_logs:
        err["gdb_log_tail"] = gdb_logs
    return {"ok": False, "error": err}


def _recv_line(sock: socket.socket, rx_buf: bytearray, timeout_s: float) -> bytes:
    deadline = time.monotonic() + max(0.1, timeout_s)
    while True:
        nl = rx_buf.find(b"\n")
        if nl != -1:
            line = bytes(rx_buf[: nl + 1])
            del rx_buf[: nl + 1]
            return line
        if len(rx_buf) > _MAX_FRAME_BYTES:
            raise ValueError("RPC frame exceeds maximum size")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Timed out reading daemon RPC frame")
        sock.settimeout(remaining)
        chunk = sock.recv(65536)
        if not chunk:
            if rx_buf:
                line = bytes(rx_buf)
                rx_buf.clear()
                return line
            return b""
        rx_buf.extend(chunk)


def _check_same_uid(conn: socket.socket) -> bool:
    if not hasattr(socket, "SO_PEERCRED"):
        return True
    try:
        cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
        return uid == os.getuid()
    except OSError:
        return True


def _coerce_auto_run(value: Any) -> bool | str:
    if isinstance(value, bool):
        return "until_stdin" if value else "false"
    if value is None:
        return "false"
    low = str(value).strip().lower()
    if low in ("true", "1", "yes"):
        return "until_stdin"
    if low in ("false", "0", "no", "none", "off", ""):
        return "false"
    return low


def _coerce_auto_continue(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "auto"
    low = str(value).strip().lower()
    if low in ("1", "yes"):
        return "true"
    if low in ("0", "no"):
        return "false"
    return low


class DebuggerDaemon:
    """Multi-client Unix-socket NDJSON daemon owning persistent GDB sessions."""

    def __init__(
        self,
        *,
        socket_path: str | Path,
        gdb_binary: str = "gdb",
        idle_timeout_s: float | None = None,
        managed_dir: bool = False,
    ) -> None:
        self.socket_path = Path(socket_path).expanduser()
        self.pid_path, self.lock_path, self.log_path, self.serve_lock_path = _sidecar_paths(
            self.socket_path
        )
        self.gdb_binary = gdb_binary
        self.managed_dir = managed_dir
        self.idle_timeout_s = (
            default_idle_timeout_s() if idle_timeout_s is None else max(0.0, float(idle_timeout_s))
        )
        self.mgr = SessionManager(gdb_binary=gdb_binary)
        self._state_lock = threading.Lock()
        self._current_session_id: str | None = None
        self._in_flight: int = 0
        self._client_threads: set[threading.Thread] = set()
        self._started_at: float = time.monotonic()
        self._last_activity: float = self._started_at
        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None

    def _resolve_session_id(self, params: dict[str, Any]) -> str:
        explicit = params.get("session_id")
        if explicit:
            return str(explicit)
        sessions = self.mgr.list_sessions()
        active_ids = {s["session_id"] for s in sessions}
        with self._state_lock:
            if self._current_session_id in active_ids:
                return self._current_session_id
            if sessions:
                latest = max(sessions, key=lambda s: float(s.get("created_at") or 0.0))
                self._current_session_id = str(latest["session_id"])
                return self._current_session_id
        raise KeyError("No active debug session; run `apwn start ...` first.")

    def _sync_current_session_after_close(self, closed_id: str | None = None) -> None:
        sessions = self.mgr.list_sessions()
        active_ids = {s["session_id"] for s in sessions}
        with self._state_lock:
            if closed_id is not None and self._current_session_id == closed_id:
                self._current_session_id = None
            if self._current_session_id not in active_ids:
                if sessions:
                    latest = max(sessions, key=lambda s: float(s.get("created_at") or 0.0))
                    self._current_session_id = str(latest["session_id"])
                else:
                    self._current_session_id = None

    def handle_request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        sid_for_err: str | None = params.get("session_id") if isinstance(params, dict) else None
        try:
            if method == "daemon_ping":
                sessions = self.mgr.list_sessions()
                with self._state_lock:
                    cur = self._current_session_id
                return {
                    "ok": True,
                    "version": __version__,
                    "pid": os.getpid(),
                    "socket_path": str(self.socket_path),
                    "sessions": len(sessions),
                    "current_session_id": cur,
                }

            if method == "daemon_status":
                sessions = self.mgr.list_sessions()
                with self._state_lock:
                    cur = self._current_session_id
                return {
                    "ok": True,
                    "running": True,
                    "version": __version__,
                    "pid": os.getpid(),
                    "socket_path": str(self.socket_path),
                    "idle_timeout_s": self.idle_timeout_s,
                    "uptime_s": round(time.monotonic() - self._started_at, 2),
                    "current_session_id": cur,
                    "sessions": sessions,
                }

            if method == "daemon_shutdown":
                self.request_shutdown()
                self.mgr.close_all()
                with self._state_lock:
                    self._current_session_id = None
                return {"ok": True, "stopping": True, "pid": os.getpid()}

            if method == "sessions":
                sessions = self.mgr.list_sessions()
                with self._state_lock:
                    cur = self._current_session_id
                return {
                    "ok": True,
                    "daemon_running": True,
                    "current_session_id": cur,
                    "sessions": sessions,
                }

            if method == "libcs":
                return {
                    "ok": True,
                    "libcs": elf_inspect.list_available_libcs(extra_dirs=params.get("extra_dirs")),
                }

            if method == "start":
                if self._stop_event.is_set():
                    raise RuntimeError("Daemon is shutting down; cannot start a new session.")
                prebuild = bool(params.get("prebuild_gadget_index", False))
                res = self.mgr.create_session(
                    mode=str(params.get("mode") or "launch"),
                    binary=params.get("binary"),
                    target_binary=params.get("target_binary"),
                    ld_path=params.get("ld_path"),
                    library_path=params.get("library_path"),
                    libc_path=params.get("libc_path"),
                    symbol_files=params.get("symbol_files"),
                    args=params.get("args"),
                    env=params.get("env"),
                    cwd=params.get("cwd"),
                    pid=params.get("pid"),
                    pid_file=params.get("pid_file"),
                    process_name=params.get("process_name"),
                    attach_timeout_ms=int(params.get("attach_timeout_ms", 5000)),
                    driver_cmd=params.get("driver_cmd"),
                    driver_cwd=params.get("driver_cwd"),
                    driver_env=params.get("driver_env"),
                    driver_ready_regex=params.get("driver_ready_regex"),
                    driver_timeout_ms=int(params.get("driver_timeout_ms", 10000)),
                    breakpoints=params.get("breakpoints"),
                    core=params.get("core"),
                    remote=params.get("remote"),
                    gdbinit_mode=str(params.get("gdbinit_mode") or "pwndbg_only"),
                    pwndbg_path=params.get("pwndbg_path"),
                    follow_fork_mode=params.get("follow_fork_mode", "parent"),
                    detach_on_fork=params.get("detach_on_fork"),
                    ignore_signals=params.get("ignore_signals"),
                    main_arena_addr=params.get("main_arena_addr"),
                    auto_run=_coerce_auto_run(params.get("auto_run", "false")),
                    auto_run_timeout_ms=int(params.get("auto_run_timeout_ms", 10000)),
                    pty_raw=bool(params.get("pty_raw", True)),
                    gdb_binary=params.get("gdb_binary"),
                )
                if isinstance(res, dict) and res.get("session_id"):
                    sid = str(res["session_id"])
                    if self._stop_event.is_set():
                        with contextlib.suppress(Exception):
                            self.mgr.close_session(sid)
                        raise RuntimeError("Daemon shut down while session was starting.")
                    if res.get("ok"):
                        with self._state_lock:
                            self._current_session_id = sid
                        if prebuild:
                            try:
                                res["gadget_index_prebuild"] = self.mgr.schedule_gadget_prebuild(sid)
                            except Exception as exc:
                                res["gadget_index_prebuild"] = {
                                    "status": "error",
                                    "message": str(exc),
                                }
                return res

            if method == "stop_all":
                count = len(self.mgr.list_sessions())
                self.mgr.close_all()
                with self._state_lock:
                    self._current_session_id = None
                return {"ok": True, "closed_count": count}

            if method == "gadgets":
                sid = params.get("session_id")
                if sid is None and params.get("path") is None:
                    with contextlib.suppress(KeyError):
                        sid = self._resolve_session_id(params)
                sid_for_err = sid
                return find_gadgets_service(
                    self.mgr,
                    session_id=sid,
                    module=params.get("module"),
                    path=params.get("path"),
                    preset=params.get("preset"),
                    asm=params.get("asm"),
                    regex=params.get("regex"),
                    depth=int(params.get("depth", 6)),
                    terminator=str(params.get("terminator") or "ret"),
                    constraints=params.get("constraints"),
                    unique=bool(params.get("unique", True)),
                    limit=int(params.get("limit", 10)),
                    offset=int(params.get("offset", 0)),
                    detailed=bool(params.get("detailed", False)),
                    verify=bool(params.get("verify", True)),
                    semantic_timeout_ms=int(params.get("semantic_timeout_ms", 250)),
                )

            sid = self._resolve_session_id(params)
            sid_for_err = sid

            if method == "stop":
                res = self.mgr.close_session(sid)
                self._sync_current_session_after_close(sid)
                return res

            if method == "restart":
                return self.mgr.restart_session(
                    sid,
                    start_action=str(params.get("start_action") or "run"),
                    clear_breakpoints=bool(params.get("clear_breakpoints", False)),
                    profile=str(params.get("profile") or "standard"),
                    timeout_ms=int(params.get("timeout_ms", 10000)),
                    until_stdin=params.get("until_stdin"),
                    release_driver=params.get("release_driver"),
                )

            if method == "io":
                data = params.get("data")
                if data is None:
                    data = params.get("write_data")
                if data is None:
                    data = params.get("send_data")
                return self.mgr.io_interact(
                    sid,
                    data=data,
                    encoding=str(params.get("encoding") or "utf-8"),
                    append_newline=bool(params.get("append_newline", False)),
                    expect_text=params.get("expect_text"),
                    expect_regex=params.get("expect_regex"),
                    expect_b64=params.get("expect_b64"),
                    expect_timeout_ms=int(params.get("expect_timeout_ms", 3000)),
                    read_timeout_ms=int(params.get("read_timeout_ms", 100)),
                    max_bytes=int(params.get("max_bytes", 8192)),
                    auto_continue=_coerce_auto_continue(params.get("auto_continue", "auto")),
                    until_idle_ms=params.get("until_idle_ms"),
                    continue_timeout_ms=int(params.get("continue_timeout_ms", 5000)),
                    raw_mode=params.get("raw_mode"),
                )

            if method == "run":
                action = str(params.get("action") or "continue")
                timeout_ms = int(params.get("timeout_ms", 10000))
                profile = str(params.get("profile") or "standard")
                until_stdin = bool(params.get("until_stdin", False))
                release_driver = params.get("release_driver")
                if action == "restart":
                    return self.mgr.restart_session(
                        sid,
                        start_action="until_stdin" if until_stdin else "run",
                        profile=profile,
                        timeout_ms=timeout_ms,
                        until_stdin=until_stdin,
                        release_driver=release_driver,
                    )
                session = self.mgr.get_session(sid)
                return session.call(
                    protocol.METHOD_RUN,
                    {
                        "action": action,
                        "until": params.get("until"),
                        "until_pc": params.get("until_pc"),
                        "until_stdin": until_stdin,
                        "count": int(params.get("count", 1)),
                        "profile": profile,
                        "full_regs": bool(params.get("full_regs", False)),
                        "include": params.get("include"),
                        "verbose_on_wait": bool(params.get("verbose_on_wait", False)),
                    },
                    timeout_ms=timeout_ms,
                    interrupt_on_timeout=True,
                    until_output=params.get("until_output"),
                    until_output_regex=params.get("until_output_regex"),
                    until_idle_ms=params.get("until_idle_ms"),
                    release_driver=release_driver,
                )

            if method == "scenario":
                return self.mgr.run_scenario(
                    sid,
                    params.get("steps") or [],
                    stop_on_error=bool(params.get("stop_on_error", True)),
                    initial_vars=params.get("initial_vars"),
                )

            if method == "breakpoints":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_BREAKPOINTS,
                    {
                        "action": str(params.get("action") or "list"),
                        "specs": params.get("specs") or [],
                        "ids": params.get("ids") or [],
                        "enabled": bool(params.get("enabled", True)),
                    },
                )

            if method == "trace":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_TRACE,
                    {
                        "locations": params.get("locations") or [],
                        "collect": params.get("collect") or [],
                        "max_hits": int(params.get("max_hits", 20)),
                        "start_action": str(params.get("start_action") or "continue"),
                    },
                    timeout_ms=int(params.get("timeout_ms", 10000)),
                    interrupt_on_timeout=True,
                    release_driver=params.get("release_driver"),
                )

            if method == "heap_trace":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_HEAP_TRACE,
                    {
                        "max_events": int(params.get("max_events", 50)),
                        "start_action": str(params.get("start_action") or "continue"),
                        "ops": params.get("ops") or ["malloc", "calloc", "realloc", "free"],
                        "skip_loader": bool(params.get("skip_loader", True)),
                        "caller_filter": params.get("caller_filter"),
                    },
                    timeout_ms=int(params.get("timeout_ms", 10000)),
                    interrupt_on_timeout=True,
                    until_output=params.get("until_output"),
                    until_idle_ms=params.get("until_idle_ms"),
                    release_driver=params.get("release_driver"),
                )

            if method == "checkpoint":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_CHECKPOINT,
                    {
                        "action": str(params.get("action") or "list"),
                        "checkpoint_id": params.get("checkpoint_id"),
                    },
                )

            if method == "context":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_INSPECT_CONTEXT,
                    {
                        "full_regs": bool(params.get("full_regs", False)),
                        "disasm_lines": int(params.get("disasm_lines", 8)),
                        "bt_limit": int(params.get("bt_limit", 12)),
                        "source_lines": int(params.get("source_lines", 3)),
                        "include_stack": bool(params.get("include_stack", False)),
                        "stack_count": int(params.get("stack_count", 8)),
                        "include": params.get("include"),
                    },
                )

            if method == "memory":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_INSPECT_MEMORY,
                    {
                        "mode": str(params.get("mode") or "telescope"),
                        "address": params.get("address"),
                        "count": int(params.get("count", 8)),
                        "size": int(params.get("size", 64)),
                        "pattern": params.get("pattern"),
                        "pattern_type": str(params.get("pattern_type") or "string"),
                        "perms": params.get("perms"),
                        "mapping": params.get("mapping"),
                        "limit": int(params.get("limit", 50)),
                    },
                )

            if method == "layout":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_INSPECT_LAYOUT,
                    {
                        "view": str(params.get("view") or "bases"),
                        "filter": params.get("filter"),
                        "perms": params.get("perms"),
                        "addresses": params.get("addresses") or [],
                        "limit": int(params.get("limit", 60)),
                    },
                )

            if method == "heap":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_INSPECT_HEAP,
                    {
                        "view": str(params.get("view") or "summary"),
                        "address": params.get("address"),
                        "bin_types": params.get("bin_types"),
                        "limit": int(params.get("limit", 32)),
                        "offset": int(params.get("offset", 0)),
                        "main_arena_addr": params.get("main_arena_addr"),
                        "symbol_files": params.get("symbol_files"),
                        "heap_start": params.get("heap_start"),
                        "heap_end": params.get("heap_end"),
                        "save_snapshot": params.get("save_snapshot"),
                        "diff_from": params.get("diff_from"),
                        "include_empty": bool(params.get("include_empty", False)),
                        "table_count": int(params.get("table_count", 16)),
                        "stride": params.get("stride"),
                        "field_offset": int(params.get("field_offset", 0)),
                    },
                )

            if method == "eval":
                return self.mgr.get_session(sid).call(
                    protocol.METHOD_EVAL_BATCH,
                    {
                        "expressions": params.get("expressions") or [],
                        "frame": int(params.get("frame", 0)),
                        "max_depth": int(params.get("max_depth", 2)),
                        "max_elements": int(params.get("max_elements", 16)),
                        "auto_cast_unknown_symbols": bool(
                            params.get("auto_cast_unknown_symbols", True)
                        ),
                    },
                )

            if method == "raw":
                session = self.mgr.get_session(sid)
                resp = session.call(
                    protocol.METHOD_EXEC_RAW,
                    {
                        "command": params.get("command"),
                        "python_code": params.get("python_code"),
                    },
                    apply_budget=False,
                )
                if resp.get("ok", True) and isinstance(resp.get("output"), str):
                    resp["_max_chars"] = int(params.get("max_chars", 4096))
                    return session._finalize(resp, protocol.METHOD_EXEC_RAW, apply_budget=True)
                return resp

            if method == "gadget_prebuild_status":
                return {"ok": True, **self.mgr.gadget_prebuild_status(sid)}

            return {
                "ok": False,
                "error": {
                    "code": protocol.ERR_UNKNOWN_METHOD,
                    "stage": "daemon",
                    "message": f"Unknown daemon method: {method!r}",
                    "recoverable": True,
                },
            }
        except Exception as exc:
            return _format_exception(method, exc, self.mgr, session_id=sid_for_err)

    def request_shutdown(self) -> None:
        self._stop_event.set()
        sock = self._server_sock
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()

    def _handle_client(self, conn: socket.socket) -> None:
        rx_buf = bytearray()
        try:
            if not _check_same_uid(conn):
                return
            while not self._stop_event.is_set():
                try:
                    raw_line = _recv_line(conn, rx_buf, timeout_s=300.0)
                except (TimeoutError, OSError):
                    break
                if not raw_line:
                    break
                req_id = ""
                try:
                    frame = json.loads(raw_line.decode("utf-8"))
                    if not isinstance(frame, dict) or not isinstance(frame.get("method"), str):
                        raise ValueError("Invalid daemon request frame")
                    req_id = str(frame.get("id") or "")
                    method = frame["method"]
                    params = frame.get("params")
                    if params is None:
                        params = {}
                    if not isinstance(params, dict):
                        raise ValueError("'params' must be an object")
                except Exception as exc:
                    reply = {
                        "id": req_id,
                        "ok": False,
                        "error": {
                            "code": protocol.ERR_INVALID_REQUEST,
                            "stage": "daemon",
                            "message": str(exc),
                            "recoverable": True,
                        },
                    }
                else:
                    with self._state_lock:
                        self._in_flight += 1
                        self._last_activity = time.monotonic()
                    try:
                        result = self.handle_request(method, params)
                    finally:
                        with self._state_lock:
                            self._in_flight -= 1
                            self._last_activity = time.monotonic()
                    reply = {"id": req_id, **result}
                wire = (
                    json.dumps(reply, ensure_ascii=False, default=str, separators=(",", ":"))
                    + "\n"
                ).encode("utf-8")
                conn.sendall(wire)
                if reply.get("stopping"):
                    break
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()
            with self._state_lock:
                self._client_threads.discard(threading.current_thread())

    def _idle_watchdog(self) -> None:
        if self.idle_timeout_s <= 0:
            return
        interval = min(1.0, max(0.05, self.idle_timeout_s / 4.0))
        while not self._stop_event.wait(interval):
            with self._state_lock:
                busy = self._in_flight > 0
                idle_for = time.monotonic() - self._last_activity
            if busy or idle_for < self.idle_timeout_s:
                continue
            if not self.mgr.list_sessions():
                self.request_shutdown()
                return

    def serve_forever(self) -> None:
        _ensure_socket_parent(self.socket_path, managed_dir=self.managed_dir)
        serve_lock_fh = open(self.serve_lock_path, "a+", encoding="utf-8")
        try:
            try:
                fcntl.flock(serve_lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError(
                    f"Another apwn daemon is already running for {self.socket_path}"
                ) from exc

            _remove_stale_socket_if_safe(self.socket_path)

            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(self.socket_path))
            with contextlib.suppress(OSError):
                os.chmod(self.socket_path, 0o600)
            srv.listen(32)
            srv.settimeout(0.5)
            self._server_sock = srv
            self.pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")

            if threading.current_thread() is threading.main_thread():
                def _on_signal(_signum: int, _frame: Any) -> None:
                    self.request_shutdown()

                signal.signal(signal.SIGTERM, _on_signal)
                signal.signal(signal.SIGINT, _on_signal)

            watchdog = threading.Thread(
                target=self._idle_watchdog, name="apwn-idle-watchdog", daemon=True
            )
            watchdog.start()

            try:
                while not self._stop_event.is_set():
                    try:
                        conn, _ = srv.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        if self._stop_event.is_set():
                            break
                        raise
                    t = threading.Thread(
                        target=self._handle_client,
                        args=(conn,),
                        name="apwn-client",
                        daemon=True,
                    )
                    with self._state_lock:
                        self._client_threads.add(t)
                    t.start()
            finally:
                self._stop_event.set()
                with contextlib.suppress(OSError):
                    srv.close()
                self._server_sock = None
                # Wait briefly for any in-flight client handlers (e.g. concurrent `start`)
                # to finish or notice shutdown so no child GDB/driver is left orphaned.
                with self._state_lock:
                    workers = list(self._client_threads)
                deadline = time.monotonic() + 5.0
                for t in workers:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    t.join(timeout=rem)
                self.mgr.close_all()
                with contextlib.suppress(OSError):
                    if self.socket_path.exists():
                        st = os.lstat(self.socket_path)
                        if stat.S_ISSOCK(st.st_mode):
                            self.socket_path.unlink()
                with contextlib.suppress(OSError):
                    if (
                        self.pid_path.exists()
                        and self.pid_path.read_text(encoding="utf-8").strip() == str(os.getpid())
                    ):
                        self.pid_path.unlink()
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(serve_lock_fh.fileno(), fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                serve_lock_fh.close()


class DaemonClient:
    """Unix-socket client that auto-spawns `DebuggerDaemon` on demand with flock serialization."""

    def __init__(
        self,
        *,
        runtime_dir: str | Path | None = None,
        socket_path: str | Path | None = None,
        gdb_binary: str = "gdb",
        idle_timeout_s: float | None = None,
    ) -> None:
        self._managed_dir = socket_path is None
        self.socket_path = resolve_socket_path(runtime_dir=runtime_dir, socket_path=socket_path)
        self.pid_path, self.lock_path, self.log_path, _serve_lock = _sidecar_paths(self.socket_path)
        self.gdb_binary = gdb_binary
        self.idle_timeout_s = (
            default_idle_timeout_s() if idle_timeout_s is None else max(0.0, float(idle_timeout_s))
        )

    def _send_once(self, method: str, params: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        req_id = uuid.uuid4().hex
        payload = (
            json.dumps(
                {"id": req_id, "method": method, "params": params},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(min(5.0, timeout_s))
            sock.connect(str(self.socket_path))
            sock.sendall(payload)
            raw = _recv_line(sock, bytearray(), timeout_s=timeout_s)
            if not raw:
                raise RuntimeError("Daemon closed connection without returning a response")
            resp = json.loads(raw.decode("utf-8"))
            if not isinstance(resp, dict):
                raise RuntimeError(f"Unexpected daemon response: {resp!r}")
            resp.pop("id", None)
            return resp
        finally:
            with contextlib.suppress(OSError):
                sock.close()

    def _ensure_daemon_started(self, startup_timeout_s: float = 10.0) -> None:
        _ensure_socket_parent(self.socket_path, managed_dir=self._managed_dir)
        with open(self.lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                # Re-check in case another concurrent CLI process just spawned the daemon.
                with contextlib.suppress(OSError, TimeoutError, RuntimeError):
                    ping = self._send_once("daemon_ping", {}, timeout_s=1.0)
                    if ping.get("ok"):
                        return

                _remove_stale_socket_if_safe(self.socket_path)

                loc_args = (
                    ["--runtime-dir", str(self.socket_path.parent)]
                    if self._managed_dir
                    else ["--socket", str(self.socket_path)]
                )
                cmd = [
                    sys.executable,
                    "-m",
                    "agentic_pwndbg.cli",
                    *loc_args,
                    "--gdb",
                    self.gdb_binary,
                    "--idle-timeout",
                    str(self.idle_timeout_s),
                    "daemon",
                    "serve",
                ]
                with open(self.log_path, "ab") as log_fh:
                    proc = subprocess.Popen(
                        cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=log_fh,
                        stderr=log_fh,
                        start_new_session=True,
                        close_fds=True,
                    )

                deadline = time.monotonic() + startup_timeout_s
                last_err: Exception | None = None
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        tail = ""
                        with contextlib.suppress(OSError):
                            tail = self.log_path.read_text(encoding="utf-8", errors="replace")[-1000:]
                        raise RuntimeError(
                            f"Daemon exited early with code {proc.returncode}.\nLog tail:\n{tail}"
                        )
                    if self.socket_path.exists():
                        try:
                            ping = self._send_once("daemon_ping", {}, timeout_s=1.5)
                            if ping.get("ok"):
                                return
                        except Exception as exc:
                            last_err = exc
                    time.sleep(0.04)
                raise TimeoutError(
                    f"Timed out waiting for apwn daemon at {self.socket_path} ({last_err})"
                )
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        auto_start: bool = True,
        timeout_s: float = 60.0,
    ) -> dict[str, Any]:
        req_params = dict(params or {})
        try:
            return self._send_once(method, req_params, timeout_s=timeout_s)
        except (FileNotFoundError, ConnectionRefusedError):
            if not auto_start:
                return {
                    "ok": False,
                    "running": False,
                    "error": {
                        "code": "daemon_not_running",
                        "stage": method,
                        "message": f"Daemon is not running at {self.socket_path}",
                        "recoverable": True,
                    },
                }
            self._ensure_daemon_started()
            return self._send_once(method, req_params, timeout_s=timeout_s)
