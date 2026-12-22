"""Outer GDB supervisor session: subprocess lifecycle, Unix socket RPC, PTY I/O, and timeout->SIGINT."""

from __future__ import annotations

import base64
import collections
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from agentic_pwndbg import protocol
from agentic_pwndbg.server.attach_sync import (
    ManagedDriver,
    fire_driver_release,
    is_pid_alive,
    is_pid_stopped,
    validate_release_driver,
    wait_until_inferior_resumed,
)
from agentic_pwndbg.server.budget import apply_response_budget, apply_text_budget
from agentic_pwndbg.server.inferior_io import InferiorIO

_PWNDBG_SYSTEM_CANDIDATE_PATHS = (
    Path("/usr/share/pwndbg/gdbinit.py"),
    Path("/opt/pwndbg/gdbinit.py"),
    Path("/usr/local/share/pwndbg/gdbinit.py"),
)
_EXEC_METHODS = (
    protocol.METHOD_RUN,
    protocol.METHOD_RESTART,
    protocol.METHOD_TRACE,
    protocol.METHOD_HEAP_TRACE,
)


_GDB_SOURCE_RE = re.compile(r"^so(?:u(?:r(?:c(?:e)?)?)?)?\s+(?:(?:-[sv])\s+)*(.+?)\s*$", re.IGNORECASE)


def _looks_like_pwndbg_gdbinit(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    if "pwndbg" in resolved.name.lower() or "pwndbg" in path.name.lower():
        return True
    if resolved.name == "gdbinit.py":
        if "pwndbg" in resolved.parent.name.lower() or "pwndbg" in path.parent.name.lower():
            return True
        if (resolved.parent / "pwndbg").is_dir():
            return True
    return False


def _parse_gdbinit_pwndbg_paths(gdbinit_file: Path, *, max_depth: int = 2) -> list[Path]:
    """Extract pwndbg `gdbinit.py` paths referenced by `source` directives in a gdbinit file."""
    found: list[Path] = []
    visited: set[Path] = set()

    def _scan(cfg_path: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            key = cfg_path.resolve()
        except OSError:
            return
        if key in visited or not cfg_path.is_file():
            return
        visited.add(key)
        try:
            if cfg_path.stat().st_size > 256 * 1024:
                return
            text = cfg_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            m = _GDB_SOURCE_RE.match(line)
            if not m:
                continue
            target_raw = m.group(1).strip()
            if len(target_raw) >= 2 and target_raw[0] == target_raw[-1] and target_raw[0] in ("'", '"'):
                target_raw = target_raw[1:-1]
            if not target_raw:
                continue
            try:
                target = Path(target_raw).expanduser()
            except RuntimeError:
                # Unresolvable `~unknown-user/...` directive — skip safely.
                continue
            if not target.is_absolute():
                # GDB resolves relative `source` paths from its runtime CWD, not the gdbinit dir.
                continue
            if _looks_like_pwndbg_gdbinit(target):
                found.append(target)
            elif target.is_file() and depth < max_depth:
                _scan(target, depth + 1)

    _scan(gdbinit_file, 0)
    return found


def _discover_pwndbg_from_user_gdbinit() -> list[Path]:
    home = Path.home()
    # Follow GDB's actual user-init lookup precedence: XDG config first, then ~/.gdbinit.
    xdg = os.environ.get("XDG_CONFIG_HOME")
    xdg_init = (Path(xdg).expanduser() if xdg else home / ".config") / "gdb" / "gdbinit"
    gdbinit_files: list[Path] = [xdg_init, home / ".gdbinit"]

    discovered: list[Path] = []
    for cfg in gdbinit_files:
        discovered.extend(_parse_gdbinit_pwndbg_paths(cfg))
    return discovered


def _safe_expand_path(raw: str) -> Path | None:
    try:
        return Path(raw).expanduser()
    except RuntimeError:
        return None


def discover_pwndbg_gdbinit(explicit_path: str | None = None) -> Path | None:
    """Locate `pwndbg/gdbinit.py` via explicit path, `PWNDBG_PATH`, user gdbinit, or standard paths."""
    direct_candidates: list[Path] = []
    if explicit_path:
        p = _safe_expand_path(explicit_path)
        if p is not None:
            direct_candidates.append(p / "gdbinit.py" if p.is_dir() else p)
    env_path = os.environ.get("PWNDBG_PATH")
    if env_path:
        p = _safe_expand_path(env_path)
        if p is not None:
            direct_candidates.append(p / "gdbinit.py" if p.is_dir() else p)
    for cand in direct_candidates:
        if cand.is_file():
            return cand.resolve()

    fallback_candidates: list[Path] = []
    fallback_candidates.extend(_discover_pwndbg_from_user_gdbinit())
    fallback_candidates.append(Path.home() / "pwndbg" / "gdbinit.py")
    fallback_candidates.extend(_PWNDBG_SYSTEM_CANDIDATE_PATHS)
    for cand in fallback_candidates:
        if cand.is_file():
            return cand.resolve()
    return None


def _find_child_pids(parent_pid: int) -> list[int]:
    """Read direct child PIDs of `parent_pid` from Linux `/proc`."""
    children: list[int] = []
    task_dir = Path(f"/proc/{parent_pid}/task")
    if not task_dir.is_dir():
        return children
    for tid_dir in task_dir.iterdir():
        cfile = tid_dir / "children"
        try:
            text = cfile.read_text(encoding="utf-8").strip()
            for tok in text.split():
                pid = int(tok)
                if pid not in children:
                    children.append(pid)
        except Exception:
            continue
    return children


class GdbSession:
    """Manages one persistent GDB subprocess + in-process bridge + isolated PTY."""

    def __init__(
        self,
        *,
        session_id: str | None = None,
        gdb_binary: str = "gdb",
        gdbinit_mode: str = "pwndbg_only",
        pwndbg_path: str | None = None,
        pty_raw: bool = True,
    ) -> None:
        self.session_id = session_id or uuid.uuid4().hex[:12]
        self.gdb_binary = gdb_binary
        self.gdbinit_mode = gdbinit_mode
        self.pwndbg_path = pwndbg_path
        self.target_mode: str = "launch"
        self.created_at = time.time()

        # Atomically create a private 0700 scratch directory for sockets & spilled outputs
        self.scratch_dir = Path(tempfile.mkdtemp(prefix=f"agentic-pwndbg-{self.session_id}-"))
        self.sock_path = self.scratch_dir / "bridge.sock"

        try:
            os.chmod(self.scratch_dir, 0o700)
            self.io = InferiorIO(raw=pty_raw)
        except BaseException:
            shutil.rmtree(self.scratch_dir, ignore_errors=True)
            raise
        self.driver: ManagedDriver | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._sock: socket.socket | None = None
        self._rx_buf = bytearray()
        self._desynced: bool = False
        self._rpc_lock = threading.Lock()
        self._gdb_log: collections.deque[str] = collections.deque(maxlen=200)
        self._log_thread: threading.Thread | None = None
        self.inferior_pid: int | None = None
        self.inferior_state: str = "not_started"
        self.last_paused_reason: str | None = None
        self.pwndbg_loaded: bool = False
        self.pwndbg_version: str | None = None
        self.init_params: dict[str, Any] = {}
        self.closed: bool = False

    def recent_gdb_logs(self, limit: int = 20) -> list[str]:
        return list(self._gdb_log)[-limit:]

    @property
    def is_healthy(self) -> bool:
        return (
            not self.closed
            and not self._desynced
            and self._sock is not None
            and self._proc is not None
            and self._proc.poll() is None
        )

    def start(self, startup_timeout_s: float = 20.0) -> dict[str, Any]:
        """Launch GDB subprocess, load pwndbg + bridge, and complete ping handshake."""
        pkg_root = Path(__file__).resolve().parents[1]
        src_root = pkg_root.parent
        entry_script = pkg_root / "bridge" / "entry.py"

        cmd = [self.gdb_binary, "-q"]
        env = os.environ.copy()
        env["AGENTIC_PWNDBG_SOCK"] = str(self.sock_path)
        env["AGENTIC_PWNDBG_SRC"] = str(src_root)
        env["PWNDBG_NO_AUTOUPDATE"] = "1"

        if self.gdbinit_mode == "pwndbg_only":
            cmd.extend(["-nx", "-nh"])
            pwn_init = discover_pwndbg_gdbinit(self.pwndbg_path)
            if pwn_init is not None:
                cmd.extend(["-ex", f"source {pwn_init}"])
        elif self.gdbinit_mode == "plain_gdb":
            cmd.extend(["-nx", "-nh"])
        elif self.gdbinit_mode == "user_default":
            # Keep GDB default init behavior so ~/.gdbinit is loaded as expected
            pass
        else:
            raise ValueError(
                f"Invalid gdbinit_mode {self.gdbinit_mode!r}; expected 'pwndbg_only', 'user_default', or 'plain_gdb'"
            )

        cmd.extend(["-ex", f"source {entry_script}"])

        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            start_new_session=True,
        )

        self._log_thread = threading.Thread(
            target=self._drain_gdb_output,
            name=f"gdb-log-{self.session_id}",
            daemon=True,
        )
        self._log_thread.start()

        # Wait for Unix socket to appear and accept connection
        deadline = time.monotonic() + startup_timeout_s
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                logs = "\n".join(self._gdb_log)
                raise RuntimeError(
                    f"GDB exited early with code {self._proc.returncode} during startup.\nLogs:\n{logs}"
                )
            if self.sock_path.exists():
                try:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(5.0)
                    sock.connect(str(self.sock_path))
                    self._sock = sock
                    self._rx_buf.clear()
                    break
                except OSError as exc:
                    last_err = exc
            time.sleep(0.05)

        if self._sock is None:
            logs = "\n".join(self._gdb_log)
            self.close()
            raise TimeoutError(
                f"Timed out waiting for GDB bridge socket ({last_err}).\nGDB logs:\n{logs}"
            )

        ping = self.call(protocol.METHOD_PING, {}, timeout_ms=5000)
        self.pwndbg_loaded = bool(ping.get("pwndbg_loaded", False))
        self.pwndbg_version = ping.get("pwndbg_version")
        return ping

    def _drain_gdb_output(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            for raw in self._proc.stdout:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line:
                    self._gdb_log.append(line)
        except Exception:
            pass

    def _interrupt_inferior(self) -> None:
        """Send SIGINT to the debugged inferior (using GDB itself for remote targets)."""
        # Never signal host PIDs when debugging a remote target or remote rr replay
        if self.target_mode in ("remote", "rr_replay"):
            if self._proc is not None and self._proc.poll() is None:
                try:
                    self._proc.send_signal(signal.SIGINT)
                except OSError:
                    pass
            return

        sent = False
        candidate_pids: list[int] = []
        if self.inferior_pid and self.inferior_pid > 0:
            candidate_pids.append(self.inferior_pid)
        if self._proc is not None and self._proc.pid:
            for child in _find_child_pids(self._proc.pid):
                if child not in candidate_pids:
                    candidate_pids.append(child)

        for pid in candidate_pids:
            try:
                os.kill(pid, signal.SIGINT)
                sent = True
            except OSError:
                continue

        if not sent and self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.send_signal(signal.SIGINT)
            except OSError:
                pass

    def _readline(self, timeout_s: float) -> bytes:
        """Read one newline-terminated frame directly from the Unix socket.

        Unlike `socket.makefile()`, reading directly with `recv()` remains completely
        usable after a `TimeoutError`, enabling timeout -> SIGINT -> read-snapshot flows.
        """
        assert self._sock is not None
        deadline = time.monotonic() + timeout_s
        while True:
            nl = self._rx_buf.find(b"\n")
            if nl != -1:
                line = bytes(self._rx_buf[: nl + 1])
                del self._rx_buf[: nl + 1]
                return line
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out reading RPC response")
            self._sock.settimeout(remaining)
            chunk = self._sock.recv(65536)
            if not chunk:
                if self._rx_buf:
                    line = bytes(self._rx_buf)
                    self._rx_buf.clear()
                    return line
                return b""
            self._rx_buf.extend(chunk)

    def _read_matching_response(self, expected_id: str, timeout_s: float) -> dict[str, Any]:
        """Read NDJSON frames until the response matching `expected_id` arrives."""
        deadline = time.monotonic() + timeout_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for response id={expected_id}")
            raw_line = self._readline(remaining)
            if not raw_line:
                logs = "\n".join(list(self._gdb_log)[-20:])
                raise RuntimeError(
                    f"GDB bridge disconnected unexpectedly.\nRecent GDB logs:\n{logs}"
                )
            parsed = protocol.RpcResponse.from_line(raw_line)
            if parsed.id != expected_id:
                # Discard stale delayed reply from a previously timed-out call
                continue
            if not parsed.ok:
                err = (
                    parsed.error.to_dict()
                    if parsed.error
                    else {"code": protocol.ERR_INTERNAL, "message": "Unknown error"}
                )
                return {"ok": False, "error": err}
            out = dict(parsed.result or {})
            out.setdefault("ok", True)
            return out

    def _start_io_stop_watcher(
        self,
        *,
        until_output: str | None = None,
        until_output_regex: str | None = None,
        until_output_b64: str | None = None,
        until_idle_ms: int | None = None,
        prefer_syscall_stop_grace_ms: int = 0,
        deadline: float | None = None,
        prior_stdout: bytes = b"",
    ) -> tuple[threading.Event, dict[str, Any], threading.Thread | None]:
        """Watch unread PTY output concurrently while GDB runs and interrupt only if needed."""
        stop_watch = threading.Event()
        trigger: dict[str, Any] = {"reason": None}
        if not until_output and not until_output_regex and not until_output_b64 and not until_idle_ms:
            return stop_watch, trigger, None

        needle = until_output.encode("utf-8") if until_output else None
        b64_needle = base64.b64decode(until_output_b64) if until_output_b64 else None
        regex = re.compile(until_output_regex.encode("utf-8"), re.DOTALL) if until_output_regex else None
        idle_s = max(0.03, until_idle_ms / 1000.0) if until_idle_ms else None
        grace_s = max(0.0, prefer_syscall_stop_grace_ms / 1000.0)

        def _peek_unread() -> bytes:
            with self.io._condition:
                start = max(self.io._read_cursor - self.io._buffer_offset, 0)
                return bytes(self.io._buffer[start:])

        def _stop_after_grace(reason: str) -> None:
            trigger["reason"] = reason
            if grace_s > 0.0:
                eff_grace = grace_s
                if deadline is not None:
                    eff_grace = min(eff_grace, max(0.0, deadline - time.monotonic() - 0.04))
                if eff_grace > 0.0 and stop_watch.wait(eff_grace):
                    return
            if not stop_watch.is_set() and not self.closed:
                self._interrupt_inferior()

        def _watch() -> None:
            last_len = len(_peek_unread())
            last_change = time.monotonic()
            while not stop_watch.is_set() and not self.closed:
                unread = _peek_unread()
                stream = prior_stdout + unread if prior_stdout else unread
                if needle is not None and needle in stream:
                    _stop_after_grace("until_output")
                    return
                if b64_needle is not None and b64_needle in stream:
                    _stop_after_grace("until_output_b64")
                    return
                if regex is not None and regex.search(stream):
                    _stop_after_grace("until_output_regex")
                    return
                cur_len = len(unread)
                now = time.monotonic()
                if cur_len > last_len:
                    last_len = cur_len
                    last_change = now
                elif idle_s is not None and (now - last_change) >= idle_s:
                    _stop_after_grace("until_idle_ms")
                    return
                stop_watch.wait(0.02)

        t = threading.Thread(target=_watch, name=f"io-watch-{self.session_id}", daemon=True)
        t.start()
        return stop_watch, trigger, t

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_ms: int = 15000,
        interrupt_on_timeout: bool = False,
        apply_budget: bool = True,
        until_output: str | None = None,
        until_output_regex: str | None = None,
        until_output_b64: str | None = None,
        until_idle_ms: int | None = None,
        io_drain_max_bytes: int = 8192,
        prefer_syscall_stop_grace_ms: int = 0,
        prior_stdout: bytes = b"",
        release_driver: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send one NDJSON RPC request and return the structured response dict."""
        if self.closed or self._sock is None:
            raise RuntimeError(f"Debug session {self.session_id} is closed")
        req = protocol.RpcRequest(method=method, params=params or {})
        timeout_s = max(0.2, timeout_ms / 1000.0)
        release_spec = validate_release_driver(release_driver) if release_driver is not None else None
        is_exec_method = method in _EXEC_METHODS

        with self._rpc_lock:
            if self.closed or self._sock is None:
                raise RuntimeError(f"Debug session {self.session_id} is closed")
            if self._desynced:
                raise RuntimeError(
                    f"Debug session {self.session_id} is out of sync after an unrecovered timeout; call debug_restart."
                )
            if method == protocol.METHOD_INIT_TARGET and params:
                self.target_mode = str(params.get("mode") or "launch")
            if is_exec_method:
                self.inferior_state = "running"

            stop_watch, trigger, watcher_thread = self._start_io_stop_watcher(
                until_output=until_output if is_exec_method else None,
                until_output_regex=until_output_regex if is_exec_method else None,
                until_output_b64=until_output_b64 if is_exec_method else None,
                until_idle_ms=until_idle_ms if is_exec_method else None,
                prefer_syscall_stop_grace_ms=prefer_syscall_stop_grace_ms if is_exec_method else 0,
                deadline=time.monotonic() + timeout_s,
                prior_stdout=prior_stdout if is_exec_method else b"",
            )
            release_thread = None
            release_result: dict[str, Any] = {"ok": True, "actions": [], "skipped": True}
            resp: dict[str, Any]

            def release_after_resume(
                spec: dict[str, Any], driver: ManagedDriver | None, stopped_pid: int | None
            ) -> None:
                nonlocal release_result
                if stopped_pid is not None and not wait_until_inferior_resumed(stopped_pid, stop_watch):
                    return
                if stop_watch.wait(spec["delay_ms"] / 1000):
                    return
                # The inferior can stop again before GDB has serialized the stop response.
                if stopped_pid is not None and not wait_until_inferior_resumed(
                    stopped_pid, stop_watch, timeout_s=0
                ):
                    return
                if not stop_watch.is_set() and not self.closed:
                    release_result = fire_driver_release(spec, driver=driver)

            self._sock.settimeout(timeout_s)
            try:
                stopped_pid = None
                if (
                    is_exec_method
                    and release_spec is not None
                    and self.target_mode not in ("remote", "rr_replay")
                ):
                    pid = self.inferior_pid
                    if pid is not None and is_pid_stopped(pid):
                        stopped_pid = pid
                self._sock.sendall(req.to_line())
                if is_exec_method and release_spec is not None:
                    release_thread = threading.Thread(
                        target=release_after_resume,
                        args=(release_spec, self.driver, stopped_pid),
                        name=f"driver-release-{self.session_id}",
                        daemon=True,
                    )
                    release_thread.start()
                resp = self._read_matching_response(req.id, timeout_s)
            except TimeoutError:
                stop_watch.set()
                if not interrupt_on_timeout:
                    self._desynced = True
                    raise TimeoutError(
                        f"RPC '{method}' timed out after {timeout_ms}ms"
                    ) from None
                # Send SIGINT and give bridge time to deliver the interrupted stop snapshot
                self._interrupt_inferior()
                try:
                    resp = self._read_matching_response(req.id, 4.0)
                except TimeoutError:
                    self._desynced = True
                    resp = {
                        "ok": False,
                        "timed_out": True,
                        "timeout_ms": timeout_ms,
                        "error": {
                            "code": protocol.ERR_TIMEOUT,
                            "message": f"'{method}' timed out after {timeout_ms}ms and did not stop after SIGINT.",
                        },
                    }
                if not trigger.get("reason"):
                    resp["timed_out"] = True
                    resp["timeout_ms"] = timeout_ms
            except OSError as exc:
                raise RuntimeError(f"Bridge socket error during '{method}': {exc}") from exc
            finally:
                stop_watch.set()
                if release_thread is not None:
                    # Stdin and FIFO writes are each bounded by 1.5 seconds.
                    release_thread.join(timeout=3.25)
                if watcher_thread is not None:
                    watcher_thread.join(timeout=0.5)

            if release_thread is not None:
                resp["driver_release"] = (
                    {"ok": False, "error": "Driver release is still running"}
                    if release_thread.is_alive()
                    else release_result
                )
            if self._desynced:
                return resp
            if trigger.get("reason"):
                resp["until_matched"] = trigger["reason"]
                if (
                    method == protocol.METHOD_HEAP_TRACE
                    and resp.get("stopped_reason") == "signal"
                    and resp.get("signal") in (None, "SIGINT")
                ):
                    resp["stopped_reason"] = trigger["reason"]
            self._sync_metadata_and_io(
                method,
                resp,
                until_output=until_output,
                until_output_regex=until_output_regex,
                until_output_b64=until_output_b64,
                io_drain_max_bytes=io_drain_max_bytes,
                prior_stdout=prior_stdout,
            )
            return self._finalize(resp, method, apply_budget=apply_budget)

    def _sync_metadata_and_io(
        self,
        method: str,
        resp: dict[str, Any],
        *,
        until_output: str | None = None,
        until_output_regex: str | None = None,
        until_output_b64: str | None = None,
        io_drain_max_bytes: int = 8192,
        prior_stdout: bytes = b"",
    ) -> None:
        stop_kind = resp.get("stop_reason") or resp.get("stopped_reason")
        pid = resp.get("inferior_pid")
        if isinstance(pid, int) and pid > 0:
            self.inferior_pid = pid
            if method == protocol.METHOD_INIT_TARGET and resp.get("mode") == "attach" and is_pid_alive(pid):
                self.inferior_state = "paused"
                resp["inferior_state"] = self.inferior_state
            elif resp.get("alive") is True:
                self.inferior_state = "paused"
        elif resp.get("alive") is False:
            self.inferior_pid = None
            self.inferior_state = "exited" if stop_kind == "exited" else "not_started"

        if method in _EXEC_METHODS:
            paused_reason = resp.get("paused_reason")
            if not paused_reason:
                if resp.get("alive") is False and stop_kind == "exited":
                    paused_reason = "exited"
                elif resp.get("waiting") == "stdin" or stop_kind == "waiting_stdin":
                    paused_reason = "waiting_stdin"
                elif stop_kind == "breakpoint":
                    paused_reason = "breakpoint"
                elif stop_kind == "signal":
                    paused_reason = "signal"
                elif resp.get("alive") is True:
                    paused_reason = "stopped"
            self.last_paused_reason = (
                paused_reason
                if self.inferior_state == "paused"
                else ("exited" if self.inferior_state == "exited" else None)
            )
            if paused_reason is not None:
                resp["paused_reason"] = paused_reason
            resp["inferior_state"] = self.inferior_state
            resp["needs_continue"] = self.inferior_state == "paused"

            delta = self.io.read_delta(timeout_ms=40, max_bytes=max(8192, io_drain_max_bytes))
            raw_drained = b""
            if delta.get("stdout_b64"):
                try:
                    raw_drained = base64.b64decode(delta["stdout_b64"])
                except Exception:
                    raw_drained = b""
            # Check expect patterns against the full raw drained buffer (plus any prior chunk) BEFORE budgeting
            combined_raw = prior_stdout + raw_drained if prior_stdout else raw_drained
            if until_output is not None or until_output_regex is not None or until_output_b64 is not None:
                matched_pre_budget = False
                if until_output and until_output.encode("utf-8") in combined_raw:
                    matched_pre_budget = True
                if not matched_pre_budget and until_output_b64:
                    try:
                        b64_bytes = base64.b64decode(until_output_b64, validate=True)
                        if b64_bytes and b64_bytes in combined_raw:
                            matched_pre_budget = True
                    except Exception:
                        pass
                if not matched_pre_budget and until_output_regex and combined_raw:
                    m = re.search(until_output_regex.encode("utf-8"), combined_raw, re.DOTALL)
                    if m is not None and m.end() > m.start():
                        matched_pre_budget = True
                resp["_expect_matched_raw"] = matched_pre_budget

            resp["stdout_b64"] = delta.get("stdout_b64", "")
            resp["stdout_hex"] = delta.get("stdout_hex", "")
            resp["stdout_offset"] = delta.get("stdout_offset", 0)
            resp["stdout_len"] = delta.get("stdout_len", delta.get("bytes_read", 0))
            resp["stdout_truncated"] = bool(delta.get("stdout_truncated", delta.get("truncated", False)))
            if delta.get("bytes_read", 0) > 0:
                resp["stdout_text_preview"] = delta.get("stdout_text_preview", delta.get("text", ""))
                resp["inferior_stdout_delta"] = delta["text"]
                if "hex_preview" in delta:
                    resp["inferior_stdout_hex"] = delta["hex_preview"]
            if self.driver is not None:
                driver_delta = self.driver.read_delta()
                resp["driver_alive"] = self.driver.is_alive()
                for stream in ("stdout", "stderr"):
                    if preview := driver_delta[f"{stream}_text_preview"]:
                        resp[f"driver_{stream}_delta"] = preview

    def _finalize(self, resp: dict[str, Any], method: str, *, apply_budget: bool) -> dict[str, Any]:
        if not apply_budget:
            return resp
        # Keep raw memory mode encodings (`bytes_hex`, `bytes_b64`) complete and decodable (capped at 4 KiB)
        if method == protocol.METHOD_INSPECT_MEMORY and resp.get("mode") == "raw":
            return resp
        if method == protocol.METHOD_EXEC_RAW and "output" in resp and isinstance(resp["output"], str):
            max_chars = int(resp.pop("_max_chars", 4096))
            budgeted = apply_text_budget(
                resp["output"],
                max_chars=max_chars,
                spill_dir=self.scratch_dir,
                prefix="exec_raw",
            )
            resp["output"] = budgeted["text"]
            resp["truncated"] = budgeted["truncated"]
            resp["total_chars"] = budgeted["total_chars"]
            if budgeted.get("tail"):
                resp["output_tail"] = budgeted["tail"]
            if budgeted.get("spill_path"):
                resp["spill_path"] = budgeted["spill_path"]
            return resp
        return apply_response_budget(resp, max_chars=14000, spill_dir=self.scratch_dir, prefix=method)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self._close_gdb()
        finally:
            if self.driver is not None:
                self.driver.close()

    def _close_gdb(self) -> None:
        # Coordinate with any in-flight RPC call without racing on `_rx_buf`
        acquired = self._rpc_lock.acquire(timeout=0.5)
        if not acquired:
            # Interrupt any running target so an in-flight RPC unblocks cleanly
            self._interrupt_inferior()
            acquired = self._rpc_lock.acquire(timeout=1.5)

        try:
            if self._sock is not None:
                if acquired and not self._desynced:
                    try:
                        self._sock.settimeout(1.0)
                        req = protocol.RpcRequest(method=protocol.METHOD_SHUTDOWN, params={})
                        self._sock.sendall(req.to_line())
                        self._read_matching_response(req.id, 1.0)
                    except Exception:
                        pass
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None
                self._rx_buf.clear()
        finally:
            if acquired:
                self._rpc_lock.release()

        if self._proc is not None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
            except Exception:
                pass
            if self._proc.poll() is None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=2.0)
                except Exception:
                    try:
                        os.killpg(self._proc.pid, signal.SIGKILL)
                    except Exception:
                        try:
                            self._proc.kill()
                        except Exception:
                            pass
            self._proc = None

        self.io.close()
        shutil.rmtree(self.scratch_dir, ignore_errors=True)
