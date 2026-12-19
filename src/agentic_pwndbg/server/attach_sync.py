"""Linux process discovery and synchronization with an external test driver."""

from __future__ import annotations

import base64
import errno
import os
import re
import select
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, NamedTuple

_POLL_INTERVAL = 0.03
_RESUME_POLL_INTERVAL = 0.005
_BUFFER_BYTES = 256 * 1024
_WRITE_TIMEOUT = 1.5
_TERMINATE_GRACE = 1.5


class _ProcStat(NamedTuple):
    state: bytes
    ppid: int
    pgid: int
    start_time: int

    @property
    def live(self) -> bool:
        return self.state not in (b"Z", b"X")

    @property
    def stopped(self) -> bool:
        return self.state in (b"t", b"T")


def _read_proc_stat(pid: int) -> _ProcStat | None:
    try:
        # The parenthesized comm field can itself contain spaces and parentheses.
        fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
        return _ProcStat(fields[0], int(fields[1]), int(fields[2]), int(fields[19]))
    except (OSError, IndexError, ValueError):
        return None


def is_pid_alive(pid: int) -> bool:
    """Return whether the PID exists and has not exited."""
    info = _read_proc_stat(pid)
    return info is not None and info.live


def is_pid_stopped(pid: int) -> bool:
    """Return whether the process is in a tracing or job-control stop."""
    info = _read_proc_stat(pid)
    return info is not None and info.stopped


def wait_until_inferior_resumed(
    pid: int, stop_event: threading.Event, *, timeout_s: float = 1.5
) -> bool:
    """Wait for a live inferior to leave its stop, unless the RPC has finished."""
    deadline = time.monotonic() + timeout_s
    while not stop_event.is_set():
        info = _read_proc_stat(pid)
        if info is None or not info.live:
            return False
        if not info.stopped:
            return not stop_event.is_set()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        stop_event.wait(min(remaining, _RESUME_POLL_INTERVAL))
    return False


def _proc_snapshot() -> dict[int, _ProcStat]:
    processes = {}
    with os.scandir("/proc") as entries:
        for entry in entries:
            if entry.name.isdecimal():
                pid = int(entry.name)
                info = _read_proc_stat(pid)
                if info is not None:
                    processes[pid] = info
    return processes


def _descendants(root_pid: int, processes: dict[int, _ProcStat]) -> dict[int, _ProcStat]:
    children: dict[int, list[int]] = defaultdict(list)
    for pid, info in processes.items():
        children[info.ppid].append(pid)

    descendants = {}
    seen = {root_pid}
    pending = children[root_pid].copy()
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        if processes[pid].live:
            descendants[pid] = processes[pid]
        pending.extend(children[pid])
    return descendants


def list_descendant_pids(root_pid: int) -> list[int]:
    """Return all live descendants, including grandchildren."""
    return sorted(_descendants(root_pid, _proc_snapshot()))


def _matches_name(pid: int, name: str, realpath: str | None) -> bool:
    proc = Path(f"/proc/{pid}")
    try:
        if os.fsdecode((proc / "comm").read_bytes().removesuffix(b"\n")) == name:
            return True
    except OSError:
        pass
    try:
        exe = os.readlink(proc / "exe").removesuffix(" (deleted)")
        if exe in (name, realpath) or os.path.basename(exe) == name:
            return True
    except OSError:
        pass
    try:
        argv0 = os.fsdecode((proc / "cmdline").read_bytes().split(b"\0", 1)[0])
        return name in (argv0, os.path.basename(argv0))
    except OSError:
        return False


def find_pid_by_name(
    name: str,
    *,
    parent_pid: int | None = None,
    exclude_pids: set[int] | None = None,
    newest: bool = True,
) -> int | None:
    """Find a live process by comm, executable path, or argv[0]."""
    if not isinstance(name, str) or not name:
        raise ValueError("process_name must be a non-empty string")

    processes = _proc_snapshot()
    if parent_pid is not None:
        processes = _descendants(parent_pid, processes)
    realpath = os.path.realpath(name) if os.path.dirname(name) else None
    candidates = sorted(processes, key=lambda pid: (processes[pid].start_time, pid), reverse=newest)
    for pid in candidates:
        if not processes[pid].live or (exclude_pids and pid in exclude_pids):
            continue
        if _matches_name(pid, name, realpath):
            current = _read_proc_stat(pid)
            if (
                current is not None
                and current.live
                and current.start_time == processes[pid].start_time
            ):
                return pid
    return None


def _read_pid_file(pid_file: str) -> int | None:
    try:
        fd = os.open(pid_file, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            with os.fdopen(fd, encoding="utf-8", closefd=False) as stream:
                pid = int(stream.read())
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None
    return pid if pid > 0 and is_pid_alive(pid) else None


def wait_for_target_pid(
    *,
    pid: int | None = None,
    pid_file: str | None = None,
    process_name: str | None = None,
    parent_pid: int | None = None,
    exclude_pids: set[int] | None = None,
    timeout_ms: int = 5000,
    poll_interval_ms: int = 30,
) -> int:
    """Poll for a live target, preferring an explicit PID, then a PID file."""
    if timeout_ms < 0 or poll_interval_ms <= 0:
        raise ValueError("timeout_ms must be nonnegative and poll_interval_ms must be positive")
    if pid is not None and (type(pid) is not int or pid <= 0):
        raise ValueError("pid must be a positive integer")
    if pid is not None:
        description = f"PID {pid}"
    elif pid_file:
        description = f"PID file {pid_file!r}"
    elif process_name:
        description = f"process named {process_name!r}"
    else:
        raise ValueError("Provide pid, pid_file, or process_name to resolve an attach target")

    deadline = time.monotonic() + timeout_ms / 1000
    while True:
        if pid is not None:
            candidate = pid if is_pid_alive(pid) else None
        elif pid_file:
            candidate = _read_pid_file(pid_file)
        else:
            assert process_name is not None
            candidate = find_pid_by_name(
                process_name, parent_pid=parent_pid, exclude_pids=exclude_pids
            )
        if candidate is not None and (exclude_pids is None or candidate not in exclude_pids):
            return candidate
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"Timed out after {timeout_ms}ms waiting for live target from {description}"
            )
        time.sleep(min(remaining, poll_interval_ms / 1000))


class _OutputBuffer:
    """Retain the most recent bytes and track an independent read cursor."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.offset = 0
        self.cursor = 0

    def append(self, chunk: bytes) -> None:
        self.data.extend(chunk)
        overflow = len(self.data) - _BUFFER_BYTES
        if overflow > 0:
            del self.data[:overflow]
            self.offset += overflow

    def read_delta(self, max_bytes: int) -> bytes:
        start = max(0, self.cursor - self.offset)
        chunk = bytes(self.data[start : start + max_bytes])
        self.cursor = self.offset + start + len(chunk)
        return chunk


def _decode_input(data: str, encoding: str, append_newline: bool) -> bytes:
    if encoding == "utf-8":
        decoded = data.encode("utf-8")
    elif encoding == "hex":
        decoded = bytes.fromhex(data)
    elif encoding == "base64":
        decoded = base64.b64decode(data, validate=True)
    else:
        raise ValueError(f"Unsupported stdin encoding: {encoding!r}")
    return decoded + b"\n" if append_newline else decoded


def _write_nonblocking(fd: int, data: bytes, deadline: float) -> int:
    poller = select.poll()
    poller.register(fd, select.POLLOUT)
    written = 0
    with memoryview(data) as pending:
        while written < len(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Timed out writing to pipe after {written} of {len(data)} bytes"
                )
            try:
                written += os.write(fd, pending[written:])
            except BlockingIOError:
                poller.poll(max(1, int(remaining * 1000)))
    return written


class ManagedDriver:
    """Run a test driver in its own process group and capture both output streams."""

    def __init__(
        self, driver_cmd: list[str], *, cwd: str | None = None, env: dict[str, str] | None = None
    ) -> None:
        if (
            not isinstance(driver_cmd, list)
            or not driver_cmd
            or any(not isinstance(arg, str) for arg in driver_cmd)
        ):
            raise ValueError("driver_cmd must be a non-empty list of strings")
        self._closed = threading.Event()
        self._close_lock = threading.Lock()
        self._stdin_lock = threading.Lock()
        self._output = threading.Condition()
        self._stdout = _OutputBuffer()
        self._stderr = _OutputBuffer()
        self._readers: list[threading.Thread] = []
        self._proc = subprocess.Popen(
            driver_cmd,
            cwd=cwd,
            env={**os.environ, **env} if env is not None else None,
            start_new_session=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        try:
            assert self._proc.stdin and self._proc.stdout and self._proc.stderr
            os.set_blocking(self._proc.stdin.fileno(), False)
            for stream, buffer in (
                (self._proc.stdout, self._stdout),
                (self._proc.stderr, self._stderr),
            ):
                fd = stream.fileno()
                os.set_blocking(fd, False)
                reader = threading.Thread(target=self._read_output, args=(fd, buffer), daemon=True)
                reader.start()
                self._readers.append(reader)
        except BaseException:
            self.close()
            raise

    @property
    def pid(self) -> int:
        return self._proc.pid

    def _read_output(self, fd: int, buffer: _OutputBuffer) -> None:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        try:
            while not self._closed.is_set():
                if not poller.poll(100):
                    continue
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    return
                with self._output:
                    buffer.append(chunk)
                    self._output.notify_all()
        except OSError:
            pass

    def read_delta(self, max_bytes: int = 8192) -> dict[str, Any]:
        """Read up to max_bytes per stream without waiting for output."""
        if max_bytes < 0:
            raise ValueError("max_bytes must be nonnegative")
        with self._output:
            stdout = self._stdout.read_delta(max_bytes)
            stderr = self._stderr.read_delta(max_bytes)
        return {
            "stdout_b64": base64.b64encode(stdout).decode("ascii"),
            "stderr_b64": base64.b64encode(stderr).decode("ascii"),
            "stdout_text_preview": stdout.decode("utf-8", errors="replace"),
            "stderr_text_preview": stderr.decode("utf-8", errors="replace"),
            "bytes_read": len(stdout) + len(stderr),
        }

    def _output_tail(self, max_bytes: int) -> tuple[str, str]:
        with self._output:
            stdout = bytes(self._stdout.data[-max_bytes:])
            stderr = bytes(self._stderr.data[-max_bytes:])
        return stdout.decode("utf-8", errors="replace"), stderr.decode("utf-8", errors="replace")

    def output_preview(self) -> dict[str, str]:
        """Preview recent output without advancing the read cursors."""
        stdout, stderr = self._output_tail(8192)
        return {"stdout_text_preview": stdout, "stderr_text_preview": stderr}

    def wait_ready(
        self,
        *,
        ready_regex: str | None = None,
        target_name: str | None = None,
        pid_file: str | None = None,
        timeout_ms: int = 10000,
        require_pid: bool = True,
    ) -> dict[str, Any]:
        """Wait for the readiness pattern and, when required, a live target PID."""
        if timeout_ms < 0:
            raise ValueError("driver timeout_ms must be nonnegative")
        try:
            pattern = re.compile(ready_regex) if ready_regex is not None else None
        except re.error as exc:
            raise ValueError(f"Invalid driver ready_regex: {exc}") from exc

        deadline = time.monotonic() + timeout_ms / 1000
        matched = pattern is None
        reported_pid = None
        while True:
            if not self.is_alive():
                # The process can exit before the reader threads collect its last writes.
                for reader in self._readers:
                    reader.join(timeout=0.1)
                stdout, stderr = self._output_tail(2048)
                raise RuntimeError(
                    f"Driver exited with code {self.returncode()} before becoming ready. "
                    f"stdout tail: {stdout!r}; stderr tail: {stderr!r}"
                )

            if pattern is not None and (not matched or reported_pid is None):
                stdout, stderr = self._output_tail(_BUFFER_BYTES)
                for stream in (stdout, stderr):
                    match = pattern.search(stream)
                    if match is None:
                        continue
                    matched = True
                    captured = match.groupdict().get("pid")
                    if not captured and match.lastindex is not None:
                        captured = match.group(1)
                    if captured and captured.isascii() and captured.isdecimal():
                        reported_pid = int(captured)
                        break

            if matched:
                if not require_pid:
                    return {"pid": reported_pid, **self.output_preview()}
                pid = self._ready_pid(pid_file, target_name, reported_pid)
                if pid is not None and is_pid_alive(pid):
                    return {"pid": pid, **self.output_preview()}

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                stdout, stderr = self._output_tail(2048)
                raise TimeoutError(
                    f"Driver did not become ready within {timeout_ms}ms. "
                    f"stdout tail: {stdout!r}; stderr tail: {stderr!r}"
                )
            with self._output:
                self._output.wait(min(remaining, _POLL_INTERVAL))

    def _ready_pid(
        self, pid_file: str | None, target_name: str | None, reported_pid: int | None
    ) -> int | None:
        if pid_file is not None:
            return _read_pid_file(pid_file)
        if reported_pid is not None:
            return reported_pid
        if target_name is not None:
            return find_pid_by_name(target_name, parent_pid=self.pid)

        descendants = _descendants(self.pid, _proc_snapshot())
        parents = {info.ppid for info in descendants.values()}
        leaves = [pid for pid in descendants if pid not in parents]
        return leaves[0] if len(leaves) == 1 else None

    def send_stdin(
        self, data: str, *, encoding: str = "utf-8", append_newline: bool = False
    ) -> int:
        """Write binary-safe input to the driver's unbuffered stdin pipe."""
        decoded = _decode_input(data, encoding, append_newline)
        with self._stdin_lock:
            stdin = self._proc.stdin
            if self._closed.is_set() or not self.is_alive() or stdin is None:
                raise BrokenPipeError("Driver stdin is closed")
            return _write_nonblocking(stdin.fileno(), decoded, time.monotonic() + _WRITE_TIMEOUT)

    def is_alive(self) -> bool:
        return not self._closed.is_set() and is_pid_alive(self.pid)

    def returncode(self) -> int | None:
        if self._proc.returncode is not None:
            return self._proc.returncode
        # Hold the dead leader's PID until close() finishes signaling its process group.
        try:
            status = os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            # close() may have reaped the process concurrently.
            return self._proc.returncode
        if status is None:
            return None
        return status.si_status if status.si_code == os.CLD_EXITED else -status.si_status

    def close(self) -> None:
        """Terminate the whole process group and close its pipes."""
        with self._close_lock:
            if self._closed.is_set():
                return
            self._closed.set()
            with self._output:
                self._output.notify_all()
            try:
                os.killpg(self.pid, signal.SIGTERM)
                deadline = time.monotonic() + _TERMINATE_GRACE
                killed = False
                while True:
                    if not any(
                        info.live and info.pgid == self.pid for info in _proc_snapshot().values()
                    ):
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        if killed:
                            break
                        os.killpg(self.pid, signal.SIGKILL)
                        killed = True
                        deadline = time.monotonic() + _TERMINATE_GRACE
                        continue
                    time.sleep(min(remaining, _POLL_INTERVAL))
            except ProcessLookupError:
                pass
            finally:
                try:
                    self._proc.wait(timeout=_TERMINATE_GRACE)
                finally:
                    for reader in self._readers:
                        reader.join()
                    with self._stdin_lock:
                        for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                            if stream is not None:
                                stream.close()


def _signal_number(value: str | int) -> int:
    if isinstance(value, str):
        name = value.upper().removeprefix("SIG")
        try:
            return signal.Signals[f"SIG{name}"].value
        except KeyError:
            raise ValueError(f"Unknown signal: {value!r}") from None
    if isinstance(value, int) and not isinstance(value, bool) and value in signal.valid_signals():
        return int(value)
    raise ValueError(f"Invalid signal: {value!r}")


def validate_release_driver(spec: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a release specification before resuming GDB."""
    if not isinstance(spec, dict):
        raise ValueError("release_driver must be an object")
    normalized = dict(spec)
    if "stdin_data" in normalized:
        if "stdin" in normalized:
            raise ValueError("Specify only one of stdin or stdin_data")
        normalized["stdin"] = normalized.pop("stdin_data")

    paths = {"touch_file", "write_file", "fifo_path"}
    actions = paths | {"stdin", "signal_pid"}
    options = {"encoding", "append_newline", "signal", "content", "delay_ms"}
    unknown = normalized.keys() - actions - options
    if unknown:
        raise ValueError(f"Unknown release_driver fields: {', '.join(map(str, unknown))}")
    if not actions.intersection(normalized):
        raise ValueError("release_driver requires at least one action")

    for key in paths.intersection(normalized):
        path = normalized[key]
        if not isinstance(path, str) or not path or "\0" in path:
            raise ValueError(f"{key} must be a non-empty filesystem path")
    if "content" in normalized:
        if not isinstance(normalized["content"], str):
            raise ValueError("content must be a string")
        normalized["content"].encode("utf-8")

    if "encoding" in normalized and normalized["encoding"] not in ("utf-8", "hex", "base64"):
        raise ValueError(f"Unsupported stdin encoding: {normalized['encoding']!r}")
    if "append_newline" in normalized and not isinstance(normalized["append_newline"], bool):
        raise ValueError("append_newline must be a boolean")
    if "stdin" in normalized:
        if not isinstance(normalized["stdin"], str):
            raise ValueError("stdin must be a string")
        normalized.setdefault("encoding", "utf-8")
        normalized.setdefault("append_newline", False)
        _decode_input(normalized["stdin"], normalized["encoding"], normalized["append_newline"])

    if "signal_pid" in normalized:
        pid = normalized["signal_pid"]
        if pid != "driver" and (type(pid) is not int or pid <= 0):
            raise ValueError("signal_pid must be a positive PID or 'driver'")
    if "signal" in normalized:
        normalized["signal"] = _signal_number(normalized["signal"])

    delay_ms = normalized.get("delay_ms", 40)
    if type(delay_ms) is not int:
        raise ValueError("delay_ms must be an integer")
    normalized["delay_ms"] = max(0, min(delay_ms, 5000))
    return normalized


def _write_file(path: str, data: bytes) -> None:
    target = Path(path)
    try:
        tmp = tempfile.NamedTemporaryFile(
            dir=target.parent, prefix=".driver-release-", delete=False
        )
    except PermissionError:
        # The directory may be read-only even when the destination file is writable.
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK, 0o666)
        with os.fdopen(fd, "wb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(f"Release file is not a regular file: {path!r}") from None
            stream.truncate(0)
            stream.write(data)
        return
    try:
        with tmp:
            tmp.write(data)
        os.replace(tmp.name, target)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def _write_fifo(path: str, data: bytes) -> int:
    deadline = time.monotonic() + _WRITE_TIMEOUT
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError as exc:
            if exc.errno not in (errno.ENXIO, errno.ENOENT):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for a reader on FIFO {path!r}") from exc
            time.sleep(min(remaining, _POLL_INTERVAL))
    try:
        if not stat.S_ISFIFO(os.fstat(fd).st_mode):
            raise ValueError(f"Not a FIFO: {path!r}")
        return _write_nonblocking(fd, data, deadline)
    finally:
        os.close(fd)


def fire_driver_release(
    spec: dict[str, Any], *, driver: ManagedDriver | None = None
) -> dict[str, Any]:
    """Execute a release immediately. The RPC caller owns any pre-release delay."""
    actions: list[str] = []
    result: dict[str, Any] = {"ok": True, "actions": actions}
    try:
        spec = validate_release_driver(spec)
        if driver is None and ("stdin" in spec or spec.get("signal_pid") == "driver"):
            raise ValueError("This release action requires a managed driver")

        if "stdin" in spec:
            assert driver is not None
            result["bytes_written"] = driver.send_stdin(
                spec["stdin"], encoding=spec["encoding"], append_newline=spec["append_newline"]
            )
            actions.append("stdin")
        if "signal_pid" in spec:
            pid = spec["signal_pid"]
            if pid == "driver":
                assert driver is not None
                if not driver.is_alive():
                    raise ProcessLookupError("Managed driver has exited")
                pid = driver.pid
            number = spec.get("signal")
            if number is None:
                info = _read_proc_stat(pid)
                if info is None or not info.live:
                    raise ProcessLookupError(f"Release PID {pid} is not alive")
                number = signal.SIGCONT if info.stopped else signal.SIGUSR1
            os.kill(pid, number)
            result.update(signal_pid=pid, signal=int(number))
            actions.append("signal")
        if "touch_file" in spec:
            Path(spec["touch_file"]).touch()
            actions.append("touch_file")
        if "write_file" in spec:
            _write_file(spec["write_file"], spec.get("content", "").encode("utf-8"))
            actions.append("write_file")
        if "fifo_path" in spec:
            result["fifo_bytes_written"] = _write_fifo(
                spec["fifo_path"], spec.get("content", "go\n").encode("utf-8")
            )
            actions.append("fifo_path")
    except (OSError, ValueError, OverflowError) as exc:
        result.update(ok=False, error=str(exc))
    return result
