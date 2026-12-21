"""A dedicated pseudo-terminal for process input and output."""

from __future__ import annotations

import array
import base64
import fcntl
import os
import pty
import re
import select
import termios
import threading
import time
import tty
from typing import Any, Literal

_POLL_INTERVAL = 0.1


def format_escaped_preview(data: bytes, max_chars: int = 512) -> str:
    """Render a bounded byte preview without splitting an escape sequence."""
    parts = []
    for byte in data:
        part = chr(byte) if 0x20 <= byte <= 0x7E or byte in (9, 10, 13) else f"\\x{byte:02x}"
        if len(part) > max_chars:
            break
        parts.append(part)
        max_chars -= len(part)
    return "".join(parts)


def _format_output(data: bytes, offset: int, truncated: bool) -> dict[str, Any]:
    result = {
        "bytes_read": len(data),
        "truncated": truncated,
        "stdout_b64": base64.b64encode(data).decode("ascii"),
        "stdout_hex": data[:512].hex(),
        "stdout_offset": offset,
        "stdout_len": len(data),
        "stdout_truncated": truncated,
        "stdout_text_preview": format_escaped_preview(data),
    }
    try:
        result["text"] = data.decode("utf-8")
    except UnicodeDecodeError:
        result["text"] = data.decode("utf-8", errors="replace")
        result["hex_preview"] = data[:64].hex()
    return result


class InferiorIO:
    """Manage PTY I/O with a bounded buffer and one read cursor."""

    def __init__(self, max_buffer_bytes: int = 512 * 1024, *, raw: bool = True) -> None:
        if max_buffer_bytes <= 0:
            raise ValueError("max_buffer_bytes must be positive")

        self._max_buffer_bytes = max_buffer_bytes
        self._buffer = bytearray()
        self._buffer_offset = 0
        self._read_cursor = 0
        self._condition = threading.Condition()
        self._closed = threading.Event()
        self._reader_stopped = False
        self._write_lock = threading.RLock()
        self._master_fd, self._slave_fd = pty.openpty()
        try:
            self._cooked_attrs = termios.tcgetattr(self._slave_fd)
            self._raw = bool(raw)
            if self._raw:
                tty.setraw(self._slave_fd, termios.TCSANOW)
            os.set_blocking(self._master_fd, False)
            self._slave_path = os.ttyname(self._slave_fd)
            self._reader = threading.Thread(target=self._read_output, daemon=True)
            self._reader.start()
        except BaseException:
            os.close(self._master_fd)
            os.close(self._slave_fd)
            raise

    @property
    def slave_path(self) -> str:
        return self._slave_path

    def is_raw(self) -> bool:
        """Check the slave's live terminal mode (including byte-transform flags)."""
        with self._write_lock:
            if self._closed.is_set():
                return False
            try:
                attrs = termios.tcgetattr(self._slave_fd)
            except (OSError, termios.error):
                return False
            iflag_mask = (
                termios.BRKINT
                | termios.ICRNL
                | termios.INLCR
                | termios.IGNCR
                | termios.INPCK
                | termios.ISTRIP
                | termios.IXON
            )
            lflag_mask = termios.ICANON | termios.ECHO | termios.ISIG | termios.IEXTEN
            return not bool(
                (attrs[0] & iflag_mask)
                or (attrs[1] & termios.OPOST)
                or (attrs[3] & lflag_mask)
            )

    def set_raw(self, enabled: bool) -> bool:
        """Select raw mode or restore the original terminal settings."""
        with self._write_lock:
            if self._closed.is_set():
                raise ValueError("PTY is closed")
            self._raw = bool(enabled)
            if self._raw:
                tty.setraw(self._slave_fd, termios.TCSANOW)
            else:
                termios.tcsetattr(self._slave_fd, termios.TCSANOW, self._cooked_attrs)
            return self.is_raw()

    def ensure_mode(self) -> None:
        """Restore requested raw mode if the inferior or GDB reset the terminal."""
        with self._write_lock:
            if self._raw and not self._closed.is_set() and not self.is_raw():
                tty.setraw(self._slave_fd, termios.TCSANOW)

    def _read_output(self) -> None:
        try:
            while not self._closed.is_set():
                readable, _, _ = select.select([self._master_fd], [], [], _POLL_INTERVAL)
                if not readable:
                    continue
                try:
                    chunk = os.read(self._master_fd, 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                with self._condition:
                    self._buffer.extend(chunk)
                    overflow = len(self._buffer) - self._max_buffer_bytes
                    if overflow > 0:
                        del self._buffer[:overflow]
                        self._buffer_offset += overflow
                    self._condition.notify_all()
        except OSError:
            # Readers can still drain data buffered before the PTY stopped.
            pass
        finally:
            with self._condition:
                self._reader_stopped = True
                self._condition.notify_all()

    def write(
        self,
        data: str,
        encoding: Literal["utf-8", "hex", "base64"] = "utf-8",
        append_newline: bool = False,
        timeout_ms: int = 2000,
    ) -> int:
        """Decode input and write to the PTY master up to `timeout_ms`."""
        match encoding:
            case "utf-8":
                decoded = data.encode("utf-8")
            case "hex":
                decoded = bytes.fromhex(data)
            case "base64":
                decoded = base64.b64decode(data, validate=True)
            case _:
                raise ValueError(f"Unsupported input encoding: {encoding}")

        if append_newline:
            decoded += b"\n"

        deadline = time.monotonic() + max(0.05, timeout_ms / 1000.0)
        with self._write_lock, memoryview(decoded) as pending:
            if self._closed.is_set():
                raise ValueError("PTY is closed")
            self.ensure_mode()
            written = 0
            while written < len(pending):
                if self._closed.is_set():
                    raise ValueError("PTY closed during write")
                try:
                    written += os.write(self._master_fd, pending[written:])
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    select.select([], [self._master_fd], [], min(_POLL_INTERVAL, remaining))
        if written > 0 and not self._closed.is_set():
            flush_deadline = time.monotonic() + 0.005
            buf = array.array("i", [0])
            while time.monotonic() < flush_deadline:
                try:
                    fcntl.ioctl(self._slave_fd, termios.FIONREAD, buf)
                    if buf[0] > 0:
                        break
                except OSError:
                    break
                time.sleep(0.0005)
        return written

    def _has_output(self) -> bool:
        return self._read_cursor < self._buffer_offset + len(self._buffer)

    def _consume(self, count: int, *, matched: bool = False) -> tuple[bytes, int, bool]:
        """Advance the cursor while holding the condition lock."""
        offset = max(self._read_cursor, self._buffer_offset)
        start = offset - self._buffer_offset
        data = bytes(self._buffer[start : start + count])
        dropped = self._read_cursor < self._buffer_offset
        self._read_cursor = offset + len(data)
        return data, offset, dropped or (not matched and self._has_output())

    def read_delta(self, timeout_ms: int = 0, max_bytes: int = 8192) -> dict[str, Any]:
        """Read new bytes, leaving bytes past the requested limit for later reads."""
        if timeout_ms < 0 or max_bytes < 0:
            raise ValueError("timeout_ms and max_bytes must be nonnegative")

        with self._condition:
            if timeout_ms and max_bytes:
                self._condition.wait_for(
                    lambda: self._has_output() or self._reader_stopped or self._closed.is_set(),
                    timeout_ms / 1000,
                )
            output = self._consume(max_bytes)

        return _format_output(*output)

    def reset_cursor_and_drain(self) -> int:
        """Discard buffered unread bytes and return the number discarded."""
        self.ensure_mode()
        with self._condition:
            end = self._buffer_offset + len(self._buffer)
            drained = end - max(self._read_cursor, self._buffer_offset)
            self._read_cursor = self._buffer_offset = end
            self._buffer.clear()
            return drained

    def expect(
        self,
        *,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
        timeout_ms: int = 3000,
        max_bytes: int = 65536,
    ) -> dict[str, Any]:
        """Read through a byte match, or read up to max_bytes when no match arrives."""
        if timeout_ms < 0 or max_bytes < 0:
            raise ValueError("timeout_ms and max_bytes must be nonnegative")
        if sum(pattern is not None for pattern in (expect_text, expect_regex, expect_b64)) != 1:
            raise ValueError("Specify exactly one expect pattern")

        if expect_regex is not None:
            pattern = re.compile(expect_regex.encode("utf-8"), re.DOTALL)
        elif expect_text is not None:
            pattern = re.compile(re.escape(expect_text.encode("utf-8")))
        else:
            assert expect_b64 is not None
            pattern = re.compile(re.escape(base64.b64decode(expect_b64)))

        deadline = time.monotonic() + timeout_ms / 1000
        with self._condition:
            while True:
                start = max(self._read_cursor - self._buffer_offset, 0)
                match = pattern.search(self._buffer[start:])
                if match is not None:
                    output = self._consume(match.end(), matched=True)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._reader_stopped or self._closed.is_set():
                    output = self._consume(max_bytes)
                    break
                self._condition.wait(remaining)

        result = _format_output(*output)
        result["matched"] = match is not None
        if match is None:
            result["timed_out"] = True
        return result

    def close(self) -> None:
        """Stop the reader before closing the PTY descriptors."""
        with self._condition:
            if self._closed.is_set():
                return
            self._closed.set()
            self._condition.notify_all()

        self._reader.join()
        with self._write_lock:
            try:
                os.close(self._master_fd)
            finally:
                os.close(self._slave_fd)
