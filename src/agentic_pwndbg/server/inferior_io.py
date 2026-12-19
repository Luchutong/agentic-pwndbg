"""A dedicated pseudo-terminal for process input and output."""

from __future__ import annotations

import base64
import os
import pty
import select
import threading
import time
import tty
from typing import Any, Literal

_POLL_INTERVAL = 0.1


class InferiorIO:
    """Manage raw PTY I/O with a bounded buffer and one read cursor."""

    def __init__(self, max_buffer_bytes: int = 512 * 1024) -> None:
        if max_buffer_bytes <= 0:
            raise ValueError("max_buffer_bytes must be positive")

        self._max_buffer_bytes = max_buffer_bytes
        self._buffer = bytearray()
        self._buffer_offset = 0
        self._read_cursor = 0
        self._condition = threading.Condition()
        self._closed = threading.Event()
        self._reader_stopped = False
        self._write_lock = threading.Lock()
        self._master_fd, self._slave_fd = pty.openpty()
        try:
            tty.setraw(self._slave_fd)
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
        return written

    def _has_output(self) -> bool:
        return self._read_cursor < self._buffer_offset + len(self._buffer)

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

            dropped = self._read_cursor < self._buffer_offset
            start = max(self._read_cursor - self._buffer_offset, 0)
            end = min(start + max_bytes, len(self._buffer))
            data = bytes(self._buffer[start:end])
            self._read_cursor = self._buffer_offset + end
            truncated = dropped or self._has_output()

        try:
            result = {"text": data.decode("utf-8"), "bytes_read": len(data), "truncated": truncated}
        except UnicodeDecodeError:
            result = {
                "text": data.decode("utf-8", errors="replace"),
                "hex_preview": data[:64].hex(),
                "bytes_read": len(data),
                "truncated": truncated,
            }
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
