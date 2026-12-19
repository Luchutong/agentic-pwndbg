"""Unix Domain Socket NDJSON RPC server running inside GDB.

Thread-safety invariant:
- Socket accept/read/write happens on a background daemon thread.
- Every GDB / pwndbg call is marshaled onto GDB's main thread via `gdb.post_event()`
  and synchronized with a `threading.Event`.
"""

from __future__ import annotations

import os
import socket
import threading
import traceback
from typing import Any

import gdb

from agentic_pwndbg import protocol
from agentic_pwndbg.bridge.handlers import AsyncWaitToken, BridgeDispatcher, BridgeState


class GdbRpcServer:
    def __init__(self, sock_path: str) -> None:
        self.sock_path = sock_path
        self.state = BridgeState()
        self.dispatcher = BridgeDispatcher(self.state)
        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        parent = os.path.dirname(self.sock_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.sock_path)
        os.chmod(self.sock_path, 0o600)
        srv.listen(4)
        srv.settimeout(0.5)
        self._server_sock = srv

        self._thread = threading.Thread(target=self._serve_loop, name="agentic-pwndbg-rpc", daemon=True)
        self._thread.start()

    def _serve_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._server_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                self._handle_connection(conn)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
            if self.state.shutdown_requested:
                break

        try:
            self._server_sock.close()
        except OSError:
            pass
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass
        if self.state.shutdown_requested:
            gdb.post_event(self._quit_gdb)

    @staticmethod
    def _quit_gdb() -> None:
        try:
            gdb.execute("quit 0", to_string=True)
        except BaseException:
            pass

    def _handle_connection(self, conn: socket.socket) -> None:
        rfile = conn.makefile("rb")
        while not self._stop_event.is_set():
            line = rfile.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                req = protocol.RpcRequest.from_line(line)
            except Exception as exc:
                resp = protocol.RpcResponse.failure("unknown", protocol.ERR_INVALID_REQUEST, str(exc))
                conn.sendall(resp.to_line())
                continue

            resp = self._dispatch_on_main_thread(req)
            try:
                conn.sendall(resp.to_line())
            except OSError:
                break
            if self.state.shutdown_requested:
                self._stop_event.set()
                break

    def _run_on_main_thread(self, fn: Any) -> Any:
        done = threading.Event()
        holder: dict[str, Any] = {}

        def _runner() -> None:
            try:
                holder["value"] = fn()
            except BaseException as exc:  # noqa: BLE001
                holder["exc"] = exc
                holder["tb"] = traceback.format_exc(limit=5)
            finally:
                done.set()

        gdb.post_event(_runner)
        done.wait()
        if "exc" in holder:
            raise holder["exc"]
        return holder["value"]

    def _dispatch_on_main_thread(self, req: protocol.RpcRequest) -> protocol.RpcResponse:
        try:
            outcome = self._run_on_main_thread(lambda: self.dispatcher.dispatch(req))
        except BaseException as exc:  # noqa: BLE001
            return protocol.RpcResponse.failure(
                req.id,
                protocol.ERR_INTERNAL,
                str(exc),
                details={"traceback": traceback.format_exc(limit=5)},
            )

        if not isinstance(outcome, AsyncWaitToken):
            return outcome

        # Wait off GDB's main thread until `gdb.events.stop` or `gdb.events.exited` fires
        while not self._stop_event.is_set():
            if self.state.stop_event.wait(timeout=0.2):
                break

        try:
            final_result = self._run_on_main_thread(outcome.finalize_fn)
            return protocol.RpcResponse.success(req.id, final_result)
        except gdb.error as exc:
            return protocol.RpcResponse.failure(req.id, protocol.ERR_GDB_ERROR, str(exc))
        except BaseException as exc:  # noqa: BLE001
            return protocol.RpcResponse.failure(
                req.id,
                protocol.ERR_INTERNAL,
                str(exc),
                details={"traceback": traceback.format_exc(limit=5)},
            )
