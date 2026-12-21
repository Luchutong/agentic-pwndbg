"""Shared NDJSON JSON-RPC wire protocol between the outer supervisor and GDB bridge.

IMPORTANT: This module is imported BOTH by the outer MCP server (in its own venv)
and by the in-process GDB Python bridge (running inside GDB's embedded Python).
It MUST remain strictly Python standard-library only (no third-party imports).
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any

PROTOCOL_VERSION = "0.1"

# Standard RPC method names exposed by the in-process GDB/pwndbg bridge.
METHOD_PING = "ping"
METHOD_INIT_TARGET = "init_target"
METHOD_RUN = "run"
METHOD_RESTART = "restart"
METHOD_BREAKPOINTS = "breakpoints"
METHOD_TRACE = "trace"
METHOD_HEAP_TRACE = "heap_trace"
METHOD_CHECKPOINT = "checkpoint"
METHOD_INSPECT_CONTEXT = "inspect_context"
METHOD_INSPECT_MEMORY = "inspect_memory"
METHOD_INSPECT_LAYOUT = "inspect_layout"
METHOD_INSPECT_HEAP = "inspect_heap"
METHOD_EVAL_BATCH = "eval_batch"
METHOD_EXEC_RAW = "exec_raw"
METHOD_GET_INFERIOR_PID = "get_inferior_pid"
METHOD_GET_MODULES = "get_modules"
METHOD_READ_MEMORY_BATCH = "read_memory_batch"
METHOD_SHUTDOWN = "shutdown"

# Canonical error codes
ERR_INVALID_REQUEST = "invalid_request"
ERR_UNKNOWN_METHOD = "unknown_method"
ERR_GDB_ERROR = "gdb_error"
ERR_PWNDBG_UNAVAILABLE = "pwndbg_unavailable"
ERR_NO_PROCESS = "no_process"
ERR_TIMEOUT = "timeout"
ERR_SIGNAL = "signal"
ERR_EXITED = "exited"
ERR_BREAKPOINT = "breakpoint"
ERR_NEEDS_CONTINUE = "needs_continue"
ERR_BRIDGE_DISCONNECTED = "bridge_disconnected"
ERR_INTERNAL = "internal_error"


@dataclass
class RpcRequest:
    method: str
    params: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def to_line(self) -> bytes:
        payload = {
            "v": PROTOCOL_VERSION,
            "id": self.id,
            "method": self.method,
            "params": self.params,
        }
        return (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )

    @classmethod
    def from_line(cls, raw: bytes | str) -> RpcRequest:
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
        data = json.loads(text)
        if not isinstance(data, dict) or not isinstance(data.get("method"), str):
            raise ValueError("Invalid RPC request frame: missing string 'method'")
        params = data.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ValueError("Invalid RPC request frame: 'params' must be an object")
        req_id = data.get("id")
        if not isinstance(req_id, str) or not req_id:
            req_id = uuid.uuid4().hex
        return cls(method=data["method"], params=params, id=req_id)


@dataclass
class RpcError:
    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            out["details"] = self.details
        return out


@dataclass
class RpcResponse:
    id: str
    ok: bool
    result: dict[str, Any] | None = None
    error: RpcError | None = None

    def to_line(self) -> bytes:
        payload: dict[str, Any] = {"v": PROTOCOL_VERSION, "id": self.id, "ok": self.ok}
        if self.ok:
            payload["result"] = self.result if self.result is not None else {}
        else:
            err = self.error or RpcError(ERR_INTERNAL, "Unknown error")
            payload["error"] = err.to_dict()
        return (json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )

    @classmethod
    def success(cls, req_id: str, result: dict[str, Any]) -> RpcResponse:
        return cls(id=req_id, ok=True, result=result)

    @classmethod
    def failure(
        cls,
        req_id: str,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> RpcResponse:
        return cls(
            id=req_id,
            ok=False,
            error=RpcError(code=code, message=message, details=details or {}),
        )

    @classmethod
    def from_line(cls, raw: bytes | str) -> RpcResponse:
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
        data = json.loads(text)
        if not isinstance(data, dict) or "ok" not in data or "id" not in data:
            raise ValueError("Invalid RPC response frame")
        ok = bool(data["ok"])
        req_id = str(data["id"])
        if ok:
            result = data.get("result")
            if result is not None and not isinstance(result, dict):
                result = {"value": result}
            return cls(id=req_id, ok=True, result=result or {})
        err_data = data.get("error") or {}
        err = RpcError(
            code=str(err_data.get("code", ERR_INTERNAL)),
            message=str(err_data.get("message", "Unknown error")),
            details=err_data.get("details") if isinstance(err_data.get("details"), dict) else {},
        )
        return cls(id=req_id, ok=False, error=err)
