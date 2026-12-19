"""CLI entrypoint for `agentic-pwndbg` (MCP stdio / Streamable HTTP + environment check)."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse

from agentic_pwndbg import __version__
from agentic_pwndbg.server.mcp_server import create_mcp_server
from agentic_pwndbg.server.session import discover_pwndbg_gdbinit


class BearerAuthMiddleware:
    """Optional ASGI middleware enforcing `Authorization: Bearer <token>` when configured."""

    def __init__(self, app: Any, token: str) -> None:
        self.app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        auth_val: bytes | None = None
        for key, value in scope.get("headers", ()):
            if key.lower() == b"authorization":
                auth_val = value
                break
        if auth_val is None or not hmac.compare_digest(auth_val, self._expected):
            resp = JSONResponse(
                {"error": "unauthorized", "message": "Valid Bearer token required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await resp(scope, receive, send)
            return
        await self.app(scope, receive, send)


def build_http_app(
    *,
    host: str = "127.0.0.1",
    path: str = "/mcp",
    json_response: bool = False,
    stateless_http: bool = False,
    auth_token: str | None = None,
    gdb_binary: str = "gdb",
) -> tuple[Any, Any]:
    """Build the Streamable HTTP ASGI app (optional Bearer token via arg or env)."""
    token = auth_token or os.environ.get("AGENTIC_PWNDBG_TOKEN")
    mcp, mgr = create_mcp_server(gdb_binary=gdb_binary)
    app: Any = mcp.streamable_http_app(
        streamable_http_path=path,
        json_response=json_response,
        stateless_http=stateless_http,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        host=host,
    )
    if token:
        app = BearerAuthMiddleware(app, token)
    return app, mgr


def _check_env(gdb_binary: str, pwndbg_path: str | None) -> dict[str, object]:
    gdb_resolved = shutil.which(gdb_binary)
    gdb_version = None
    if gdb_resolved:
        try:
            out = subprocess.check_output([gdb_resolved, "--version"], text=True, timeout=5)
            gdb_version = out.splitlines()[0].strip() if out else None
        except Exception as exc:
            gdb_version = f"error: {exc}"
    pwn_init = discover_pwndbg_gdbinit(pwndbg_path)
    bridge_entry = Path(__file__).resolve().parent / "bridge" / "entry.py"
    return {
        "version": __version__,
        "python": sys.version.split()[0],
        "gdb_path": gdb_resolved,
        "gdb_version": gdb_version,
        "pwndbg_gdbinit": str(pwn_init) if pwn_init else None,
        "bridge_entry": str(bridge_entry),
        "bridge_exists": bridge_entry.is_file(),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentic-pwndbg",
        description="Agent-first GDB & pwndbg MCP server (stdio + Streamable HTTP).",
    )
    parser.add_argument("--version", action="version", version=f"agentic-pwndbg {__version__}")
    parser.add_argument(
        "--check-env",
        action="store_true",
        help="Inspect local GDB, pwndbg, and bridge installation and exit.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
        help="MCP transport mode (default: stdio).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for streamable-http transport (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Bind port for streamable-http transport (default: 8765).",
    )
    parser.add_argument(
        "--path",
        default="/mcp",
        help="Endpoint path for streamable-http transport (default: /mcp).",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        help="Optional Bearer token for Streamable HTTP requests (or set AGENTIC_PWNDBG_TOKEN).",
    )
    parser.add_argument(
        "--stateless-http",
        action="store_true",
        help="Run Streamable HTTP in stateless mode.",
    )
    parser.add_argument(
        "--json-response",
        action="store_true",
        help="Prefer JSON responses over SSE streams in Streamable HTTP mode.",
    )
    parser.add_argument(
        "--gdb",
        default="gdb",
        help="Path or name of GDB binary (default: gdb).",
    )
    parser.add_argument(
        "--pwndbg-path",
        default=None,
        help="Explicit path to pwndbg directory or gdbinit.py (used by --check-env).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.check_env:
        info = _check_env(args.gdb, args.pwndbg_path)
        print(json.dumps(info, indent=2))
        return 0 if info["gdb_path"] and info["bridge_exists"] else 1

    if args.transport == "stdio":
        mcp, mgr = create_mcp_server(gdb_binary=args.gdb)
        try:
            mcp.run(transport="stdio")
        finally:
            mgr.close_all()
        return 0

    app, mgr = build_http_app(
        host=args.host,
        path=args.path,
        json_response=args.json_response,
        stateless_http=args.stateless_http,
        auth_token=args.auth_token,
        gdb_binary=args.gdb,
    )
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        mgr.close_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
