"""End-to-end MCP protocol tests for both `stdio` and `streamable-http` transports."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

from agentic_pwndbg.cli import build_http_app
from agentic_pwndbg.server.mcp_server import create_mcp_server

FIXTURES_DIR = Path(__file__).parent / "fixtures"
BIN_DIR = FIXTURES_DIR / "bin"

EXPECTED_TOOLS = {
    "debug_start",
    "debug_restart",
    "debug_io",
    "debug_stop",
    "debug_run",
    "debug_scenario",
    "debug_breakpoints",
    "debug_trace",
    "debug_heap_trace",
    "debug_checkpoint",
    "inspect_context",
    "inspect_memory",
    "inspect_layout",
    "inspect_heap",
    "eval_batch",
    "exec_raw",
    "list_available_libcs",
    "find_gadgets",
}


@pytest.fixture(scope="module", autouse=True)
def build_fixtures() -> None:
    subprocess.run(["make", "-C", str(FIXTURES_DIR), "all"], check=True)


def _extract_tool_json(call_result: Any) -> dict[str, Any]:
    if getattr(call_result, "structuredContent", None) is not None:
        sc = call_result.structuredContent
        if isinstance(sc, dict):
            return sc
    for item in call_result.content:
        text = getattr(item, "text", None)
        if text:
            return json.loads(text)
    raise AssertionError(f"Could not extract JSON payload from MCP tool result: {call_result!r}")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.asyncio
async def test_mcp_stdio_end_to_end() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentic_pwndbg.cli", "--transport", "stdio"],
    )
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            tools = await session.list_tools()
            names = {t.name for t in tools.tools}
            assert EXPECTED_TOOLS.issubset(names)

            fg_tool = next(t for t in tools.tools if t.name == "find_gadgets")
            fg_desc = fg_tool.description or ""
            schema = getattr(fg_tool, "input_schema", None) or {}
            props = schema.get("properties") or {}
            assert {
                "session_id",
                "module",
                "path",
                "preset",
                "constraints",
                "terminator",
                "limit",
                "detailed",
                "verify",
                "semantic_timeout_ms",
            }.issubset(props)
            # Concise but sectioned main description; details live in per-property descriptions.
            assert 2000 <= len(fg_desc) <= 2500
            for section in (
                "MODULE RESOLUTION",
                "MATCHING",
                "TERMINATORS",
                "CONSTRAINTS & RANKING",
                "OUTPUT",
            ):
                assert section in fg_desc
            assert "\n\n" in fg_desc
            # Every schema property must carry its own description.
            for prop_name, prop_schema in props.items():
                assert isinstance(prop_schema.get("description"), str) and prop_schema["description"].strip(), (
                    f"missing property description for {prop_name}"
                )
            all_text = fg_desc + "\n" + "\n".join(str(p.get("description", "")) for p in props.values())
            for token in (
                "preset",
                "avoid_bytes",
                "must_not_clobber",
                "stack_delta",
                "semantic",
                "verify",
                "module",
                "one_gadget",
                "retf",
                "ret2csu",
                "indirect",
                "intermediate jcc/jmp/call",
                "pre-constraint/pre-uniqueness",
            ):
                assert token in all_text, token
            # Contradiction fix: indirect call/jmp included for call/jmp/any, excluded from ret/syscall.
            assert "included only when terminator is 'call', 'jmp', or 'any'" in fg_desc
            assert "included only when terminator is 'call', 'jmp', or 'any'" in props["terminator"]["description"]
            assert "excluded from default 'ret' and 'syscall'" in props["terminator"]["description"]
            # module vs path precedence is documented.
            assert "`module` wins" in fg_desc
            assert "takes precedence" in props["path"]["description"]
            ds_tool = next(t for t in tools.tools if t.name == "debug_start")
            ds_props = (getattr(ds_tool, "input_schema", None) or {}).get("properties") or {}
            assert "prebuild_gadget_index" in ds_props
            assert "prebuild_gadget_index" in (ds_tool.description or "")

            static_gadgets = _extract_tool_json(
                await session.call_tool(
                    "find_gadgets",
                    {
                        "path": str(BIN_DIR / "gadget_blob"),
                        "preset": "pop_rdi",
                        "limit": 2,
                    },
                )
            )
            assert static_gadgets["ok"] is True
            assert static_gadgets["module"]["source"] == "file"
            assert static_gadgets["total_matched"] >= 1
            assert static_gadgets["gadgets"][0]["offset"].startswith("0x")
            assert "addr" not in static_gadgets["gadgets"][0]

            bad_gadgets = _extract_tool_json(
                await session.call_tool(
                    "find_gadgets",
                    {
                        "path": str(BIN_DIR / "gadget_blob"),
                        "constraints": {"bogus": 1},
                    },
                )
            )
            assert bad_gadgets["ok"] is False
            assert bad_gadgets["error"]["stage"] == "find_gadgets"
            assert "Unknown constraints" in bad_gadgets["error"]["message"]

            started = _extract_tool_json(
                await session.call_tool(
                    "debug_start",
                    {
                        "mode": "launch",
                        "binary": str(BIN_DIR / "target_basic"),
                        "gdbinit_mode": "pwndbg_only",
                    },
                )
            )
            assert started["ok"] is True
            assert started["pwndbg_loaded"] is True
            sid = started["session_id"]

            try:
                bp = _extract_tool_json(
                    await session.call_tool(
                        "debug_breakpoints",
                        {
                            "session_id": sid,
                            "action": "add",
                            "specs": [{"location": "compute_sum"}],
                        },
                    )
                )
                assert bp["ok"] is True

                stopped = _extract_tool_json(
                    await session.call_tool(
                        "debug_run",
                        {"session_id": sid, "action": "run", "profile": "standard"},
                    )
                )
                assert stopped["ok"] is True
                assert stopped["stop_reason"] == "breakpoint"

                ev = _extract_tool_json(
                    await session.call_tool(
                        "eval_batch",
                        {"session_id": sid, "expressions": ["n", "packet_head->name"]},
                    )
                )
                assert ev["ok"] is True
                assert ev["results"]["n"]["value"] == 1
                assert ev["results"]["packet_head->name"]["value"] == "head"

                # Structured error envelope on unknown session_id (never an uncaught tool exception)
                missing = _extract_tool_json(
                    await session.call_tool("debug_run", {"session_id": "nonexistent"})
                )
                assert missing["ok"] is False
                assert missing["error"]["stage"] == "debug_run"
                assert "suggested_action" in missing["error"]
            finally:
                closed = _extract_tool_json(
                    await session.call_tool("debug_stop", {"session_id": sid})
                )
                assert closed["ok"] is True


@pytest.mark.asyncio
async def test_mcp_streamable_http_end_to_end() -> None:
    port = _free_port()
    mcp, mgr = create_mcp_server()
    app = mcp.streamable_http_app(streamable_http_path="/mcp", host="127.0.0.1")

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    serve_task = asyncio.create_task(server.serve())

    # Wait until server starts accepting connections
    for _ in range(50):
        if server.started:
            break
        await asyncio.sleep(0.05)
    assert server.started, "Streamable HTTP server did not start in time"

    try:
        url = f"http://127.0.0.1:{port}/mcp"
        async with streamable_http_client(url) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()

                tools = await session.list_tools()
                names = {t.name for t in tools.tools}
                assert EXPECTED_TOOLS.issubset(names)

                started = _extract_tool_json(
                    await session.call_tool(
                        "debug_start",
                        {
                            "mode": "launch",
                            "binary": str(BIN_DIR / "target_heap"),
                            "gdbinit_mode": "pwndbg_only",
                        },
                    )
                )
                assert started["ok"] is True
                sid = started["session_id"]

                try:
                    await session.call_tool(
                        "debug_breakpoints",
                        {
                            "session_id": sid,
                            "action": "add",
                            "specs": [{"location": "heap_inspect_point"}],
                        },
                    )
                    run_res = _extract_tool_json(
                        await session.call_tool(
                            "debug_run",
                            {"session_id": sid, "action": "run", "profile": "minimal"},
                        )
                    )
                    assert run_res["ok"] is True
                    assert run_res["stop_reason"] == "breakpoint"

                    heap_sum = _extract_tool_json(
                        await session.call_tool(
                            "inspect_heap",
                            {"session_id": sid, "view": "summary"},
                        )
                    )
                    assert heap_sum["ok"] is True
                    assert heap_sum["initialized"] is True
                    assert heap_sum["non_empty_bins"]["tcache"] >= 1
                finally:
                    await session.call_tool("debug_stop", {"session_id": sid})
    finally:
        server.should_exit = True
        await serve_task
        mgr.close_all()


def test_http_app_builds_with_and_without_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTIC_PWNDBG_TOKEN", raising=False)
    app1, mgr1 = build_http_app(host="0.0.0.0")
    try:
        assert app1 is not None
    finally:
        mgr1.close_all()

    app2, mgr2 = build_http_app(host="0.0.0.0", auth_token="optional-token")
    try:
        assert app2 is not None
    finally:
        mgr2.close_all()



def test_format_exception_strips_ansi_from_gdb_logs() -> None:
    from agentic_pwndbg.server.mcp_server import _format_exception

    class _FakeSess:
        def recent_gdb_logs(self, limit: int = 20) -> list[str]:
            return ["\x1b[31merr\x1b[0m line", "plain"]

    class _FakeMgr:
        def get_session(self, session_id: str) -> _FakeSess:
            return _FakeSess()

    out = _format_exception("stage", ValueError("bad"), _FakeMgr(), session_id="x")  # type: ignore[arg-type]
    assert out["ok"] is False
    assert out["error"]["gdb_log_tail"] == ["err line", "plain"]
