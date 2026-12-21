"""End-to-end MCP protocol tests for both `stdio` and `streamable-http` transports."""

from __future__ import annotations

import asyncio
import base64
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
from agentic_pwndbg.server.session import discover_pwndbg_gdbinit

HAS_PWNDBG = discover_pwndbg_gdbinit() is not None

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
async def test_mcp_debug_io_switches_pty_mode_and_preserves_binary_input(tmp_path: Path) -> None:
    echo_bin = tmp_path / "raw_echo"
    subprocess.run(
        ["gcc", "-g", "-x", "c", "-o", str(echo_bin), "-"],
        input="""
        #include <unistd.h>
        int main(void) {
            unsigned char buf[64];
            ssize_t n;
            while ((n = read(0, buf, sizeof(buf))) > 0) {
                ssize_t off = 0;
                while (off < n) {
                    ssize_t w = write(1, buf + off, (size_t)(n - off));
                    if (w <= 0) return 1;
                    off += w;
                }
            }
            return 0;
        }
        """,
        text=True,
        check=True,
    )
    mcp, mgr = create_mcp_server()
    try:
        started = _extract_tool_json(await mcp.call_tool("debug_start", {
            "binary": str(echo_bin),
            "gdbinit_mode": "plain_gdb",
            "auto_run": "until_stdin",
            "pty_raw": False,
        }))
        assert started["ok"], started
        assert started["inferior_tty_raw"] is False
        sid = started["session_id"]
        session = mgr.get_session(sid)
        assert session.init_params["pty_raw"] is False

        payload = b"\x00\x03\x04"
        encoded = base64.b64encode(payload).decode("ascii")
        out = _extract_tool_json(await mcp.call_tool("debug_io", {
            "session_id": sid,
            "data": payload.hex(),
            "encoding": "hex",
            "expect_b64": encoded,
            "raw_mode": True,
        }))
        assert out["ok"] and out["matched"], out
        assert out["bytes_written"] == len(payload)
        assert base64.b64decode(out["stdout_b64"]) == payload

        out = _extract_tool_json(await mcp.call_tool("debug_io", {
            "session_id": sid, "raw_mode": False, "read_timeout_ms": 0,
        }))
        assert out["ok"] and not session.io.is_raw()

        session.close()
        restarted = _extract_tool_json(await mcp.call_tool("debug_restart", {
            "session_id": sid, "start_action": "none",
        }))
        assert restarted["ok"] and restarted["recovered_gdb"]
        assert not mgr.get_session(sid).io.is_raw()
    finally:
        mgr.close_all()


@pytest.fixture(scope="module")
def expect_stop_target(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("expect-stop") / "target"
    subprocess.run(
        ["gcc", "-g", "-O0", "-x", "c", "-o", str(path), "-"],
        input="""
        #include <stdlib.h>
        #include <string.h>
        #include <unistd.h>

        void stop_here(void) {}

        int main(int argc, char **argv) {
            char input;
            if (argc != 2 || read(0, &input, 1) != 1)
                return 1;
            const char diagnostic[] = "before stop";
            if (write(1, diagnostic, sizeof(diagnostic) - 1) != sizeof(diagnostic) - 1)
                return 2;
            if (strcmp(argv[1], "timeout") == 0)
                pause();
            if (strcmp(argv[1], "signal") == 0)
                abort();
            if (strcmp(argv[1], "breakpoint") == 0)
                stop_here();
            return 17;
        }
        """,
        text=True,
        check=True,
    )
    return path


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["debug_io", "debug_scenario"])
@pytest.mark.parametrize("stop", ["signal", "exited", "breakpoint", "timeout"])
async def test_mcp_expect_reports_stop_before_match(
    expect_stop_target: Path, tool: str, stop: str,
) -> None:
    mcp, mgr = create_mcp_server()
    try:
        params: dict[str, Any] = {
            "binary": str(expect_stop_target),
            "args": [stop],
            "gdbinit_mode": "plain_gdb",
            "auto_run": "until_stdin",
        }
        if stop == "breakpoint":
            params["breakpoints"] = [{"location": "stop_here"}]
        started = _extract_tool_json(await mcp.call_tool("debug_start", params))
        assert started["ok"] and started["paused_reason"] == "waiting_stdin", started
        sid = started["session_id"]
        timeout_ms = 700 if stop == "timeout" else 3000

        if tool == "debug_io":
            out = _extract_tool_json(await mcp.call_tool(tool, {
                "session_id": sid, "data": "x", "expect_text": "never printed",
                "expect_timeout_ms": timeout_ms,
            }))
        else:
            scenario = _extract_tool_json(await mcp.call_tool(tool, {
                "session_id": sid,
                "steps": [
                    {"op": "send", "data": "x"},
                    {"op": "expect", "expect_text": "never printed", "timeout_ms": timeout_ms},
                ],
            }))
            assert scenario["ok"] is False, scenario
            out = scenario["results"][1]

        assert out["ok"] is out["matched"] is False, out
        assert out["timed_out"] is (stop == "timeout"), out
        assert "before stop" in out["stdout_text_preview"]
        if stop != "timeout":
            assert out["stop_reason"] == stop
        error = out["error"]
        assert error["code"] == stop
        assert error["stage"] == "debug_io"
        assert error["recoverable"] is True
        if stop == "signal":
            assert out["signal"] == error["signal"] == "SIGABRT"
            assert error["abort"] is True
            assert out["registers"]["mode"] != "error"
        elif stop == "exited":
            assert out["exit_code"] == error["exit_code"] == 17
        elif stop == "breakpoint":
            assert error["bp_ids"] == out["bp_ids"]
            assert len(error["bp_ids"]) == 1
    finally:
        mgr.close_all()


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
            assert len(fg_desc) <= 450
            ds_tool = next(t for t in tools.tools if t.name == "debug_start")
            ds_props = (getattr(ds_tool, "input_schema", None) or {}).get("properties") or {}
            assert {"prebuild_gadget_index", "driver_cmd", "breakpoints", "auto_run"}.issubset(ds_props)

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
            assert started["pwndbg_loaded"] is HAS_PWNDBG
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


def test_mcp_schema_token_budget_and_portability() -> None:
    """Guardrail preventing tool schema/description prompt bloat and non-portable JSON Schema constructs."""
    from agentic_pwndbg.server.mcp_server import _SERVER_INSTRUCTIONS, create_mcp_server

    mcp, mgr = create_mcp_server()
    try:
        tools = asyncio.run(mcp.list_tools())
    finally:
        mgr.close_all()

    assert {t.name for t in tools} == EXPECTED_TOOLS
    assert len(_SERVER_INSTRUCTIONS) <= 1200
    schemas = {t.name: t.input_schema["properties"] for t in tools}
    assert schemas["debug_start"]["pty_raw"]["type"] == "boolean"
    assert schemas["debug_start"]["pty_raw"]["default"] is True
    assert schemas["debug_io"]["raw_mode"]["type"] == ["boolean", "null"]
    assert "raw_mode" not in next(t for t in tools if t.name == "debug_io").input_schema.get("required", [])

    desc_lengths = [len(t.description or "") for t in tools]
    assert sum(desc_lengths) <= 4000
    assert max(desc_lengths) <= 450

    payload = [
        {"name": t.name, "description": t.description, "inputSchema": t.input_schema}
        for t in tools
    ]
    total_chars = len(json.dumps(payload, ensure_ascii=False))
    assert total_chars <= 20500, f"tools/list schema grew past budget: {total_chars} chars"

    for t in tools:
        raw = json.dumps(t.input_schema)
        assert '"const":' not in raw, f"{t.name} contains JSON Schema const"
        for prop_name, prop in t.input_schema.get("properties", {}).items():
            if "anyOf" in prop:
                non_null = [x.get("type") for x in prop["anyOf"] if x.get("type") != "null"]
                assert len(non_null) <= 1, f"{t.name}.{prop_name} has mixed anyOf: {prop}"


def test_package_version_matches_pyproject() -> None:
    """Keep pyproject.toml and agentic_pwndbg.__version__ strictly synchronized."""
    import tomllib

    import agentic_pwndbg

    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert data["project"]["version"] == agentic_pwndbg.__version__
