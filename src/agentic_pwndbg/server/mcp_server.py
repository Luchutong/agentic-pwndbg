"""MCP Server exposing 13 high-density agent-friendly GDB & pwndbg tools.

Supports both `stdio` and `streamable-http` transports via `mcp` 2.x `MCPServer`.
All blocking debugger RPC calls are offloaded with `asyncio.to_thread` so the
async event loop stays responsive under concurrent HTTP sessions.
"""

from __future__ import annotations

import asyncio
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from agentic_pwndbg import __version__, protocol
from agentic_pwndbg.server.manager import SessionManager

_SERVER_INSTRUCTIONS = """\
agentic-pwndbg provides a persistent, structured GDB + pwndbg debugging session.
Prefer high-density workflows to minimize turns and token usage:
1. Start once with `debug_start` (state stays warm; symbols are not reloaded between calls).
2. Use symbolic relative addresses like `pie+0x1234`, `libc+0x21a000`, `heap+0x290`, `stack-0x18`.
3. Every `debug_run` stop returns a compact snapshot (delta registers, disasm, backtrace, inferior stdout delta).
4. Use `debug_trace` to capture up to N breakpoint hits in a single call instead of manual stepping loops.
5. Use `inspect_heap(view="summary")` before drilling down into `bins`, `chunks`, or `chunk_at`.
6. If `debug_run` times out with `hint="inferior_likely_waiting_for_stdin"`, feed input via `debug_io`.
"""


def create_mcp_server(
    manager: SessionManager | None = None,
    *,
    gdb_binary: str = "gdb",
) -> tuple[MCPServer, SessionManager]:
    """Create and configure the `MCPServer` and its backing `SessionManager`."""
    mgr = manager or SessionManager(gdb_binary=gdb_binary)
    mcp = MCPServer(
        name="agentic-pwndbg",
        version=__version__,
        instructions=_SERVER_INSTRUCTIONS,
    )

    @mcp.tool(
        name="debug_start",
        description=(
            "Start a persistent GDB + pwndbg debug session (launch, attach, core, remote, or rr_replay). "
            "Returns session_id, binary/checksec profile, and isolated inferior PTY path."
        ),
    )
    async def debug_start(
        mode: Literal["launch", "attach", "core", "remote", "rr_replay"] = "launch",
        binary: str | None = None,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        pid: int | None = None,
        core: str | None = None,
        remote: str | None = None,
        gdbinit_mode: Literal["pwndbg_only", "user_default", "plain_gdb"] = "pwndbg_only",
        pwndbg_path: str | None = None,
        follow_fork_mode: Literal["parent", "child"] | None = None,
        detach_on_fork: bool | None = None,
        ignore_signals: list[str] | None = None,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            mgr.create_session,
            mode=mode,
            binary=binary,
            args=args,
            env=env,
            cwd=cwd,
            pid=pid,
            core=core,
            remote=remote,
            gdbinit_mode=gdbinit_mode,
            pwndbg_path=pwndbg_path,
            follow_fork_mode=follow_fork_mode,
            detach_on_fork=detach_on_fork,
            ignore_signals=ignore_signals,
        )

    @mcp.tool(
        name="debug_io",
        description=(
            "Write stdin (utf-8, hex, or base64) to and/or read incremental stdout/stderr from "
            "the target process's isolated PTY."
        ),
    )
    async def debug_io(
        session_id: str,
        write_data: str | None = None,
        encoding: Literal["utf-8", "hex", "base64"] = "utf-8",
        append_newline: bool = False,
        read_timeout_ms: int = 100,
        max_bytes: int = 8192,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            written = 0
            if write_data is not None:
                written = session.io.write(
                    write_data, encoding=encoding, append_newline=append_newline
                )
            delta = session.io.read_delta(timeout_ms=read_timeout_ms, max_bytes=max_bytes)
            return {"ok": True, "bytes_written": written, **delta}

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="debug_stop",
        description="Terminate a debug session and clean up its GDB process, PTY, and temp files.",
    )
    async def debug_stop(session_id: str) -> dict[str, Any]:
        return await asyncio.to_thread(mgr.close_session, session_id)

    @mcp.tool(
        name="debug_run",
        description=(
            "Control target execution (`run`, `start`, `starti`, `continue`, `step_in`, `step_over`, "
            "`stepi`, `nexti`, `finish`, `nextcall`, `nextret`, `nextsyscall`, `reverse_continue`, `reverse_step`) "
            "with optional temporary `until` location and deterministic timeout->SIGINT interruption. "
            "Returns a compact stop snapshot (delta regs, disasm, backtrace, source, inferior stdout delta)."
        ),
    )
    async def debug_run(
        session_id: str,
        action: Literal[
            "run",
            "start",
            "starti",
            "continue",
            "step_in",
            "step_over",
            "stepi",
            "nexti",
            "finish",
            "nextcall",
            "nextret",
            "nextsyscall",
            "reverse_continue",
            "reverse_step",
        ] = "continue",
        until: str | None = None,
        count: int = 1,
        timeout_ms: int = 10000,
        profile: Literal["minimal", "standard", "pwn", "source"] = "standard",
        full_regs: bool = False,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_RUN,
                {
                    "action": action,
                    "until": until,
                    "count": count,
                    "profile": profile,
                    "full_regs": full_regs,
                },
                timeout_ms=timeout_ms,
                interrupt_on_timeout=True,
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="debug_breakpoints",
        description=(
            "Batch add, remove, toggle, or list breakpoints, hardware watchpoints, and catchpoints. "
            "Supports symbolic relative addresses like `pie+0x1234`, `libc+0x21a000`, symbols, or file:line."
        ),
    )
    async def debug_breakpoints(
        session_id: str,
        action: Literal["list", "add", "remove", "toggle"] = "list",
        specs: list[dict[str, Any]] | None = None,
        ids: list[int] | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_BREAKPOINTS,
                {
                    "action": action,
                    "specs": specs or [],
                    "ids": ids or [],
                    "enabled": enabled,
                },
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="debug_trace",
        description=(
            "Declaratively collect up to `max_hits` breakpoint hits in a single turn inside GDB "
            "without stopping on each hit. Evaluates `collect` expressions/registers at each hit."
        ),
    )
    async def debug_trace(
        session_id: str,
        locations: list[str],
        collect: list[str] | None = None,
        max_hits: int = 20,
        timeout_ms: int = 10000,
        start_action: Literal["continue", "run"] = "continue",
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_TRACE,
                {
                    "locations": locations,
                    "collect": collect or [],
                    "max_hits": max_hits,
                    "start_action": start_action,
                },
                timeout_ms=timeout_ms,
                interrupt_on_timeout=True,
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="debug_checkpoint",
        description="Save, restore, list, or delete GDB execution checkpoints for fast single-threaded rewind.",
    )
    async def debug_checkpoint(
        session_id: str,
        action: Literal["list", "save", "restore", "delete"] = "list",
        checkpoint_id: int | None = None,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_CHECKPOINT,
                {"action": action, "checkpoint_id": checkpoint_id},
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="inspect_context",
        description=(
            "Inspect current execution context on demand: registers (delta or full) with pwndbg pointer chains, "
            "disassembly with branch hints, source window, backtrace, and optional stack telescope."
        ),
    )
    async def inspect_context(
        session_id: str,
        full_regs: bool = False,
        disasm_lines: int = 8,
        bt_limit: int = 12,
        source_lines: int = 3,
        include_stack: bool = False,
        stack_count: int = 8,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_INSPECT_CONTEXT,
                {
                    "full_regs": full_regs,
                    "disasm_lines": disasm_lines,
                    "bt_limit": bt_limit,
                    "source_lines": source_lines,
                    "include_stack": include_stack,
                    "stack_count": stack_count,
                },
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="inspect_memory",
        description=(
            "Inspect process memory via pwndbg `telescope` (recursive pointer chains), `hexdump`, "
            "`disasm`, or permission/mapping-filtered `search` (string, hex, or int)."
        ),
    )
    async def inspect_memory(
        session_id: str,
        mode: Literal["telescope", "hexdump", "disasm", "search"] = "telescope",
        address: str | None = None,
        count: int = 8,
        size: int = 64,
        pattern: str | None = None,
        pattern_type: Literal["string", "hex", "int"] = "string",
        perms: str | None = None,
        mapping: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_INSPECT_MEMORY,
                {
                    "mode": mode,
                    "address": address,
                    "count": count,
                    "size": size,
                    "pattern": pattern,
                    "pattern_type": pattern_type,
                    "perms": perms,
                    "mapping": mapping,
                    "limit": limit,
                },
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="inspect_layout",
        description=(
            "Inspect virtual address space layout via `pwndbg.aglib.vmmap`: filtered `vmmap`, "
            "`bases` (pie/libc/ld/heap/stack), batch `addr_info` reverse lookup, or `got_plt`."
        ),
    )
    async def inspect_layout(
        session_id: str,
        view: Literal["vmmap", "bases", "addr_info", "got_plt"] = "vmmap",
        filter: str | None = None,
        perms: str | None = None,
        addresses: list[str] | None = None,
        limit: int = 60,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_INSPECT_LAYOUT,
                {
                    "view": view,
                    "filter": filter,
                    "perms": perms,
                    "addresses": addresses or [],
                    "limit": limit,
                },
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="inspect_heap",
        description=(
            "Graded GLibc heap inspection via `pwndbg.aglib.heap`: start with `summary` (compact), "
            "then drill into `bins`, paginated `chunks`, or `chunk_at` for a specific chunk address."
        ),
    )
    async def inspect_heap(
        session_id: str,
        view: Literal["summary", "bins", "chunks", "chunk_at"] = "summary",
        address: str | None = None,
        bin_types: list[str] | None = None,
        limit: int = 32,
        offset: int = 0,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_INSPECT_HEAP,
                {
                    "view": view,
                    "address": address,
                    "bin_types": bin_types,
                    "limit": limit,
                    "offset": offset,
                },
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="eval_batch",
        description=(
            "Evaluate multiple C/GDB expressions or variables in a single call with depth and "
            "array-length caps to prevent context overflow."
        ),
    )
    async def eval_batch(
        session_id: str,
        expressions: list[str],
        frame: int = 0,
        max_depth: int = 2,
        max_elements: int = 16,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_EVAL_BATCH,
                {
                    "expressions": expressions,
                    "frame": frame,
                    "max_depth": max_depth,
                    "max_elements": max_elements,
                },
            )

        return await asyncio.to_thread(_do)

    @mcp.tool(
        name="exec_raw",
        description=(
            "Controlled escape hatch for any GDB/pwndbg command or short GDB Python snippet not covered "
            "by structured tools. Strips ANSI and caps output with spill-to-disk on truncation."
        ),
    )
    async def exec_raw(
        session_id: str,
        command: str | None = None,
        python_code: str | None = None,
        max_chars: int = 4096,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            resp = session.call(
                protocol.METHOD_EXEC_RAW,
                {"command": command, "python_code": python_code},
                apply_budget=False,
            )
            if resp.get("ok", True) and isinstance(resp.get("output"), str):
                resp["_max_chars"] = max_chars
                return session._finalize(resp, protocol.METHOD_EXEC_RAW, apply_budget=True)
            return resp

        return await asyncio.to_thread(_do)

    return mcp, mgr
