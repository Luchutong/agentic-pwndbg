"""MCP Server exposing 16 high-density agent-friendly GDB & pwndbg tools.

Supports both `stdio` and `streamable-http` transports via `mcp` 2.x `MCPServer`.
All blocking debugger RPC calls are offloaded with `asyncio.to_thread` and wrapped
in a uniform structured error envelope so clients never receive opaque tool crashes.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from agentic_pwndbg import __version__, protocol
from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.manager import SessionManager

_SERVER_INSTRUCTIONS = """\
agentic-pwndbg provides a persistent, structured GDB + pwndbg debugging session.
Prefer high-density workflows to minimize turns and token usage:
1. Start once with `debug_start` (supports direct binaries as well as custom `ld_path` + `library_path` + `target_binary` with accurate checksec and GLIBC compatibility pre-checks).
2. Use lossless `stdout_b64` / `stdout_hex` whenever parsing raw binary output; `stdout_text_preview` is escaped for readability only.
3. Use `debug_io` with `expect_text`/`expect_regex`/`expect_b64` to wait for prompts and reply in 1 call, or `debug_scenario` to run multi-step workflows server-side.
4. Use `debug_restart` to cleanly restart an exited process or auto-recover a desynchronized session under the same `session_id`.
5. Use symbolic relative addresses like `pie+0x1234`, `libc+0x21a000`, `heap+0x290`, `stack-0x18`, and `inspect_layout(view="libc")` for loaded libc info.
6. `eval_batch` evaluates C/GDB expressions (e.g. `(char*)$rax`, `n`), NOT GDB CLI commands (`x/s`, `info`). Use `inspect_memory` or `exec_raw` for those.
"""


def _format_exception(
    stage: str,
    exc: Exception,
    mgr: SessionManager,
    session_id: str | None = None,
) -> dict[str, Any]:
    gdb_logs: list[str] = []
    recoverable = True
    suggested_action = "Inspect error details and retry."
    code = protocol.ERR_INTERNAL

    if isinstance(exc, KeyError):
        code = protocol.ERR_INVALID_REQUEST
        recoverable = False
        suggested_action = "Start a new session with `debug_start`."
    elif isinstance(exc, ValueError):
        code = protocol.ERR_INVALID_REQUEST
        suggested_action = "Check tool arguments and retry."
    elif isinstance(exc, TimeoutError):
        code = protocol.ERR_TIMEOUT
        suggested_action = "Call `debug_restart(session_id=...)` if the session is unresponsive."
    elif isinstance(exc, RuntimeError):
        code = protocol.ERR_BRIDGE_DISCONNECTED
        suggested_action = "Call `debug_restart(session_id=...)` to auto-recover the GDB process."

    if session_id:
        try:
            sess = mgr.get_session(session_id)
            gdb_logs = sess.recent_gdb_logs(15)
        except Exception:
            pass

    err: dict[str, Any] = {
        "code": code,
        "stage": stage,
        "message": str(exc),
        "recoverable": recoverable,
        "suggested_action": suggested_action,
    }
    if gdb_logs:
        err["gdb_log_tail"] = gdb_logs
    return {"ok": False, "error": err}


async def _run_tool(
    stage: str,
    mgr: SessionManager,
    fn: Callable[[], dict[str, Any]],
    *,
    session_id: str | None = None,
) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(fn)
    except Exception as exc:
        return _format_exception(stage, exc, mgr, session_id=session_id)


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
            "Supports custom `ld_path` + `library_path` + `target_binary` (or direct loader invocation), "
            "auto-detecting the real target ELF for accurate checksec, symbol loading, and GLIBC compatibility checks."
        ),
    )
    async def debug_start(
        mode: Literal["launch", "attach", "core", "remote", "rr_replay"] = "launch",
        binary: str | None = None,
        target_binary: str | None = None,
        ld_path: str | None = None,
        library_path: str | None = None,
        symbol_files: list[str] | None = None,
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
        return await _run_tool(
            "debug_start",
            mgr,
            lambda: mgr.create_session(
                mode=mode,
                binary=binary,
                target_binary=target_binary,
                ld_path=ld_path,
                library_path=library_path,
                symbol_files=symbol_files,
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
            ),
        )

    @mcp.tool(
        name="debug_restart",
        description=(
            "Cleanly restart the target process inside an existing session (even after exit or execve). "
            "If the underlying GDB process desynchronized or crashed, automatically recycles GDB under the same `session_id`."
        ),
    )
    async def debug_restart(
        session_id: str,
        start_action: Literal["run", "start", "starti", "none"] = "run",
        clear_breakpoints: bool = False,
        profile: Literal["minimal", "standard", "pwn", "source"] = "standard",
        timeout_ms: int = 10000,
    ) -> dict[str, Any]:
        return await _run_tool(
            "debug_restart",
            mgr,
            lambda: mgr.restart_session(
                session_id,
                start_action=start_action,
                clear_breakpoints=clear_breakpoints,
                profile=profile,
                timeout_ms=timeout_ms,
            ),
            session_id=session_id,
        )

    @mcp.tool(
        name="debug_io",
        description=(
            "Binary-safe PTY I/O for the target process. Supports optional `expect_text`/`expect_regex`/`expect_b64` "
            "to wait for a prompt before writing `write_data` (`utf-8`/`hex`/`base64`). Always returns lossless "
            "`stdout_b64`, `stdout_hex`, `stdout_offset`, `stdout_len`, and escaped `stdout_text_preview`."
        ),
    )
    async def debug_io(
        session_id: str,
        write_data: str | None = None,
        encoding: Literal["utf-8", "hex", "base64"] = "utf-8",
        append_newline: bool = False,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
        expect_timeout_ms: int = 3000,
        read_timeout_ms: int = 100,
        max_bytes: int = 8192,
    ) -> dict[str, Any]:
        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            has_expect = any(x is not None for x in (expect_text, expect_regex, expect_b64))
            if has_expect:
                exp = session.io.expect(
                    expect_text=expect_text,
                    expect_regex=expect_regex,
                    expect_b64=expect_b64,
                    timeout_ms=expect_timeout_ms,
                    max_bytes=max(max_bytes, 65536),
                )
                written = 0
                if exp.get("matched") and write_data is not None:
                    written = session.io.write(
                        write_data, encoding=encoding, append_newline=append_newline
                    )
                return {"ok": bool(exp.get("matched", False)), "bytes_written": written, **exp}

            written = 0
            if write_data is not None:
                written = session.io.write(
                    write_data, encoding=encoding, append_newline=append_newline
                )
            delta = session.io.read_delta(timeout_ms=read_timeout_ms, max_bytes=max_bytes)
            return {"ok": True, "bytes_written": written, **delta}

        return await _run_tool("debug_io", mgr, _do, session_id=session_id)

    @mcp.tool(
        name="debug_stop",
        description="Terminate a debug session and clean up its GDB process, PTY, and temp files.",
    )
    async def debug_stop(session_id: str) -> dict[str, Any]:
        return await _run_tool(
            "debug_stop", mgr, lambda: mgr.close_session(session_id), session_id=session_id
        )

    @mcp.tool(
        name="debug_run",
        description=(
            "Control target execution (`run`, `restart`, `start`, `starti`, `continue`, `step_in`, `step_over`, "
            "`stepi`, `nexti`, `finish`, `nextcall`, `nextret`, `nextsyscall`, `reverse_continue`, `reverse_step`) "
            "with optional temporary `until` location and timeout->SIGINT interruption. "
            "Returns a compact stop snapshot plus lossless `stdout_b64`/`stdout_hex`/`stdout_text_preview`."
        ),
    )
    async def debug_run(
        session_id: str,
        action: Literal[
            "run",
            "restart",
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
            if action == "restart":
                return mgr.restart_session(
                    session_id,
                    start_action="run",
                    profile=profile,
                    timeout_ms=timeout_ms,
                )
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

        return await _run_tool("debug_run", mgr, _do, session_id=session_id)

    @mcp.tool(
        name="debug_scenario",
        description=(
            "Execute a batch of ordered debugging/I/O steps server-side in a single turn. "
            "Supported step `op` values: `breakpoint`, `run`, `start`, `continue`, `restart`, `step_over`, "
            "`step_in`, `finish`, `send`, `expect`, `expect_and_send`, `read_io`, `inspect_context`, "
            "`inspect_memory`, `inspect_layout`, `inspect_heap`, `eval_batch`, `exec_raw`."
        ),
    )
    async def debug_scenario(
        session_id: str,
        steps: list[dict[str, Any]],
        stop_on_error: bool = True,
    ) -> dict[str, Any]:
        return await _run_tool(
            "debug_scenario",
            mgr,
            lambda: mgr.run_scenario(session_id, steps, stop_on_error=stop_on_error),
            session_id=session_id,
        )

    @mcp.tool(
        name="debug_breakpoints",
        description=(
            "Batch add, remove, toggle, or list breakpoints, hardware watchpoints, and catchpoints. "
            "Location formats: symbol (`main`), hex addr (`0x400d81` or `*0x400d81`), relative (`pie+0x1234`, `libc+0x21a000`), or `file:line`."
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

        return await _run_tool("debug_breakpoints", mgr, _do, session_id=session_id)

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

        return await _run_tool("debug_trace", mgr, _do, session_id=session_id)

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

        return await _run_tool("debug_checkpoint", mgr, _do, session_id=session_id)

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

        return await _run_tool("inspect_context", mgr, _do, session_id=session_id)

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

        return await _run_tool("inspect_memory", mgr, _do, session_id=session_id)

    @mcp.tool(
        name="inspect_layout",
        description=(
            "Inspect virtual address space layout via `pwndbg.aglib.vmmap`: filtered `vmmap`, "
            "`bases` (pie/libc/ld/heap/stack), batch `addr_info` reverse lookup, `got_plt`, or `libc` (version, base, key symbol offsets)."
        ),
    )
    async def inspect_layout(
        session_id: str,
        view: Literal["vmmap", "bases", "addr_info", "got_plt", "libc"] = "vmmap",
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

        return await _run_tool("inspect_layout", mgr, _do, session_id=session_id)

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

        return await _run_tool("inspect_heap", mgr, _do, session_id=session_id)

    @mcp.tool(
        name="eval_batch",
        description=(
            "Evaluate multiple C/GDB expressions or variables (e.g. `n`, `(char*)$rax`, `*(uint64_t*)0x6020b8`) "
            "in a single call with depth/element caps. Does NOT execute GDB CLI commands like `x/s` (use `inspect_memory` or `exec_raw`)."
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

        return await _run_tool("eval_batch", mgr, _do, session_id=session_id)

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

        return await _run_tool("exec_raw", mgr, _do, session_id=session_id)

    @mcp.tool(
        name="list_available_libcs",
        description=(
            "Scan local Ubuntu directories (system, ~/how2heap, ~/glibc-all-in-one, or custom `extra_dirs`) "
            "to list available libc.so.6 and ld-linux loader pairs for `debug_start`."
        ),
    )
    async def list_available_libcs(
        extra_dirs: list[str] | None = None,
    ) -> dict[str, Any]:
        return await _run_tool(
            "list_available_libcs",
            mgr,
            lambda: {
                "ok": True,
                "libcs": elf_inspect.list_available_libcs(extra_dirs=extra_dirs),
            },
        )

    return mcp, mgr
