"""MCP tools for persistent GDB and pwndbg sessions."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.types import Tool
from pydantic import Field

from agentic_pwndbg import __version__, protocol
from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.gadgets import find_gadgets as find_gadgets_service
from agentic_pwndbg.server.manager import SessionManager
from agentic_pwndbg.server.schemas import (
    AutoContinueOption,
    AutoRunOption,
    DriverRelease,
    SaveSnapshotOption,
    ScenarioStep,
    compact_input_schema,
)
from agentic_pwndbg.server.schemas import _coerce_auto_continue as _coerce_auto_continue
from agentic_pwndbg.server.schemas import _coerce_auto_run as _coerce_auto_run
from agentic_pwndbg.server.schemas import _coerce_save_snapshot as _coerce_save_snapshot

_SERVER_INSTRUCTIONS = """\
- Start with debug_start. Set startup breakpoints and use auto_run='until_stdin' to stop at the first stdin read.
- For managed attach, launch via driver_cmd and pass release_driver when resuming GDB.
- Use module-relative addresses such as pie!main+0x20 or libc+0x1234.
- Use debug_run to stop at stdin or on output. debug_io auto-continues at waiting_stdin and returns stdout_b64 and stdout_hex for binary data.
- Batch execution, I/O, and assertions in debug_scenario. Use eval_batch for multiple expressions.
- Inspect execution with inspect_context, mappings with inspect_layout, and heap state with inspect_heap. Use raw memory mode for lossless bytes.
- Restart with debug_restart and close with debug_stop.
"""


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text)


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
            gdb_logs = [_strip_ansi(str(line)) for line in sess.recent_gdb_logs(10)]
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


class _DebuggerMCPServer(MCPServer):
    async def list_tools(self) -> list[Tool]:
        tools = await super().list_tools()
        for tool in tools:
            tool.input_schema = compact_input_schema(tool.input_schema)
        return tools


def create_mcp_server(
    manager: SessionManager | None = None,
    *,
    gdb_binary: str = "gdb",
) -> tuple[MCPServer, SessionManager]:
    """Create and configure the `MCPServer` and its backing `SessionManager`."""
    mgr = manager or SessionManager(gdb_binary=gdb_binary)
    mcp = _DebuggerMCPServer(
        name="agentic-pwndbg", version=__version__, instructions=_SERVER_INSTRUCTIONS
    )

    async def call_session(
        method: str,
        session_id: str,
        /,
        *,
        stage: str | None = None,
        call_options: dict[str, Any] | None = None,
        **params: Any,
    ) -> dict[str, Any]:
        return await _run_tool(
            stage or method,
            mgr,
            lambda: mgr.get_session(session_id).call(method, params, **(call_options or {})),
            session_id=session_id,
        )

    @mcp.tool(
        description="Launch, attach, or open a core, remote, or rr session. Set startup breakpoints or "
        "prebuild_gadget_index. Launch with custom libc or stop at the first stdin read."
    )
    async def debug_start(
        mode: Literal["launch", "attach", "core", "remote", "rr_replay"] = "launch",
        binary: str | None = None,
        target_binary: str | None = None,
        ld_path: str | None = None,
        library_path: str | None = None,
        libc_path: str | None = None,
        symbol_files: list[str] | None = None,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        pid: int | None = None,
        pid_file: str | None = None,
        process_name: str | None = None,
        attach_timeout_ms: int = 5000,
        driver_cmd: Annotated[list[str] | None, Field(description="Managed command for attach mode.")] = None,
        driver_cwd: str | None = None,
        driver_env: dict[str, str] | None = None,
        driver_ready_regex: Annotated[str | None, Field(description="Readiness regex with optional PID capture.")] = None,
        driver_timeout_ms: int = 10000,
        breakpoints: Annotated[list[dict[str, Any]] | None, Field(description="Startup specs as in debug_breakpoints.")] = None,
        core: str | None = None,
        remote: str | None = None,
        gdbinit_mode: Literal["pwndbg_only", "user_default", "plain_gdb"] = "pwndbg_only",
        pwndbg_path: str | None = None,
        follow_fork_mode: Literal["parent", "child"] | None = "parent",
        detach_on_fork: bool | None = None,
        ignore_signals: list[str] | None = None,
        main_arena_addr: Annotated[str | None, Field(description="Arena override retained across restarts.")] = None,
        auto_run: AutoRunOption = "false",
        auto_run_timeout_ms: int = 10000,
        prebuild_gadget_index: bool = False,
        pty_raw: bool = True,
    ) -> dict[str, Any]:
        res = await _run_tool(
            "debug_start",
            mgr,
            lambda: mgr.create_session(
                mode=mode,
                binary=binary,
                target_binary=target_binary,
                ld_path=ld_path,
                library_path=library_path,
                libc_path=libc_path,
                symbol_files=symbol_files,
                args=args,
                env=env,
                cwd=cwd,
                pid=pid,
                pid_file=pid_file,
                process_name=process_name,
                attach_timeout_ms=attach_timeout_ms,
                driver_cmd=driver_cmd,
                driver_cwd=driver_cwd,
                driver_env=driver_env,
                driver_ready_regex=driver_ready_regex,
                driver_timeout_ms=driver_timeout_ms,
                breakpoints=breakpoints,
                core=core,
                remote=remote,
                gdbinit_mode=gdbinit_mode,
                pwndbg_path=pwndbg_path,
                follow_fork_mode=follow_fork_mode,
                detach_on_fork=detach_on_fork,
                ignore_signals=ignore_signals,
                main_arena_addr=main_arena_addr,
                auto_run=auto_run,
                auto_run_timeout_ms=auto_run_timeout_ms,
                pty_raw=pty_raw,
            ),
        )
        if prebuild_gadget_index and isinstance(res, dict) and res.get("ok") and res.get("session_id"):
            try:
                res["gadget_index_prebuild"] = mgr.schedule_gadget_prebuild(res["session_id"])
            except Exception as exc:
                res["gadget_index_prebuild"] = {"status": "error", "message": str(exc)}
        return res

    @mcp.tool(description="Restart the target in place. Session ID and output offsets persist.")
    async def debug_restart(
        session_id: str,
        start_action: Literal["run", "start", "starti", "until_stdin", "none"] = "run",
        clear_breakpoints: bool = False,
        profile: Literal["minimal", "standard", "pwn", "source"] = "standard",
        timeout_ms: int = 10000,
        until_stdin: Annotated[bool | None, Field(description="Defaults true for run or until_stdin.")] = None,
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
                until_stdin=until_stdin,
            ),
            session_id=session_id,
        )

    @mcp.tool(
        description="Read or write binary-safe PTY I/O. Match stdout with expect_*. Auto-continue at "
        "waiting_stdin or return needs_continue at a breakpoint. Read raw bytes from stdout_b64 "
        "or stdout_hex."
    )
    async def debug_io(
        session_id: str,
        data: Annotated[str | None, Field(description="Inferior stdin (aliases write_data, send_data).")] = None,
        write_data: str | None = None,
        send_data: str | None = None,
        encoding: Literal["utf-8", "hex", "base64"] = "utf-8",
        append_newline: bool = False,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
        expect_timeout_ms: int = 3000,
        read_timeout_ms: int = 100,
        max_bytes: int = 8192,
        auto_continue: AutoContinueOption = "auto",
        until_idle_ms: int | None = None,
        continue_timeout_ms: int = 5000,
        raw_mode: bool | None = None,
    ) -> dict[str, Any]:
        effective_data = data if data is not None else (write_data if write_data is not None else send_data)
        return await _run_tool(
            "debug_io",
            mgr,
            lambda: mgr.io_interact(
                session_id,
                data=effective_data,
                encoding=encoding,
                append_newline=append_newline,
                expect_text=expect_text,
                expect_regex=expect_regex,
                expect_b64=expect_b64,
                expect_timeout_ms=expect_timeout_ms,
                read_timeout_ms=read_timeout_ms,
                max_bytes=max_bytes,
                auto_continue=auto_continue,
                until_idle_ms=until_idle_ms,
                continue_timeout_ms=continue_timeout_ms,
                raw_mode=raw_mode,
            ),
            session_id=session_id,
        )

    @mcp.tool(description="Close a session and release its debugger resources.")
    async def debug_stop(session_id: str) -> dict[str, Any]:
        return await _run_tool(
            "debug_stop", mgr, lambda: mgr.close_session(session_id), session_id=session_id
        )

    @mcp.tool(
        description="Run, continue, step, or reverse-step. Stop at a location, stdin read, or stdout "
        "condition. Returns inferior state and pause reason."
    )
    async def debug_run(
        session_id: str,
        action: Literal[
            "run",
            "restart",
            "start",
            "starti",
            "continue",
            "continue_until_stdin",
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
        until: Annotated[str | None, Field(description="'waiting_stdin' (stdin/io) or symbol/address/line.")] = None,
        until_pc: str | None = None,
        until_stdin: bool = False,
        until_output: str | None = None,
        until_output_regex: str | None = None,
        until_idle_ms: int | None = None,
        release_driver: DriverRelease | None = None,
        count: int = 1,
        timeout_ms: int = 10000,
        profile: Literal["minimal", "standard", "pwn", "source"] = "standard",
        full_regs: bool = False,
        include: list[str] | None = None,
        verbose_on_wait: bool = False,
    ) -> dict[str, Any]:
        rel_payload = release_driver.to_payload() if release_driver is not None else None

        def _do() -> dict[str, Any]:
            if action == "restart":
                return mgr.restart_session(
                    session_id,
                    start_action="until_stdin" if until_stdin else "run",
                    profile=profile,
                    timeout_ms=timeout_ms,
                    until_stdin=until_stdin,
                    release_driver=rel_payload,
                )
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_RUN,
                {
                    "action": action,
                    "until": until,
                    "until_pc": until_pc,
                    "until_stdin": until_stdin,
                    "count": count,
                    "profile": profile,
                    "full_regs": full_regs,
                    "include": include,
                    "verbose_on_wait": verbose_on_wait,
                },
                timeout_ms=timeout_ms,
                interrupt_on_timeout=True,
                until_output=until_output,
                until_output_regex=until_output_regex,
                until_idle_ms=until_idle_ms,
                release_driver=rel_payload,
            )

        return await _run_tool("debug_run", mgr, _do, session_id=session_id)

    @mcp.tool(
        description="Run ordered debugger steps. Ops: send, expect, expect_and_send, read_io, run, "
        "continue, continue_until_stdin, restart, start, starti, step_in, step_over, stepi, "
        "nexti, finish, breakpoint, eval, inspect_context, inspect_memory, inspect_layout, "
        "inspect_heap, exec_raw, assert_output, assert_expr, assert_mem, release_driver, "
        "driver_send. Use expect_* for output matching."
    )
    async def debug_scenario(
        session_id: str,
        steps: list[ScenarioStep],
        stop_on_error: bool = True,
        initial_vars: Annotated[dict[str, Any] | None, Field(description="Variables for data_expr and assert_expr.")] = None,
    ) -> dict[str, Any]:
        step_dicts: list[dict[str, Any]] = []
        for s in steps:
            d = s.model_dump(exclude_none=True)
            if s.release_driver is not None:
                d["release_driver"] = s.release_driver.to_payload()
            step_dicts.append(d)
        return await _run_tool(
            "debug_scenario",
            mgr,
            lambda: mgr.run_scenario(
                session_id,
                step_dicts,
                stop_on_error=stop_on_error,
                initial_vars=initial_vars,
            ),
            session_id=session_id,
        )

    @mcp.tool(description="Manage breakpoints, watchpoints, and catchpoints in batches.")
    async def debug_breakpoints(
        session_id: str,
        action: Literal["list", "add", "remove", "toggle"] = "list",
        specs: list[dict[str, Any]] | None = None,
        ids: list[int] | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        return await call_session(
            protocol.METHOD_BREAKPOINTS, session_id,
            stage="debug_breakpoints",
            action=action,
            specs=specs or [],
            ids=ids or [],
            enabled=enabled,
        )

    @mcp.tool(description="Collect expressions and registers across breakpoint hits.")
    async def debug_trace(
        session_id: str,
        locations: list[str],
        collect: list[str] | None = None,
        max_hits: int = 20,
        timeout_ms: int = 10000,
        start_action: Literal["continue", "run"] = "continue",
        release_driver: DriverRelease | None = None,
    ) -> dict[str, Any]:
        rel_payload = release_driver.to_payload() if release_driver is not None else None

        return await call_session(
            protocol.METHOD_TRACE, session_id,
            stage="debug_trace",
            call_options=dict(
                timeout_ms=timeout_ms,
                interrupt_on_timeout=True,
                release_driver=rel_payload,
            ),
            locations=locations,
            collect=collect or [],
            max_hits=max_hits,
            start_action=start_action,
        )

    @mcp.tool(
        description="Trace malloc, calloc, realloc, and free, including on stripped libc. Filter by "
        "operation or caller."
    )
    async def debug_heap_trace(
        session_id: str,
        max_events: int = 50,
        timeout_ms: int = 10000,
        start_action: Literal["continue", "run"] = "continue",
        ops: list[Literal["malloc", "calloc", "realloc", "free"]] | None = None,
        skip_loader: bool = True,
        caller_filter: str | None = None,
        until_output: str | None = None,
        until_idle_ms: int | None = None,
        release_driver: DriverRelease | None = None,
    ) -> dict[str, Any]:
        rel_payload = release_driver.to_payload() if release_driver is not None else None

        return await call_session(
            protocol.METHOD_HEAP_TRACE, session_id,
            stage="debug_heap_trace",
            call_options=dict(
                timeout_ms=timeout_ms,
                interrupt_on_timeout=True,
                until_output=until_output,
                until_idle_ms=until_idle_ms,
                release_driver=rel_payload,
            ),
            max_events=max_events,
            start_action=start_action,
            ops=ops or ["malloc", "calloc", "realloc", "free"],
            skip_loader=skip_loader,
            caller_filter=caller_filter,
        )

    @mcp.tool(description="Manage GDB checkpoints for single-threaded rewind.")
    async def debug_checkpoint(
        session_id: str,
        action: Literal["list", "save", "restore", "delete"] = "list",
        checkpoint_id: int | None = None,
    ) -> dict[str, Any]:
        return await call_session(
            protocol.METHOD_CHECKPOINT, session_id,
            stage="debug_checkpoint",
            action=action,
            checkpoint_id=checkpoint_id,
        )

    @mcp.tool(description="Read registers, disassembly, source, backtrace, and stack.")
    async def inspect_context(
        session_id: str,
        full_regs: bool = False,
        disasm_lines: int = 8,
        bt_limit: int = 12,
        source_lines: int = 3,
        include_stack: bool = False,
        stack_count: int = 8,
        include: list[str] | None = None,
    ) -> dict[str, Any]:
        return await call_session(
            protocol.METHOD_INSPECT_CONTEXT, session_id,
            full_regs=full_regs,
            disasm_lines=disasm_lines,
            bt_limit=bt_limit,
            source_lines=source_lines,
            include_stack=include_stack,
            stack_count=stack_count,
            include=include,
        )

    @mcp.tool(description="Read, disassemble, or search memory. Raw mode is lossless.")
    async def inspect_memory(
        session_id: str,
        mode: Literal["telescope", "hexdump", "raw", "disasm", "search"] = "telescope",
        address: str | None = None,
        count: int = 8,
        size: int = 64,
        pattern: str | None = None,
        pattern_type: Literal["string", "hex", "int"] = "string",
        perms: str | None = None,
        mapping: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return await call_session(
            protocol.METHOD_INSPECT_MEMORY, session_id,
            mode=mode,
            address=address,
            count=count,
            size=size,
            pattern=pattern,
            pattern_type=pattern_type,
            perms=perms,
            mapping=mapping,
            limit=limit,
        )

    @mcp.tool(description="Inspect mappings, bases, address metadata, GOT/PLT, and libc.")
    async def inspect_layout(
        session_id: str,
        view: Literal["vmmap", "bases", "addr_info", "got_plt", "libc"] = "vmmap",
        filter: str | None = None,
        perms: str | None = None,
        addresses: list[str] | None = None,
        limit: int = 60,
    ) -> dict[str, Any]:
        return await call_session(
            protocol.METHOD_INSPECT_LAYOUT, session_id,
            view=view,
            filter=filter,
            perms=perms,
            addresses=addresses or [],
            limit=limit,
        )

    @mcp.tool(description="Inspect glibc arenas, bins, chunks, pointers, and snapshot diffs.")
    async def inspect_heap(
        session_id: str,
        view: Literal["summary", "tcache", "bins", "chunks", "chunk_at", "diff", "pointers"] = "summary",
        address: str | None = None,
        bin_types: list[str] | None = None,
        limit: int = 32,
        offset: int = 0,
        main_arena_addr: str | None = None,
        symbol_files: list[str] | None = None,
        heap_start: str | None = None,
        heap_end: str | None = None,
        save_snapshot: Annotated[SaveSnapshotOption, Field(description="Snapshot label. Empty string auto-numbers.")] = None,
        diff_from: str | None = None,
        include_empty: bool = False,
        table_count: int = 16,
        stride: int | None = None,
        field_offset: int = 0,
    ) -> dict[str, Any]:
        return await call_session(
            protocol.METHOD_INSPECT_HEAP, session_id,
            view=view,
            address=address,
            bin_types=bin_types,
            limit=limit,
            offset=offset,
            main_arena_addr=main_arena_addr,
            symbol_files=symbol_files,
            heap_start=heap_start,
            heap_end=heap_end,
            save_snapshot=save_snapshot,
            diff_from=diff_from,
            include_empty=include_empty,
            table_count=table_count,
            stride=stride,
            field_offset=field_offset,
        )

    @mcp.tool(description="Evaluate GDB expressions and memory helpers such as u64 and sym.")
    async def eval_batch(
        session_id: str,
        expressions: list[str],
        frame: int = 0,
        max_depth: int = 2,
        max_elements: int = 16,
        auto_cast_unknown_symbols: bool = True,
    ) -> dict[str, Any]:
        return await call_session(
            protocol.METHOD_EVAL_BATCH, session_id,
            expressions=expressions,
            frame=frame,
            max_depth=max_depth,
            max_elements=max_elements,
            auto_cast_unknown_symbols=auto_cast_unknown_symbols,
        )

    @mcp.tool(description="Run a GDB/pwndbg command or GDB Python snippet. Output is capped.")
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

    @mcp.tool(description="List local libc and loader pairs for debug_start.")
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

    @mcp.tool(
        description="Find ELF gadgets on x86 or AArch64. Use a session module or a static ELF path. Combine "
        "preset, asm, regex, and constraints. Verify live matches against process memory."
    )
    async def find_gadgets(
        session_id: str | None = None,
        module: Annotated[str | None, Field(description="libc, pie, ld, address, or path substring.")] = None,
        path: Annotated[str | None, Field(description="ELF path. Session module takes precedence.")] = None,
        preset: Literal["pop_rdi", "pop_rsi", "pop_rdx", "pop_rax", "pop_rcx", "pop_rbp", "leave_ret", "syscall", "pivot", "write_mem", "ret2csu"] | None = None,
        asm: Annotated[str | None, Field(description="Normalized Intel syntax.")] = None,
        regex: str | None = None,
        depth: Annotated[int, Field(description="Maximum instructions per gadget.")] = 6,
        terminator: Literal["ret", "retf", "syscall", "jmp", "call", "any"] = "ret",
        constraints: dict[str, Any] | None = None,
        unique: bool = True,
        limit: int = 10,
        offset: int = 0,
        detailed: bool = False,
        verify: Annotated[bool, Field(description="Compare against live process memory.")] = True,
        semantic_timeout_ms: int = 250,
    ) -> dict[str, Any]:
        return await _run_tool(
            "find_gadgets",
            mgr,
            lambda: find_gadgets_service(
                mgr,
                session_id=session_id,
                module=module,
                path=path,
                preset=preset,
                asm=asm,
                regex=regex,
                depth=depth,
                terminator=terminator,
                constraints=constraints,
                unique=unique,
                limit=limit,
                offset=offset,
                detailed=detailed,
                verify=verify,
                semantic_timeout_ms=semantic_timeout_ms,
            ),
            session_id=session_id,
        )

    return mcp, mgr
