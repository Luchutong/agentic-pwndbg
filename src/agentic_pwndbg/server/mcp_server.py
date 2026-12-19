"""MCP Server exposing 18 high-density agent-friendly GDB & pwndbg tools.

Supports both `stdio` and `streamable-http` transports via `mcp` 2.x `MCPServer`.
All blocking debugger RPC calls are offloaded with `asyncio.to_thread` and wrapped
in a uniform structured error envelope so clients never receive opaque tool crashes.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from agentic_pwndbg import __version__, protocol
from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.gadgets import find_gadgets as find_gadgets_service
from agentic_pwndbg.server.manager import SessionManager


def _coerce_auto_continue(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("auto", "true", "false"):
            return low
        if low in ("1", "yes"):
            return "true"
        if low in ("0", "no"):
            return "false"
    return value


def _coerce_auto_run(value: Any) -> Any:
    if isinstance(value, bool):
        return "until_stdin" if value else "false"
    if value is None:
        return "false"
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return "until_stdin"
        if low in ("false", "0", "no", "none", "off", ""):
            return "false"
        if low in ("until_stdin", "run", "start", "starti"):
            return low
    return value


def _coerce_save_snapshot(value: Any) -> Any:
    if isinstance(value, bool):
        return "" if value else None
    return value


def _coerce_address(value: Any) -> Any:
    if isinstance(value, int) and not isinstance(value, bool):
        return hex(value)
    return value


def _coerce_scalar_str(value: Any) -> Any:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return value


class DriverRelease(BaseModel):
    """Zero-race release trigger fired immediately after GDB resumes an attached/running inferior."""

    model_config = ConfigDict(extra="allow")

    stdin: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = Field(
        default=None,
        description="Payload written to the session's managed `driver_cmd` stdin once GDB resumes (alias: `stdin_data`).",
    )
    encoding: Literal["utf-8", "hex", "base64"] | None = Field(
        default=None,
        description="Encoding of `stdin`: 'utf-8' (default), 'hex', or 'base64'.",
    )
    append_newline: bool | None = Field(
        default=None,
        description="Append '\\n' after decoded `stdin` payload.",
    )
    signal_pid: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = Field(
        default=None,
        description="Positive PID (integer or decimal string) or `'driver'` to signal once GDB resumes.",
    )
    signal: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = Field(
        default=None,
        description="Signal name (e.g. `'SIGCONT'`, `'SIGUSR1'`) or number; defaults to `'SIGCONT'` if stopped else `'SIGUSR1'`.",
    )
    touch_file: str | None = Field(
        default=None,
        description="Filesystem flag path to atomically create/touch once GDB resumes.",
    )
    write_file: str | None = Field(
        default=None,
        description="Filesystem path to atomically write `content` to once GDB resumes.",
    )
    fifo_path: str | None = Field(
        default=None,
        description="Named FIFO path to write `content` (default `'go\\n'`) to once GDB resumes.",
    )
    content: str | None = Field(
        default=None,
        description="UTF-8 content written by `write_file` or `fifo_path`.",
    )
    delay_ms: int | None = Field(
        default=None,
        description="Post-continue delay in milliseconds before firing the release trigger (default 40, range 0-5000).",
    )

    def to_payload(self) -> dict[str, Any]:
        raw = self.model_dump(exclude_none=True)
        sig_pid = raw.get("signal_pid")
        if isinstance(sig_pid, str) and sig_pid != "driver" and sig_pid.isascii() and sig_pid.isdecimal():
            raw["signal_pid"] = int(sig_pid)
        sig_val = raw.get("signal")
        if isinstance(sig_val, str) and sig_val.isascii() and sig_val.isdecimal():
            raw["signal"] = int(sig_val)
        return raw


AutoContinueOption = Annotated[
    Literal["auto", "true", "false"],
    BeforeValidator(_coerce_auto_continue),
]

AutoRunOption = Annotated[
    Literal["false", "until_stdin", "run", "start", "starti"],
    BeforeValidator(_coerce_auto_run),
]

SaveSnapshotOption = Annotated[
    str | None,
    BeforeValidator(_coerce_save_snapshot),
]


class ScenarioStep(BaseModel):
    """Structured schema for one `debug_scenario` step (extra op-specific keys allowed)."""

    model_config = ConfigDict(extra="allow")

    op: str | None = Field(
        default=None,
        description=(
            "Step operation: 'send', 'expect', 'expect_and_send', 'read_io', 'run', 'continue', "
            "'continue_until_stdin', 'restart', 'start', 'starti', 'step_in', 'step_over', 'stepi', "
            "'nexti', 'finish', 'breakpoint', 'eval', 'inspect_context', 'inspect_memory', "
            "'inspect_layout', 'inspect_heap', 'exec_raw', 'assert_output', 'assert_expr', 'assert_mem', "
            "'release_driver', 'driver_send'."
        ),
    )
    data: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = Field(
        default=None,
        description="Input payload for `send` / `expect_and_send` (aliases: `write_data`, `send_data`).",
    )
    text: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = Field(
        default=None,
        description="UTF-8 text alias: input payload for `send`, or expected substring for `expect` / `expect_and_send`.",
    )
    data_expr: str | None = Field(
        default=None,
        description="Python expression for `send` / `expect_and_send` with `p64`/`p32`/`u64`/`u32` and extracted vars.",
    )
    encoding: Literal["utf-8", "hex", "base64"] | None = Field(
        default=None,
        description="Encoding of `data` for `send` / `expect_and_send`: 'utf-8' (default), 'hex', or 'base64'.",
    )
    append_newline: bool | None = Field(
        default=None,
        description="Append '\\n' after decoded payload on `send` / `expect_and_send`.",
    )
    expect_text: str | None = Field(
        default=None,
        description="Expected UTF-8 substring for `expect` / `expect_and_send` (aliases: `text`, `contains`).",
    )
    expect_regex: str | None = Field(
        default=None,
        description="Expected regex for `expect` / `expect_and_send` (alias: `regex`).",
    )
    expect_b64: str | None = Field(
        default=None,
        description="Expected base64-encoded raw bytes for `expect` / `expect_and_send` (alias: `b64`).",
    )
    auto_continue: AutoContinueOption | None = Field(
        default=None,
        description="'auto' (default), 'true', or 'false' (booleans also accepted).",
    )
    timeout_ms: int | None = Field(
        default=None,
        description="Step timeout in milliseconds (e.g. 3000 for `expect`, 10000 for execution ops).",
    )
    max_bytes: int | None = Field(
        default=None,
        description="Max stdout bytes to return for `expect` / `read_io`.",
    )
    until: str | None = Field(
        default=None,
        description="Stop condition for execution ops: 'waiting_stdin' (aliases 'stdin'/'io') or target location/address.",
    )
    until_stdin: bool | None = Field(
        default=None,
        description="Stop on next `read(0)` via zero-SIGINT syscall_entry for execution ops.",
    )
    until_output: str | None = Field(
        default=None,
        description="Stop execution once this UTF-8 substring appears in stdout.",
    )
    until_output_regex: str | None = Field(
        default=None,
        description="Stop execution once this regex matches stdout.",
    )
    until_idle_ms: int | None = Field(
        default=None,
        description="Stop execution after stdout is idle for this many milliseconds.",
    )
    start_action: str | None = Field(
        default=None,
        description="Start action for `restart` step ('run', 'until_stdin', 'start', 'starti', 'none').",
    )
    location: str | None = Field(
        default=None,
        description="Breakpoint location for `breakpoint` step (symbol, hex, `pie+0x...`, `libc+0x...`).",
    )
    action: str | None = Field(
        default=None,
        description="Sub-action for `breakpoint` ('add'/'remove'/'toggle'/'list').",
    )
    specs: list[dict[str, Any]] | None = Field(
        default=None,
        description="Batch breakpoint specs for `breakpoint` step.",
    )
    expressions: list[str] | None = Field(
        default=None,
        description="Expression list for `eval` step.",
    )
    view: str | None = Field(
        default=None,
        description="View selector for `inspect_layout` or `inspect_heap` step.",
    )
    mode: str | None = Field(
        default=None,
        description="Mode selector for `inspect_memory` step ('telescope', 'hexdump', 'raw', 'disasm', 'search').",
    )
    address: Annotated[str | None, BeforeValidator(_coerce_address)] = Field(
        default=None,
        description="Target address/expression (string or integer) for `inspect_memory`, `inspect_heap`, or `assert_mem`.",
    )
    contains: str | None = Field(
        default=None,
        description="Substring assertion for `assert_output` (also alias of `expect_text` on `expect`).",
    )
    regex: str | None = Field(
        default=None,
        description="Regex for `assert_output` (also alias of `expect_regex` on `expect`).",
    )
    expression: str | None = Field(
        default=None,
        description="Boolean/value expression for `assert_expr` step (alias: `expr`).",
    )
    expr: str | None = Field(
        default=None,
        description="Alias for `expression` on `assert_expr` step.",
    )
    equals_hex: str | None = Field(
        default=None,
        description="Expected hex byte sequence for `assert_mem` step (alias: `expected_hex`).",
    )
    expected_hex: str | None = Field(
        default=None,
        description="Alias for `equals_hex` on `assert_mem` step.",
    )
    extract: Any = Field(
        default=None,
        description="Optional variable extraction rule(s): `{'name':'v','regex':'...','group':1,'type':'hex_int'|'str'|'u64_le'}` or `{'v':{...}}`.",
    )
    command: str | None = Field(
        default=None,
        description="Raw GDB/pwndbg command for `exec_raw` step.",
    )
    release_driver: DriverRelease | None = Field(
        default=None,
        description="Optional zero-race driver release action fired once GDB resumes during an execution step (or standalone `release_driver` step).",
    )

_SERVER_INSTRUCTIONS = """\
agentic-pwndbg provides a persistent, structured GDB + pwndbg debugging session.
Prefer high-density workflows to minimize turns and token usage:
1. Start once with `debug_start`:
   - `mode="launch"`: supports custom `libc_path` / `library_path` + auto loader matching + automatic `.debug` symbol pairing by GNU Build-ID, accurate target `checksec`, `main_arena_addr` persistence, startup `breakpoints`, and `auto_run="until_stdin"` (jumps directly to the first stdin read without SIGINT). `follow_fork_mode` defaults to `"parent"`.
   - `mode="attach"`: attach by `pid`, `pid_file`, `process_name`, or managed `driver_cmd` (auto-spawns your driver script, waits for `driver_ready_regex`/child target, attaches GDB, loads debuginfo, arms `breakpoints`, and returns `bases`/`pc`/`location` in 1 call). Pair with `release_driver` on `debug_run`/`debug_trace`/`debug_heap_trace`/`debug_scenario` (`stdin`, `signal_pid`, `touch_file`, `write_file`, `fifo_path`) to wake the driver right after GDB resumes — zero temp-file polling or `sleep` hacks.
2. Module-scoped symbolic address expressions work everywhere (`inspect_memory`, `debug_breakpoints`, `debug_run`, `debug_trace`, `inspect_heap`, `eval_batch`): use `libc!__malloc_hook-0x30`, `libc!_int_malloc+0x120`, `libc!main_arena`, `pie!main+0x20`, `libc+0x945f1`, `heap+0x290`, or compound expressions like `*(void**)(libc!__free_hook)` — resolved strictly against the mapped module's ELF/debuginfo without manual base arithmetic.
3. Always parse raw binary output from lossless `stdout_b64` / `stdout_hex`; use `inspect_memory(mode="raw")` for lossless hex/word reads without NUL truncation (now includes `symbolic` and `nearest_symbol`).
4. Avoid waiting for full timeouts or SIGINT churn: use `debug_run(action="continue_until_stdin")` (zero-SIGINT syscall entry stop at `read(0)`), `until_output="..."`, or `until_idle_ms=150`. `debug_io` defaults `auto_continue="auto"` (auto-continues when `paused_reason="waiting_stdin"`, refuses to silently pass user breakpoints with `error.code="needs_continue"`).
5. Use `debug_scenario` to chain multi-step workflows (`send`/`expect`/`expect_and_send` with `auto_continue="auto"`, `driver_send`/`release_driver`, variable `extract`, `data_expr`, and `assert_*`) in 1 call.
6. `inspect_heap` works on stripped libc across glibc 2.23–2.39+ via automatic `.debug` Build-ID matching and heuristic `main_arena` discovery (`has_tcache=false` on glibc < 2.26): use `view="tcache"`, `view="bins"`, `view="chunks"`, `view="chunk_at"`, `view="diff"`, `view="pointers"`, or `debug_heap_trace` for malloc/free timelines.
7. `eval_batch` supports compact helpers: `u64(addr)`, `u32(addr)`, `i64(addr)`, `ptr_at('sym', idx)`, `cstr(addr)`, `bytes_at(addr, n)`, `sym('libc!malloc')`, and auto-infers untyped global pointer arrays like `notebook[0]`.
8. `find_gadgets` performs structured ROP gadget search over the session's loaded libc/pie/ld (or a static `path`; x86_64/x86/aarch64), with semantic presets (`pop_rdi`, `pop_rsi`, `pop_rdx`, `pop_rax`, `pop_rcx`, `pop_rbp`, `leave_ret`, `syscall`, `pivot`, `write_mem`, `ret2csu`), `asm`/`regex` templates, constraint filtering (`avoid_bytes`, memory access, clobbers, `stack_delta`, opt-in bounded `semantic` expression), module-relative offsets and live byte verification. Pass `debug_start(..., prebuild_gadget_index=true)` to warm the gadget cache in the background.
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
            "Launch mode supports `libc_path` / `library_path` + optional `ld_path` (auto-matches a compatible local loader and "
            "matching `.debug` symbol file by GNU Build-ID), accurate target ELF `checksec`, `libc_build_id`/`ld_build_id`, "
            "`auto_run='until_stdin'` (zero-SIGINT), and `follow_fork_mode='parent'`. "
            "Attach mode supports `pid`, `pid_file`, `process_name`, or managed `driver_cmd` (spawns your driver script, waits "
            "for `driver_ready_regex`/target child, attaches GDB, loads debuginfo, and returns `bases`/`pc`/`location`). "
            "Pass `breakpoints` to arm breakpoints (including `libc!_int_malloc+0x120`, `pie!main+0x10`) in the same call, "
            "`main_arena_addr` to persist across `inspect_heap` calls, and `prebuild_gadget_index=true` to warm the gadget cache."
        ),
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
        pid_file: Annotated[
            str | None,
            Field(description="For `mode='attach'`: path to a file containing the target PID (waits up to `attach_timeout_ms`)."),
        ] = None,
        process_name: Annotated[
            str | None,
            Field(description="For `mode='attach'`: target process name/comm/basename to discover in `/proc` (or descendant of `driver_cmd`)."),
        ] = None,
        attach_timeout_ms: Annotated[
            int,
            Field(description="Max ms to wait for `pid_file` or `process_name` during `mode='attach'` (default 5000)."),
        ] = 5000,
        driver_cmd: Annotated[
            list[str] | None,
            Field(description="For `mode='attach'`: managed external driver command (e.g. `['python3', 'drive.py']`) spawned and owned by the session; pair with `release_driver` on `debug_run`."),
        ] = None,
        driver_cwd: Annotated[
            str | None,
            Field(description="Working directory for `driver_cmd` (defaults to `cwd`)."),
        ] = None,
        driver_env: Annotated[
            dict[str, str] | None,
            Field(description="Extra environment variables merged into `driver_cmd`."),
        ] = None,
        driver_ready_regex: Annotated[
            str | None,
            Field(description="Regex awaited in `driver_cmd` stdout/stderr before attaching; if it defines `(?P<pid>\\d+)` or capture group 1 of digits, attaches to that PID."),
        ] = None,
        driver_timeout_ms: Annotated[
            int,
            Field(description="Max ms to wait for `driver_cmd` to become ready (default 10000)."),
        ] = 10000,
        breakpoints: Annotated[
            list[dict[str, Any]] | None,
            Field(description="Optional breakpoint/watchpoint specs to arm immediately after launch/attach (same format as `debug_breakpoints.specs`, supports `module!symbol±offset`)."),
        ] = None,
        core: str | None = None,
        remote: str | None = None,
        gdbinit_mode: Literal["pwndbg_only", "user_default", "plain_gdb"] = "pwndbg_only",
        pwndbg_path: str | None = None,
        follow_fork_mode: Literal["parent", "child"] | None = "parent",
        detach_on_fork: bool | None = None,
        ignore_signals: list[str] | None = None,
        main_arena_addr: Annotated[
            str | None,
            Field(
                description="Optional `main_arena` address or relative expression (e.g. 'libc+0x3c4b20', 'libc!main_arena') persisted across inspect_heap calls and restarts."
            ),
        ] = None,
        auto_run: Annotated[
            AutoRunOption,
            Field(
                description="Run immediately on launch: 'false' (default, do not run), 'until_stdin' (run until first read(0) stdin prompt with zero SIGINT and return live inferior_pid + stdout_*), 'run', 'start', or 'starti'."
            ),
        ] = "false",
        auto_run_timeout_ms: Annotated[
            int,
            Field(description="Timeout in milliseconds for `auto_run` (default 10000)."),
        ] = 10000,
        prebuild_gadget_index: bool = False,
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
            ),
        )
        if prebuild_gadget_index and isinstance(res, dict) and res.get("ok") and res.get("session_id"):
            try:
                res["gadget_index_prebuild"] = mgr.schedule_gadget_prebuild(res["session_id"])
            except Exception as exc:
                res["gadget_index_prebuild"] = {"status": "error", "message": str(exc)}
        return res

    @mcp.tool(
        name="debug_restart",
        description=(
            "Cleanly restart the target process inside an existing session (even after exit or execve), preserving "
            "`libc_path`/`ld_path`/`symbol_files`/auto-matched `.debug` symbols/`env`/`main_arena_addr`. "
            "Supports `start_action='until_stdin'` to stop at the first stdin read without SIGINT. "
            "PTY `stdout_offset` is monotonic across restarts (`stdout_offset_mode='session_global'`). "
            "If GDB desynchronized or crashed, automatically recycles GDB under the same `session_id`."
        ),
    )
    async def debug_restart(
        session_id: str,
        start_action: Literal["run", "start", "starti", "until_stdin", "none"] = "run",
        clear_breakpoints: bool = False,
        profile: Literal["minimal", "standard", "pwn", "source"] = "standard",
        timeout_ms: int = 10000,
        until_stdin: Annotated[
            bool | None,
            Field(
                description="Stop at first `read(0)` via zero-SIGINT syscall_entry (defaults true for `start_action='run'`/`'until_stdin'`; pass `false` to opt out)."
            ),
        ] = None,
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
        name="debug_io",
        description=(
            "Binary-safe PTY I/O for the target process. Always returns lossless `stdout_b64`, `stdout_hex`, "
            "`stdout_text_preview`, plus structured `inferior_state`, `paused_reason`, and `needs_continue`.\n\n"
            "AUTO-CONTINUE\n"
            "`auto_continue` defaults to `'auto'`: when the inferior is paused at `paused_reason='waiting_stdin'` "
            "and `data` or `expect_*` is provided, it automatically continues so I/O proceeds in 1 call. "
            "When paused at a user `breakpoint` or crash `signal`, `'auto'` refuses to silently continue and returns "
            "`error.code='needs_continue'` (pass `auto_continue=true` to force continuation, or `false` for pure PTY access)."
        ),
    )
    async def debug_io(
        session_id: Annotated[str, Field(description="Debug session id returned by `debug_start`.")],
        data: Annotated[
            str | None,
            Field(description="Input payload to write to inferior stdin (aliases: `write_data`, `send_data`)."),
        ] = None,
        write_data: Annotated[str | None, Field(description="Alias for `data`.")] = None,
        send_data: Annotated[str | None, Field(description="Alias for `data`.")] = None,
        encoding: Annotated[
            Literal["utf-8", "hex", "base64"],
            Field(description="Encoding of `data`: `'utf-8'` (default), `'hex'`, or `'base64'`."),
        ] = "utf-8",
        append_newline: Annotated[
            bool, Field(description="Append `\\n` after decoded `data` (default false).")
        ] = False,
        expect_text: Annotated[
            str | None, Field(description="Block/continue until this UTF-8 substring appears in stdout.")
        ] = None,
        expect_regex: Annotated[
            str | None, Field(description="Block/continue until this regex matches stdout.")
        ] = None,
        expect_b64: Annotated[
            str | None, Field(description="Block/continue until these base64-encoded raw bytes appear in stdout.")
        ] = None,
        expect_timeout_ms: Annotated[
            int, Field(description="Max ms to wait for `expect_*` match before returning `ok=false, timed_out=true`.")
        ] = 3000,
        read_timeout_ms: Annotated[
            int, Field(description="Short drain timeout in ms when neither `expect_*` nor `auto_continue` runs.")
        ] = 100,
        max_bytes: Annotated[int, Field(description="Max stdout bytes to return (default 8192).")] = 8192,
        auto_continue: Annotated[
            AutoContinueOption,
            Field(
                description="'auto' (default): auto-continue when `paused_reason=='waiting_stdin'` (returns `error.code='needs_continue'` on user breakpoints); 'true': always continue; 'false': never continue."
            ),
        ] = "auto",
        until_idle_ms: Annotated[
            int | None,
            Field(description="Optional idle-output cutoff in ms; when omitted, `auto_continue` stops cleanly at the next `read(0)` via zero-SIGINT syscall entry instead of waiting for idle SIGINT."),
        ] = None,
        continue_timeout_ms: Annotated[
            int, Field(description="Max ms to let the inferior run when continuing without `expect_*` (default 5000).")
        ] = 5000,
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
            ),
            session_id=session_id,
        )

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
            "Control target execution (`run`, `restart`, `start`, `starti`, `continue`, `continue_until_stdin`, "
            "`step_in`, `step_over`, `stepi`, `nexti`, `finish`, `nextcall`, `nextret`, `nextsyscall`, "
            "`reverse_continue`, `reverse_step`).\n\n"
            "STOP CONDITIONS & STATE\n"
            "- `action='continue_until_stdin'` (or `until_stdin=True`, or `until='waiting_stdin'`|`'stdin'`|`'io'`): uses a "
            "temporary GDB syscall entry catchpoint on `read(0, ...)` (when the slave PTY queue is empty) to stop the instant "
            "stdin is requested with ZERO SIGINT churn.\n"
            "- Event-driven output stops: `until` / `until_pc`, `until_output`, `until_output_regex`, `until_idle_ms`.\n"
            "- Always returns structured `inferior_state`, `paused_reason` (`'waiting_stdin'`|`'breakpoint'`|`'signal'`|`'exited'`), "
            "and `needs_continue`; ultra-compact snapshot when `paused_reason=='waiting_stdin'`."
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
        until: Annotated[
            str | None,
            Field(
                description="Stop condition: `'waiting_stdin'` (aliases `'stdin'`, `'io'`) stops at the next `read(0)` via zero-SIGINT syscall_entry, or pass a symbol/address/line to run until."
            ),
        ] = None,
        until_pc: Annotated[
            str | None,
            Field(
                description="Optional target PC expression/address/symbol (e.g. `'main+0x20'`, `'pie+0x1234'`, `'libc!_int_malloc+0x120'`) to set a temporary breakpoint and run until."
            ),
        ] = None,
        until_stdin: Annotated[
            bool,
            Field(description="If true, stop on next `read(0, ...)` syscall entry without sending SIGINT."),
        ] = False,
        until_output: Annotated[
            str | None,
            Field(description="Stop execution once this UTF-8 substring appears in inferior stdout."),
        ] = None,
        until_output_regex: Annotated[
            str | None,
            Field(description="Stop execution once this regex matches inferior stdout."),
        ] = None,
        until_idle_ms: Annotated[
            int | None,
            Field(description="Stop execution after inferior stdout is idle for this many milliseconds."),
        ] = None,
        release_driver: Annotated[
            DriverRelease | None,
            Field(
                description="Optional zero-race driver release action fired immediately after GDB resumes (`stdin`, `signal_pid`+`signal`, `touch_file`, `write_file`+`content`, `fifo_path`)."
            ),
        ] = None,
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
        name="debug_scenario",
        description=(
            "Execute an ordered list of debugging/I/O/assertion steps server-side in 1 turn.\n\n"
            "STEP OPS & FIELDS\n"
            "- Execution: `run`, `start`, `starti`, `continue`, `continue_until_stdin`, `restart`, `step_*`, `finish` "
            "(fields: `until`, `until_stdin`, `until_output`, `until_output_regex`, `until_idle_ms`, `timeout_ms`).\n"
            "- `breakpoint`: `location` (or `specs`), `action` (`add`/`remove`/`toggle`/`list`), `condition`, `temporary`.\n"
            "- `send`: `data` (aliases: `text`, `write_data`, `send_data`, or `data_expr` with `p64`/`u64`/vars), "
            "`encoding` (`utf-8`/`hex`/`base64`), `append_newline`, optional `auto_continue`/`until_output`/`until_idle_ms`.\n"
            "- `expect`: REQUIRES `expect_text` (aliases: `text`, `contains`), `expect_regex` (`regex`), or `expect_b64` (`b64`), "
            "plus `timeout_ms`, `auto_continue` (default `'auto'`: automatically continues if paused at stdin or after `send`). "
            "Never returns false-positive `ok=true` on empty/unmatched reads; timeout returns `ok=false, matched=false, timed_out=true`.\n"
            "- `expect_and_send`: waits for `expect_*` first (auto-continuing if needed), then writes `data`/`data_expr`.\n"
            "- `read_io`, `eval` (`expressions`), `inspect_context`, `inspect_memory`, `inspect_layout`, `inspect_heap`, `exec_raw`.\n"
            "- Assertions & vars: `assert_output` (`contains`/`regex`/`step`), `assert_expr` (`expression`/`expr`), `assert_mem` (`address`, `equals_hex`/`expected_hex`); "
            "any step may attach `extract` (`{'name':'v','regex':'...','group':1,'type':'hex_int'|'str'|'u64_le'}` or `{'v':{...}}`).\n\n"
            "EXAMPLE\n"
            "`[{'op':'send','data':'1\\n'}, {'op':'expect','text':'choice: ','timeout_ms':3000}]`"
        ),
    )
    async def debug_scenario(
        session_id: Annotated[str, Field(description="Debug session id.")],
        steps: Annotated[
            list[ScenarioStep],
            Field(
                description="Non-empty list of scenario step objects (each with `op` and op-specific fields like `data`, `text`, `encoding`, `expect_text`, `expect_regex`, `timeout_ms`, `auto_continue`)."
            ),
        ],
        stop_on_error: Annotated[
            bool, Field(description="Stop executing remaining steps on the first failed step (default true).")
        ] = True,
        initial_vars: Annotated[
            dict[str, Any] | None,
            Field(description="Optional initial scenario variables available to `data_expr` and `assert_expr`."),
        ] = None,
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

    @mcp.tool(
        name="debug_breakpoints",
        description=(
            "Batch add, remove, toggle, or list breakpoints, hardware watchpoints, and catchpoints. "
            "Location formats: module-scoped symbol (`libc!_int_malloc+0x120`, `libc!__free_hook`, `pie!main+0x10`, `ld!_dl_fixup`), "
            "relative base (`pie+0x1234`, `libc+0x945f1`, `heap+0x290`), symbol (`main`), hex addr (`0x400d81`), or `file:line`. "
            "Watchpoints (`kind='watch'|'rwatch'|'awatch'`) automatically dereference symbolic addresses (e.g. `libc!__free_hook`) "
            "and each added breakpoint returns `resolved_addr` and `symbolic`."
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
        release_driver: Annotated[
            DriverRelease | None,
            Field(description="Optional zero-race driver release action fired once GDB resumes."),
        ] = None,
    ) -> dict[str, Any]:
        rel_payload = release_driver.to_payload() if release_driver is not None else None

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
                release_driver=rel_payload,
            )

        return await _run_tool("debug_trace", mgr, _do, session_id=session_id)

    @mcp.tool(
        name="debug_heap_trace",
        description=(
            "Record a malloc/calloc/realloc/free timeline inside GDB in a single call (works even on stripped libc). "
            "Skips dynamic loader (`ld.so`) startup allocations by default (`skip_loader=True`); when `skip_loader=False`, "
            "loader internal calls are tagged `loader_internal=True` with bogus rtld args/chunk_size omitted. "
            "`caller_filter` matches caller string (e.g. `main`, `heaptest+0x117f`, `.*main.*`, `*main*`) or module path "
            "(case-insensitive substring, glob, or regex); use `ops` to filter by malloc/calloc/realloc/free. "
            "Returns ordered events with op, size, returned ptr, chunk_size, caller, tcache_idx, and tcache_count_after."
        ),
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
        release_driver: Annotated[
            DriverRelease | None,
            Field(description="Optional zero-race driver release action fired once GDB resumes."),
        ] = None,
    ) -> dict[str, Any]:
        rel_payload = release_driver.to_payload() if release_driver is not None else None

        def _do() -> dict[str, Any]:
            session = mgr.get_session(session_id)
            return session.call(
                protocol.METHOD_HEAP_TRACE,
                {
                    "max_events": max_events,
                    "start_action": start_action,
                    "ops": ops or ["malloc", "calloc", "realloc", "free"],
                    "skip_loader": skip_loader,
                    "caller_filter": caller_filter,
                },
                timeout_ms=timeout_ms,
                interrupt_on_timeout=True,
                until_output=until_output,
                until_idle_ms=until_idle_ms,
                release_driver=rel_payload,
            )

        return await _run_tool("debug_heap_trace", mgr, _do, session_id=session_id)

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
            "disassembly with branch hints, source window, backtrace, and optional stack telescope. "
            "Pass `include` (e.g. `['pc', 'location', 'registers']`) to trim fields."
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
        include: list[str] | None = None,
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
                    "include": include,
                },
            )

        return await _run_tool("inspect_context", mgr, _do, session_id=session_id)

    @mcp.tool(
        name="inspect_memory",
        description=(
            "Inspect process memory via pwndbg `telescope` (recursive pointer chains), `hexdump`, "
            "`raw` (lossless `bytes_hex`, `bytes_b64`, and endian-aware `words_hex` without NUL truncation), "
            "`disasm`, or permission/mapping-filtered `search` (string, hex, or int). "
            "`address` accepts module-scoped symbols (`libc!__malloc_hook-0x30`, `libc!main_arena`, `pie!main+0x10`), "
            "relative bases (`libc+0x945f1`, `heap+0x290`), compound expressions (`*(void**)(libc!__free_hook)`), or hex. "
            "Responses include `symbolic` (`module+offset`) and `nearest_symbol`."
        ),
    )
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
            "`bases` (explicitly distinguishes `target_pie`/`pie` vs `loader`, plus `libc`/`heap`/`stack`), "
            "batch `addr_info`, `got_plt`, or `libc` (version, base, key symbol offsets)."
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
            "GLibc heap inspector with multi-VMA symbol-free fallback, automatic `main_arena` heuristic discovery "
            "(covers stripped glibc 2.23–2.39+; reports `has_tcache=false` on pre-tcache glibc < 2.26), and direct "
            "`main_arena_addr` bins parsing. Views: `summary`, `tcache` (counts/entries/next/key + anomaly alerts), "
            "`bins`, `chunks`, `chunk_at`, `diff` (compare against `diff_from` snapshot), and `pointers` (alias & dangling "
            "pointer scan). For `view='bins'`, `bin_types` accepts canonical names `tcache`, `fastbins`, `unsortedbin`, "
            "`smallbins`, `largebins` as well as shorthand/singular aliases (`fast`/`fastbin`, `unsorted`, "
            "`small`/`smallbin`, `large`/`largebin`, `tcachebin`, `all`); unknown names return a validation error. "
            "Optional `heap_start`/`heap_end` override detected `[heap]` bounds."
        ),
    )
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
        save_snapshot: Annotated[
            SaveSnapshotOption,
            Field(description="Optional snapshot label string to save for later `view='diff'` (pass `\"\"` for auto-numbered label)."),
        ] = None,
        diff_from: str | None = None,
        include_empty: bool = False,
        table_count: int = 16,
        stride: int | None = None,
        field_offset: int = 0,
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
                    "main_arena_addr": main_arena_addr,
                    "symbol_files": symbol_files,
                    "heap_start": heap_start,
                    "heap_end": heap_end,
                    "save_snapshot": save_snapshot,
                    "diff_from": diff_from,
                    "include_empty": include_empty,
                    "table_count": table_count,
                    "stride": stride,
                    "field_offset": field_offset,
                },
            )

        return await _run_tool("inspect_heap", mgr, _do, session_id=session_id)

    @mcp.tool(
        name="eval_batch",
        description=(
            "Evaluate multiple C/GDB expressions or composable Python memory helpers (`u64(addr)`, `u32(addr)`, "
            "`i64(addr)`, `ptr_at('sym', idx)`, `cstr(addr)`, `bytes_at(addr, n)`, `sym('name')`), supporting arbitrary "
            "nesting & arithmetic like `u64(notebook[0])`, `u64(ptr_at('notebook', 0) + 0x18)`, `bytes_at(ptr_at('notebook', 0), 8)`."
        ),
    )
    async def eval_batch(
        session_id: str,
        expressions: list[str],
        frame: int = 0,
        max_depth: int = 2,
        max_elements: int = 16,
        auto_cast_unknown_symbols: bool = True,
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
                    "auto_cast_unknown_symbols": auto_cast_unknown_symbols,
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

    @mcp.tool(
        name="find_gadgets",
        description="Search ROP gadgets in an ELF module (x86_64/x86/aarch64) via Capstone terminator-driven scan. Find/verify only — no ROP chain building, one_gadget search, or exploit generation.\n\nMODULE RESOLUTION\nWith `session_id`, `module` resolves live mappings: 'libc' (session's loaded libc, never host libc/ld.so), 'pie'/'binary'/'exe', 'ld'/'loader', '0x<addr>' reverse lookup, or path substring. Without `module`, `path` scans that file and attaches the mapped base. Without `session_id`, use `path` for a static scan (offsets only, no addr/verify). With a session and both `module` and `path`, `module` wins (warning). `id` ('module+0xoffset') and `addr` (base+offset) feed debug_breakpoints/inspect_memory/eval_batch directly.\n\nMATCHING\n`preset` is a semantic template: pop_* (target reg's final write is `pop <reg>`, ret ending, no intermediate branch), leave_ret, syscall (clean entry only: syscall/svc first after optional endbr64/bti and only once, e.g. `syscall`, `syscall ; ret`, or `syscall ; <non-syscall suffix> ; ret`; memory/privileged/32-bit suffixes rank lower; prefixed forms need terminator='syscall' without preset or regex/asm), pivot, write_mem, ret2csu (pop chain + setup call gadget, effective depth 8). `asm` (normalized Intel syntax) and `regex` combine with preset via AND.\n\nTERMINATORS\n'ret' (default; near ret/ret_imm only, retf excluded), 'retf', 'syscall', 'jmp', 'call', 'any' (all incl. retf). Indirect register/memory call/jmp terminators (e.g. `call qword ptr [r15+rbx*8]`) are included only when terminator is 'call', 'jmp', or 'any'; excluded from default 'ret' and 'syscall' scans.\n\nCONSTRAINTS & RANKING\nSee `constraints` schema. Cleanliness-first order: near ret before ret_imm/retf; no privileged instructions, memory access, unknown effects, intermediate branch, stack pivot (unless preset='pivot'), or 32-bit partial-register ops; then lower depth/stack_delta/offset.\n\nOUTPUT\nRows: id, module, offset, addr, asm, bytes, terminator, stack_delta, tags, verified (addr omitted in static scans). `stats` = funnel counts (`matched_before_constraints` is pre-constraint/pre-uniqueness raw count). 0 results returns `hint` with the largest filter and escape hatches. verify=true compares base+offset bytes with process memory. Cache: ~/.cache/agentic-pwndbg/gadgets. Full field table & example: README."
    )
    async def find_gadgets(
        session_id: Annotated[str | None, Field(description='Debug session id. With it, `module` resolves live mappings and `verify` checks process memory; without it use `path` for static scans.')] = None,
        module: Annotated[str | None, Field(description="Module selector in a session: 'libc' | 'pie'/'binary'/'exe' | 'ld'/'loader' | '0x<addr>' reverse lookup | path substring/basename. `libc` never falls back to host libc or ld.so.")] = None,
        path: Annotated[str | None, Field(description='ELF file path. With session_id and no `module`: scan that file and attach the mapped base. Without session_id: static scan (offsets only). If `module` is also set in a session, `module` takes precedence (warning).')] = None,
        preset: Annotated[Literal["pop_rdi", "pop_rsi", "pop_rdx", "pop_rax", "pop_rcx", "pop_rbp", "leave_ret", "syscall", "pivot", "write_mem", "ret2csu"] | None, Field(description="Semantic template: pop_rdi/pop_rsi/pop_rdx/pop_rax/pop_rcx/pop_rbp (final write to target reg is `pop <reg>`, ret ending, no intermediate branch), leave_ret, syscall (syscall/svc first after optional endbr64/bti and only once; suffixes with memory/privileged/32-bit ops rank lower; prefixed forms need terminator='syscall' without preset or regex/asm), pivot, write_mem, ret2csu (pop chain + indirect call setup gadget; effective depth auto-raised to 8).")] = None,
        asm: Annotated[str | None, Field(description="Normalized Intel asm template, lowercase with ' ; ' separators, e.g. 'pop rdi ; ret'. Leading `endbr64 ; ` is ignored unless included.")] = None,
        regex: Annotated[str | None, Field(description='Regex searched against normalized asm (case-insensitive, max 256 chars).')] = None,
        depth: Annotated[int, Field(description='Max instructions per gadget (1-10). ret2csu auto-raises effective depth to 8.')] = 6,
        terminator: Annotated[Literal["ret", "retf", "syscall", "jmp", "call", "any"], Field(description="'ret' (default; near ret/ret_imm only, excludes retf), 'retf', 'syscall', 'jmp', 'call', or 'any' (all kinds incl. retf). Indirect register/memory call/jmp terminators (e.g. `call qword ptr [r15+rbx*8]`) are included only when terminator is 'call', 'jmp', or 'any'; excluded from default 'ret' and 'syscall' scans.")] = "ret",
        constraints: Annotated[dict[str, Any] | None, Field(description="Optional filters: avoid_bytes (hex byte strings matched against raw gadget bytes), min_insns, max_insns (defaults 1/depth), no_branches (default true; excludes intermediate jcc/jmp/call), reads_memory/writes_memory (false=forbid, true=require; conservative on unknown_effects), must_not_clobber (register list), stack_delta {min,max} (includes ret pop; `pop rdi ; ret` = 16), require_endbr64, allow_syscall (auto-enabled for preset='syscall', terminator='syscall'/'any', or asm/regex mentioning syscall), semantic (safe boolean expression over asm/bytes/depth/length/stack_delta/reads_memory/writes_memory/regs_read/regs_write/tags/has_branch/has_endbr64/unknown_effects/has_privileged/uses_32bit/terminator/offset; no calls/attributes/subscripts).")] = None,
        unique: Annotated[bool, Field(description='true groups identical gadget bytes across offsets into one row; false expands every offset.')] = True,
        limit: Annotated[int, Field(description='Page size (1-100).')] = 10,
        offset: Annotated[int, Field(description='Pagination start index into matched items.')] = 0,
        detailed: Annotated[bool, Field(description='Include extended fields: length, depth, reads_memory, writes_memory, regs_read, regs_write, has_branch, has_endbr64, unknown_effects, has_privileged, uses_32bit, also_at_count, also_at.')] = False,
        verify: Annotated[bool, Field(description='With session_id, compare scanned bytes with process memory at base+offset; mismatches are filtered and reported in warnings.')] = True,
        semantic_timeout_ms: Annotated[int, Field(description='Wall-clock budget for constraints.semantic in ms (10-5000, default 250).')] = 250,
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
