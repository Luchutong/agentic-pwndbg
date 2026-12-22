# agentic-pwndbg

Agent-first **GDB + pwndbg** MCP server (18 structured tools) for Ubuntu Linux / WSL2, powered by an in-process Python bridge and an isolated inferior PTY.

> **Setting up for an AI agent?** Follow [SETUP.md](SETUP.md) for copy-pasteable `stdio` and Streamable HTTP configs (Claude Code, Codex CLI, Cursor, T3 Code, Windows + WSL2), smoke tests, and troubleshooting, and see [`skills/agentic-pwndbg/SKILL.md`](skills/agentic-pwndbg/SKILL.md) for the bundled agent debugging workflow skill.

## Quick Setup

```bash
git clone https://github.com/Luchutong/agentic-pwndbg.git
cd agentic-pwndbg
uv sync --extra dev
uv run agentic-pwndbg --check-env
```

Confirm `--check-env` exits `0` with non-null `gdb_path` and `"bridge_exists": true`.

---

## Architecture

`agentic-pwndbg` splits debugger control into two clean layers so LLM agents get structured JSON instead of noisy terminal scraping:

1. **MCP Server & Supervisor (`src/agentic_pwndbg/server/`)**:
   - Supports **MCP `stdio`** and **Streamable HTTP** (`--transport streamable-http`).
   - Modular components: `manager.py` (session registry & lifecycle), `launch_spec.py` (loader/debuginfo pairing), `attach_sync.py` (`/proc` discovery, managed external drivers, kernel-verified resume release triggers), `io_interact.py` (binary-safe PTY I/O + `auto_continue`), `scenario.py` (multi-step batching), `budget.py` (response capping + spill-to-disk), `schemas.py` & `mcp_server.py` (portable, token-budgeted MCP tool schemas).
2. **In-Process GDB/pwndbg Bridge (`src/agentic_pwndbg/bridge/`)**:
   - Pure Python stdlib + `gdb` + optional `pwndbg` over Unix domain socket NDJSON (`rpc_server.py`).
   - Modular components: `addr.py` (`module!symbol±offset` & chained relative address resolver), `handlers.py` + `handlers_{exec,heap,inspect}.py`, `pwndbg_adapter.py` + `pwn_{heap,symbols}.py`, `heap_nosym.py` (stripped glibc 2.23–2.39+ fallback), and `delta.py` (register diffs).

---

## Running the MCP Server

### `stdio` (Same-Host Linux / WSL2)

```bash
uv run agentic-pwndbg --transport stdio
```

```bash
# Claude Code
claude mcp add --transport stdio agentic-pwndbg -- \
  uv --directory /path/to/agentic-pwndbg run agentic-pwndbg --transport stdio
```

### Streamable HTTP (WSL2, Docker, Remote, Multi-Client)

```bash
uv run agentic-pwndbg --transport streamable-http --host 127.0.0.1 --port 8765 --path /mcp
```

```bash
# Claude Code
claude mcp add --transport http agentic-pwndbg http://127.0.0.1:8765/mcp
```

### Key CLI Flags & Env Vars

| Option / Env Var | Default | Description |
| :--- | :--- | :--- |
| `--check-env` | — | Print JSON report of GDB, pwndbg, and bridge paths |
| `--transport` | `stdio` | `stdio` or `streamable-http` |
| `--host` / `--port` / `--path` | `127.0.0.1` / `8765` / `/mcp` | Streamable HTTP bind address and endpoint |
| `--auth-token` / `AGENTIC_PWNDBG_TOKEN` | unset | Optional Bearer token for HTTP requests |
| `--gdb` / `--pwndbg-path` (`PWNDBG_PATH`) | auto | Override GDB or pwndbg path |
| `AGENTIC_PWNDBG_CACHE_DIR` | `~/.cache/agentic-pwndbg/gadgets` | Disk cache directory for ELF indexes |
| `AGENTIC_PWNDBG_DEBUG` | unset | Set `1` to include Python tracebacks in bridge errors |

---

## MCP Tools (18 Primitives)

| Category | Tool | Summary |
| :--- | :--- | :--- |
| **Session & I/O** | `debug_start` | Launch (`libc_path`/`library_path` + auto loader & `.debug` Build-ID pairing, `auto_run="until_stdin"`), or attach (`pid`, `pid_file`, `process_name`, or managed `driver_cmd` + `driver_ready_regex`), with startup `breakpoints` |
| | `debug_restart` | Restart inferior preserving `libc`/`ld`/`.debug`/`env`/`main_arena_addr`, or auto-recover GDB |
| | `debug_io` | Binary-safe PTY I/O (`stdout_b64`/`stdout_hex`), `expect_*`, `auto_continue="auto"` |
| | `debug_stop` | Close GDB, PTY, and any managed driver process group cleanly |
| **Execution** | `debug_run` | `run`/`continue`/`continue_until_stdin` (zero-SIGINT syscall entry)/`step_*`/`finish`; `until_output`/`until_idle_ms`; zero-race `release_driver` (`stdin`, `signal_pid`, `touch_file`, `write_file`, `fifo_path`) |
| | `debug_scenario` | Multi-step server-side batching (`send`, `expect`, `expect_and_send`, `driver_send`, `release_driver`, `extract`, `data_expr`, `assert_*`) |
| | `debug_breakpoints` | Batch `add`/`remove`/`toggle`/`list` breakpoints, hardware watchpoints, catchpoints (`module!symbol±offset`, `resolved_addr`, `symbolic`) |
| | `debug_trace` | Collect up to N breakpoint hits + expressions in 1 call (supports `release_driver`) |
| | `debug_heap_trace` | Record `malloc`/`calloc`/`realloc`/`free` timeline (pre-tcache aware, supports `release_driver`) |
| | `debug_checkpoint` | Save / restore / list / delete GDB checkpoints |
| **Inspection** | `inspect_context` | Delta or full registers + pointer chains, disasm, source, backtrace, optional stack telescope |
| | `inspect_memory` | `telescope`, `hexdump`, `raw` (lossless hex/b64/words), `disasm`, `search`; accepts `module!symbol±offset` and returns `symbolic` + `nearest_symbol` |
| | `inspect_layout` | `vmmap`, `bases`, `addr_info`, `got_plt`, `libc` (module-scoped ELF symbols & Build-ID) |
| | `inspect_heap` | GLibc 2.23–2.39+ heap inspector (symbolic + stripped heuristic `main_arena`): `summary`, `tcache`, `bins`, `chunks`, `chunk_at`, `diff`, `pointers` |
| | `list_available_libcs` | Scan local directories for `libc.so.6` + loader + `.debug` pairs |
| **Eval & Raw** | `eval_batch` | Batch C/GDB expressions & helpers (`u64`, `u32`, `i64`, `ptr_at`, `cstr`, `bytes_at`, `sym`) with `module!symbol` support |
| | `exec_raw` | Escape hatch for raw GDB/pwndbg commands or short Python snippets |
| **ELF Query** | `find_gadgets` | Capstone-based ELF instruction-sequence query with live session verification and disk caching |

---

## Core Workflows

### 1. Module-Scoped Symbolic Addresses (No Manual Base Math)

```python
# Breakpoints, watchpoints, memory inspection, and eval_batch all accept module!symbol+-offset
debug_breakpoints(
    session_id=sid,
    action="add",
    specs=[
        {"location": "libc!_int_malloc+0x120"},
        {"location": "libc!__free_hook", "kind": "watch"},
    ],
)
inspect_memory(session_id=sid, mode="raw", address="libc!__malloc_hook-0x30", size=64)
eval_batch(session_id=sid, expressions=["u64(libc!__free_hook)", "sym('libc!main_arena')"])
```

### 2. Managed Driver Attach + Zero-Race Release

```python
# Spawn driver, wait for target readiness, attach GDB, and arm breakpoints in 1 call
s = debug_start(
    mode="attach",
    driver_cmd=["python3", "drive.py"],
    driver_ready_regex=r"READY PID=(?P<pid>\d+)",
    breakpoints=[{"location": "libc!_int_malloc+0x120"}],
)

# Resume inferior and wake driver only after /proc confirms GDB resumed the target
debug_run(
    session_id=s["session_id"],
    action="continue",
    release_driver={"stdin": "GO\n"},
)
```

---

## Development & Testing

```bash
# Lint
uv run ruff check src tests

# Run full unit + real GDB/pwndbg + MCP stdio/HTTP E2E suite (incl. schema token-budget guardrails)
uv run pytest -q
```

## License

MIT
