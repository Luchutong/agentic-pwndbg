# agentic-pwndbg

Agent-first **GDB + pwndbg** MCP server for Ubuntu Linux, powered by an in-process Python bridge and isolated inferior PTY.

## Why `agentic-pwndbg`?

Traditional GDB/pwndbg workflows are designed for humans (high-frequency single stepping, full-screen ANSI `context` dumps, manual 64-bit hex math, and mixed debugger/inferior streams). For LLM agents, that causes cold-start overhead, high turn count, prompt-sync hangs, and token bloat.

`agentic-pwndbg` eliminates those bottlenecks with a two-layer design:

1. **Outer Supervisor / MCP Server (`server/`)**:
   - Supports **MCP `stdio`** and **Streamable HTTP** (`--transport streamable-http`, stateful or stateless).
   - Manages persistent multi-session GDB processes (symbols stay warm across calls).
   - Isolates target stdin/stdout/stderr on a dedicated raw Linux PTY (`debug_io` supports UTF-8, `hex`, and `base64`, and every run returns `inferior_stdout_delta`).
   - Enforces deterministic execution timeouts: on timeout, sends `SIGINT` to the inferior and returns a structured stop snapshot (including `hint="inferior_likely_waiting_for_stdin"` when blocked on `read`/`scanf`/`fgets`).
   - Applies ANSI stripping and token/byte budgets with automatic spill-to-disk on oversized outputs.
2. **In-Process GDB/pwndbg Bridge (`bridge/`)**:
   - Pure Python standard library + `gdb` + optional `pwndbg` (no third-party venv conflicts inside GDB).
   - Communicates over a Unix Domain Socket (NDJSON) and dispatches safely onto GDB's main thread via `gdb.post_event()` + `gdb.events.{stop,exited}` two-phase synchronization.
   - Disables pwndbg's noisy stop-screen printing (`context-sections ""`) and queries **`pwndbg.aglib.*`** (`regs`, `vmmap`, `memory`, `disasm`, `heap`, `elf`, `symbol`) and **`pwndbg.chain`** directly as native Python objects.
   - Tracks **register deltas** across stops (full registers on first stop, changed registers only on subsequent steps), resolves **symbolic relative addresses** (`pie+0x1234`, `libc+0x21a000`, `heap+0x290`, `stack-0x18`), and degrades gracefully to plain GDB when pwndbg is unavailable.

---

## Requirements (Ubuntu)

- Ubuntu 22.04 / 24.04 (native Linux or WSL2)
- `gdb` with embedded Python 3 (tested on GNU gdb 15.1 / Python 3.12)
- `uv` (`>= 0.5`) and Python `>= 3.11`
- Optional (recommended): [`pwndbg`](https://github.com/pwndbg/pwndbg) installed at `~/pwndbg` or specified via `PWNDBG_PATH`

## Installation & Environment Check

```bash
git clone https://github.com/Luchutong/agentic-pwndbg.git
cd agentic-pwndbg
uv sync --extra dev

# Verify GDB, pwndbg discovery, and in-process bridge path
uv run agentic-pwndbg --check-env
```

---

## Running the MCP Server

### 1. `stdio` Transport (Default — Claude Code, T3 Code, Cursor, Codex)

```bash
uv run agentic-pwndbg --transport stdio
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "agentic-pwndbg": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/agentic-pwndbg",
        "run",
        "agentic-pwndbg",
        "--transport",
        "stdio"
      ]
    }
  }
}
```

### 2. Streamable HTTP Transport (Remote Agents, Docker, CI, Multi-Client)

```bash
uv run agentic-pwndbg \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8765 \
  --path /mcp
```

Optional flags:
- `--auth-token <token>` (or `AGENTIC_PWNDBG_TOKEN`): optional Bearer token check for HTTP requests
- `--stateless-http`: stateless Streamable HTTP mode
- `--json-response`: return plain JSON responses instead of SSE streams
- `--gdb /path/to/gdb`: override GDB binary path

---

## MCP Tools (16 High-Density Primitives)

| Category | Tool | Highlights |
| :--- | :--- | :--- |
| **Session & I/O** | `debug_start` | Launch, attach, core dump, remote (`gdbserver`/QEMU), or `rr_replay`; supports `ld_path` + `library_path` + `target_binary` with real target checksec, auto symbol loading & GLIBC compatibility pre-check |
| | `debug_restart` | Cleanly restart exited/exec'd inferiors, or auto-recover a desynchronized GDB process under the same `session_id` |
| | `debug_io` | Binary-safe PTY I/O (`stdout_b64`/`stdout_hex`/`stdout_text_preview`) with `expect_text`/`expect_regex`/`expect_b64` wait-then-send semantics |
| | `debug_stop` | Graceful shutdown + process/PTY/socket cleanup |
| **Execution & Batching** | `debug_run` | `run`, `restart`, `start`, `starti`, `continue`, `step_in`, `step_over`, `stepi`, `nexti`, `finish`, `nextcall`, `nextret`, `nextsyscall`, `reverse_continue`, `until`; returns compact snapshot + lossless stdout delta |
| | `debug_scenario` | Execute ordered debugging/I/O steps (`breakpoint`, `run`, `expect_and_send`, `eval_batch`, `inspect_*`) server-side in 1 MCP turn |
| | `debug_breakpoints` | Batch `add` / `remove` / `toggle` / `list` breakpoints, watchpoints, catchpoints; supports `pie+0x..` relative addrs |
| | `debug_trace` | Collect up to N breakpoint hits + evaluated expressions in 1 tool call inside GDB |
| | `debug_checkpoint` | Fast `save` / `restore` / `list` / `delete` GDB checkpoints |
| **pwndbg & Libc** | `inspect_context` | Delta or full registers + `pwndbg.chain`, disasm with branch hints, source window, backtrace, optional stack telescope |
| | `inspect_memory` | `telescope` (recursive pointer chains), `hexdump`, `disasm`, or filtered memory `search` |
| | `inspect_layout` | Filtered `vmmap`, `bases` (`pie`/`libc`/`ld`/`heap`/`stack`), batch `addr_info`, `got_plt`, or `libc` (version, base & key symbol offsets) |
| | `inspect_heap` | Graded GLibc ptmalloc view via `pwndbg.aglib.heap`: `summary` -> `bins` -> paginated `chunks` -> `chunk_at` |
| | `list_available_libcs` | Discover local `libc.so.6` + loader pairs (`~/how2heap`, `~/glibc-all-in-one`, system dirs) |
| **Evaluation** | `eval_batch` | Batch evaluate C/GDB expressions/structs/arrays with depth/element caps (warns clearly if a CLI command like `x/s` is passed) |
| **Escape Hatch** | `exec_raw` | Run any GDB/pwndbg command or short GDB Python snippet with ANSI stripping and spill-to-disk budget |

---

## Development & Testing

```bash
# Build C test fixtures and run unit + real GDB/pwndbg + MCP stdio/HTTP E2E tests
uv run pytest -v

# Lint
uv run ruff check src tests
```

## License

MIT
