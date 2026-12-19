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

## MCP Tools (18 High-Density Primitives)

| Category | Tool | Highlights |
| :--- | :--- | :--- |
| **Session & I/O** | `debug_start` | Launch, attach, core dump, remote (`gdbserver`/QEMU), or `rr_replay`; defaults `follow_fork_mode="parent"` (overriding pwndbg's `"child"` default so `fork`/`vfork`/`system()` keeps tracking parent & PTY output); supports `libc_path`/`library_path` with auto loader matching, real target `checksec`, auto symbol loading & GLIBC ABI check; `prebuild_gadget_index=true` warms the gadget cache for loaded libc/pie/ld in a background thread |
| | `debug_restart` | Cleanly restart exited/exec'd inferiors, or auto-recover a desynchronized GDB process under the same `session_id` |
| | `debug_io` | Binary-safe PTY I/O (`stdout_b64`/`stdout_hex`/`stdout_text_preview`) with unified `data` aliases, `expect_*`, `auto_continue=True`, and paused-state diagnostics |
| | `debug_stop` | Graceful shutdown + process/PTY/socket cleanup |
| **Execution & Batching** | `debug_run` | `run`, `restart`, `start`, `starti`, `continue`, `step_*`, `finish`, `nextcall`/`nextret`/`nextsyscall`; event-driven `until_output`, `until_output_regex`, `until_idle_ms`, `include` field filter, and ultra-compact `waiting="stdin"` snapshots |
| | `debug_scenario` | Server-side batch execution with `extract` variables (regex / byte `slice`), `data_expr` (`p64`/`u64`/vars), and `assert_expr`/`assert_mem`/`assert_output` |
| | `debug_breakpoints` | Batch `add` / `remove` / `toggle` / `list` breakpoints, watchpoints, catchpoints; supports `pie+0x..` relative addrs |
| | `debug_trace` | Collect up to N breakpoint hits + evaluated expressions in 1 tool call inside GDB |
| | `debug_heap_trace` | Record `malloc`/`calloc`/`realloc`/`free` timelines (size, ptr, caller, `tcache_idx`, `tcache_count_after`) in 1 call, even on stripped libc |
| | `debug_checkpoint` | Fast `save` / `restore` / `list` / `delete` GDB checkpoints |
| **pwndbg & Heap** | `inspect_context` | Delta or full registers + `pwndbg.chain`, disasm with branch hints, source window, backtrace, optional stack telescope, and `include` filter |
| | `inspect_memory` | `telescope` (recursive pointer chains), `hexdump`, `disasm`, or filtered memory `search` |
| | `inspect_layout` | Filtered `vmmap`, `bases` (distinguishes `target_pie`/`pie` vs `loader` + `libc`/`heap`/`stack`), batch `addr_info`, `got_plt`, or `libc` |
| | `inspect_heap` | GLibc heap inspector with automatic symbol-free fallback (`heuristic_nosym`): `summary`, `tcache` (count=0 residual & corruption alerts), `bins` (`bin_types`: `tcache`, `fastbins`/`fastbin`/`fast`, `unsortedbin`/`unsorted`, `smallbins`/`smallbin`/`small`, `largebins`/`largebin`/`large`, `all`), `chunks`, `chunk_at`, `diff` (snapshot comparison), and `pointers` (alias & dangling pointer table scan) |
| | `list_available_libcs` | Discover local `libc.so.6` + loader pairs (`~/how2heap`, `~/glibc-all-in-one`, system dirs) |
| **Gadget Search** | `find_gadgets` | Structured ROP gadget search over the session's loaded `libc`/`pie`/`ld` (or a static `path`): semantic presets (`pop_rdi`/`pop_rsi`/`pop_rdx`/`pop_rax`/`pop_rcx`/`pop_rbp`/`leave_ret`/`syscall`/`pivot`/`write_mem`/`ret2csu`), `asm`/`regex` templates, constraint filtering (`avoid_bytes`, memory reads/writes, `must_not_clobber`, `stack_delta`, `require_endbr64`, `allow_syscall`), module-relative offsets, live byte verification, and a disk cache |
| **Evaluation** | `eval_batch` | Batch evaluate C/GDB expressions or compact helpers (`u64`, `u32`, `i64`, `ptr_at`, `cstr`, `bytes_at`) with auto-inferred untyped pointer arrays |
| **Escape Hatch** | `exec_raw` | Run any GDB/pwndbg command or short GDB Python snippet with ANSI stripping and spill-to-disk budget |


## Gadget Search (`find_gadgets`)

`find_gadgets` scans an ELF module's executable PT_LOAD segments with Capstone (terminator-driven reverse disassembly for x86_64/x86/aarch64) and returns structured, deduplicated gadgets. It is a **find/verify** tool: it does not construct ROP chains, search `one_gadget` candidates, or generate exploits. On AArch64, `ret`/`svc`/`br`/`blr` terminators and `sp` adjustments/pivots are modelled (`has_endbr64` also tracks leading `bti`).

- **Module selection**: with `session_id`, pass `module` = `libc` | `pie`/`binary`/`exe` | `ld`/`loader` | an address (`0x7ffff7dd0000`, reverse-looked-up) | a path substring, or `path`. `libc` always resolves to the libc actually loaded in the session (never the host libc or `ld.so` symbols). Without `session_id`, pass `path='/path/to/elf'` for static scanning (offsets only).
- **Addresses**: offsets are ELF virtual addresses relative to the module load base (`addr = base + offset`). The returned `id` (`libc+0x2a3e5`, `pie+0x1234`) can be passed directly to `debug_breakpoints`, `inspect_memory`, or `eval_batch`.
- **Matching**: `preset` is a semantic template (e.g. `pop_rsi` also matches `pop rsi ; pop r15 ; ret`), `asm` matches normalized Intel syntax (`'pop rdi ; ret'`), and `regex` searches normalized asm; all combine with AND.
- **Constraints** (`constraints` object): `avoid_bytes` (hex byte list, e.g. `['0x0a','0x00']`), `min_insns`/`max_insns`, `no_branches` (default `true`), `reads_memory`/`writes_memory` (`false` = forbid, `true` = require), `must_not_clobber`, `stack_delta` `{min,max}` (includes the `ret` pop; `pop rdi ; ret` = 16), `require_endbr64`, `allow_syscall`, and an opt-in safe boolean `semantic` expression over gadget fields (e.g. `'rdi' in regs_write and not writes_memory`, no calls/attributes/subscripts) bounded by `semantic_timeout_ms` (default 250ms).
- **Results**: compact rows (`id`, `module`, `offset`, `addr`, `asm`, `bytes`, `stack_delta`, `tags`, `verified`) plus `stats` funnel counters and a `hint` when filters eliminate all candidates; `detailed=true` adds length/depth/registers/branch/endbr64 and duplicate offsets (`also_at`). `unique=true` merges identical gadget bytes; `unique=false` expands every offset. `offset`/`limit` paginate (limit ≤ 100).
- **Verification**: with `session_id` and `verify=true` (default), bytes are compared against process memory at `base+offset`; mismatches are filtered and reported in `warnings`.
- **Caching**: indexes are cached under `~/.cache/agentic-pwndbg/gadgets` (override with `AGENTIC_PWNDBG_CACHE_DIR`) keyed by ELF SHA-256, architecture, depth tier, terminator policy and Capstone version. Large scans are parallelized with forked worker processes (`AGENTIC_PWNDBG_SCAN_WORKERS=1` disables this). Pass `debug_start(..., prebuild_gadget_index=true)` to warm indexes for loaded `libc`/`pie`/`ld` in a background thread (poll via `SessionManager.gadget_prebuild_status(session_id)`).


### Programmatic API (for ROP builders / internal consumers)

The same gadget index and schema are available without MCP formatting for downstream consumers (e.g. a future `build_rop` tool):

```python
from agentic_pwndbg.server.gadgets import GADGET_SCHEMA_VERSION, open_gadget_index

index = open_gadget_index(path="/path/to/libc.so.6", depth=6)
result = index.search(preset="pop_rdi", constraints={"semantic": "'rdi' in regs_write"}, limit=5)
for g in result.gadgets:          # typed Gadget dataclasses: offset/addr/asm/bytes/tags/regs_*
    print(g.id, g.offset, g.asm, g.stack_delta)

# or iterate every matching offset (builder-friendly pagination)
for g in index.iter_gadgets(preset="pop_rsi", unique=False, max_results=50):
    ...
```

Use `GadgetIndex.from_session(session, module="libc")` (or `open_gadget_index(session=session, module="libc")`) to attach the live session base so each `Gadget` carries `addr = base + offset`. `result.to_dict()` emits `schema_version = GADGET_SCHEMA_VERSION`.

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
