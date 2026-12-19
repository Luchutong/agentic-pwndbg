# agentic-pwndbg

Agent-first **GDB + pwndbg** MCP server (`v0.5.3`, 18 structured tools) for Ubuntu Linux / WSL2, powered by an in-process Python bridge and isolated inferior PTY.

> **Setting up for an AI agent?** Follow the step-by-step runbook in [SETUP.md](SETUP.md) for copy-pasteable `stdio` and Streamable HTTP configs (Claude Code, Codex CLI, Cursor, T3 Code, Windows + WSL2), smoke-test scripts, and troubleshooting.

## Quick Setup (3 Commands)

```bash
git clone https://github.com/Luchutong/agentic-pwndbg.git
cd agentic-pwndbg
uv sync && uv run agentic-pwndbg --check-env
```

Confirm `--check-env` exits `0` with non-null `gdb_path` and `"bridge_exists": true` (and `pwndbg_gdbinit` if using pwndbg). Then register the MCP server in your client using either **`stdio`** (same Linux/WSL2 host) or **`streamable-http`** (Windows host -> WSL2, Docker, or remote).

---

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

## Requirements (Ubuntu / WSL2)

- Ubuntu 22.04 / 24.04 (native Linux or WSL2)
- `gdb` with embedded Python 3 (tested on GNU gdb 15.1 / Python 3.12)
- `uv` (`>= 0.5`) and Python `>= 3.11`
- Optional (recommended): [`pwndbg`](https://github.com/pwndbg/pwndbg) installed at `~/pwndbg`, `/usr/share/pwndbg`, `/opt/pwndbg`, or specified via `PWNDBG_PATH` (degrades gracefully to `plain_gdb` when absent)

## Installation & Environment Check

```bash
git clone https://github.com/Luchutong/agentic-pwndbg.git
cd agentic-pwndbg
uv sync --extra dev   # or `uv sync` for runtime-only install

# Verify GDB, pwndbg discovery, and in-process bridge path
uv run agentic-pwndbg --check-env
```

---

## Running & Configuring the MCP Server

See [SETUP.md](SETUP.md) for full client runbooks, `systemd --user` unit templates, smoke-test scripts, and troubleshooting.

### 1. `stdio` Transport (Default — Same-Host Linux / WSL2 Clients)

```bash
uv run agentic-pwndbg --transport stdio
```

**Claude Code**:
```bash
claude mcp add --transport stdio agentic-pwndbg -- \
  uv --directory /path/to/agentic-pwndbg run agentic-pwndbg --transport stdio
```

**Codex CLI (`~/.codex/config.toml`)**:
```toml
[mcp_servers.agentic-pwndbg]
command = "uv"
args = ["--directory", "/path/to/agentic-pwndbg", "run", "agentic-pwndbg", "--transport", "stdio"]
```

**Cursor / Generic `mcpServers` JSON**:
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

### 2. Streamable HTTP Transport (Windows -> WSL2, Remote Agents, Docker, Multi-Client)

Start the server on Linux / WSL2:
```bash
uv run agentic-pwndbg \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8765 \
  --path /mcp
```

Connect from a client (e.g., Claude Code / Codex CLI / HTTP MCP JSON):
```bash
# Claude Code
claude mcp add --transport http agentic-pwndbg http://127.0.0.1:8765/mcp
```
```json
{
  "mcpServers": {
    "agentic-pwndbg": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

### 3. CLI Flags & Environment Variables

| Option / Env Var | Default | Description |
| :--- | :--- | :--- |
| `--check-env` | — | Print JSON report of GDB, pwndbg, and bridge paths and exit `0`/`1` |
| `--transport` | `stdio` | `stdio` or `streamable-http` |
| `--host` / `--port` / `--path` | `127.0.0.1` / `8765` / `/mcp` | Bind address and endpoint path for Streamable HTTP |
| `--auth-token` / `AGENTIC_PWNDBG_TOKEN` | unset | Optional Bearer token required on HTTP requests |
| `--stateless-http` / `--json-response` | `false` | Stateless HTTP mode / plain JSON responses instead of SSE |
| `--gdb` | `gdb` | Override GDB executable path |
| `--pwndbg-path` / `PWNDBG_PATH` | auto-discovered | Explicit `pwndbg` directory or `gdbinit.py` path |
| `AGENTIC_PWNDBG_CACHE_DIR` | `~/.cache/agentic-pwndbg/gadgets` | Disk cache directory for ELF index files |
| `AGENTIC_PWNDBG_SCAN_WORKERS` | auto | Forked worker count for large ELF scans (`1` disables forking) |
| `AGENTIC_PWNDBG_DEBUG` | unset | Set to `1` to include full Python tracebacks in bridge error responses |

---

## MCP Tools (18 High-Density Primitives)

| Category | Tool | Highlights |
| :--- | :--- | :--- |
| **Session & I/O** | `debug_start` | Launch, attach, core dump, remote (`gdbserver`/QEMU), or `rr_replay`; defaults `follow_fork_mode="parent"`; supports `libc_path`/`library_path` with auto loader + `.debug` GNU Build-ID symbol pairing, `libc_build_id`/`ld_build_id`, `main_arena_addr` persistence, `auto_run=True` (zero-SIGINT stop at first stdin read), and `prebuild_gadget_index=true` |
| | `debug_restart` | Cleanly restart exited/exec'd inferiors (supports `start_action="until_stdin"`), preserving `libc`/`ld`/`symbol_files`/`.debug`/`env`/`main_arena_addr`, or auto-recover a desynchronized GDB process under the same `session_id` |
| | `debug_io` | Binary-safe PTY I/O (`stdout_b64`/`stdout_hex`/`stdout_text_preview`) with `auto_continue="auto"` default (auto-continues on `waiting_stdin`, returns `error.code="needs_continue"` on user breakpoints), `expect_*` (`text`/`regex`/`b64`), and structured `paused_reason`/`needs_continue` |
| | `debug_stop` | Graceful shutdown + process/PTY/socket cleanup |
| **Execution & Batching** | `debug_run` | `run`, `restart`, `start`, `starti`, `continue`, `continue_until_stdin` (zero-SIGINT `read(0)` syscall entry stop), `step_*`, `finish`, `nextcall`/`nextret`/`nextsyscall`; event-driven `until_stdin`, `until_output`, `until_output_regex`, `until_idle_ms`, and structured `paused_reason`/`needs_continue` |
| | `debug_scenario` | Server-side batch execution with `send`/`expect`/`expect_and_send` (`auto_continue="auto"`, strict pattern validation, no false-positive empty matches), `extract` variables, `data_expr`, and `assert_expr`/`assert_mem`/`assert_output` |
| | `debug_breakpoints` | Batch `add` / `remove` / `toggle` / `list` breakpoints, watchpoints, catchpoints; supports `pie+0x..` relative addrs |
| | `debug_trace` | Collect up to N breakpoint hits + evaluated expressions in 1 tool call inside GDB |
| | `debug_heap_trace` | Record `malloc`/`calloc`/`realloc`/`free` timelines (size, ptr, caller, `tcache_idx`, `tcache_count_after`) in 1 call, even on stripped libc |
| | `debug_checkpoint` | Fast `save` / `restore` / `list` / `delete` GDB checkpoints |
| **pwndbg & Heap** | `inspect_context` | Delta or full registers + `pwndbg.chain`, disasm with branch hints, source window, backtrace, optional stack telescope, and `include` filter |
| | `inspect_memory` | `telescope` (recursive pointer chains), `hexdump`, `raw` (lossless `bytes_hex`/`bytes_b64`/`words_hex` without NUL truncation), `disasm`, or filtered memory `search` |
| | `inspect_layout` | Filtered `vmmap`, `bases` (distinguishes `target_pie`/`pie` vs `loader` + `libc`/`heap`/`stack`), batch `addr_info`, `got_plt`, or `libc` (with GNU `build_id` & module-scoped ELF symbols) |
| | `inspect_heap` | GLibc heap inspector with symbol-free `main_arena` heuristic discovery (works on stripped glibc 2.23–2.39+; reports `has_tcache=false` on glibc < 2.26): `summary`, `tcache`, `bins` (`bin_types` aliases supported), `chunks`, `chunk_at`, `diff`, and `pointers` |
| | `list_available_libcs` | Discover local `libc.so.6` + loader + `.debug` symbol pairs & GNU `build_id` (`~/how2heap`, `~/glibc-all-in-one`, system dirs) |
| **Gadget Search** | `find_gadgets` | Structured ROP gadget search over the session's loaded `libc`/`pie`/`ld` (or a static `path`): semantic presets (`pop_rdi`/`pop_rsi`/`pop_rdx`/`pop_rax`/`pop_rcx`/`pop_rbp`/`leave_ret`/`syscall`/`pivot`/`write_mem`/`ret2csu`), `asm`/`regex` templates, constraint filtering (`avoid_bytes`, memory reads/writes, `must_not_clobber`, `stack_delta`, `require_endbr64`, `allow_syscall`), module-relative offsets, live byte verification, and a disk cache |
| **Evaluation** | `eval_batch` | Batch evaluate C/GDB expressions or compact helpers (`u64`, `u32`, `i64`, `ptr_at`, `cstr`, `bytes_at`) with auto-inferred untyped pointer arrays |
| **Escape Hatch** | `exec_raw` | Run any GDB/pwndbg command or short GDB Python snippet with ANSI stripping and spill-to-disk budget |


## Gadget Search (`find_gadgets`)

`find_gadgets` scans an ELF module's executable PT_LOAD segments with Capstone (terminator-driven reverse disassembly for x86_64/x86/aarch64) and returns structured, deduplicated gadgets. It is a **find/verify** tool: it does not construct ROP chains, search `one_gadget` candidates, or generate exploits. On AArch64, `ret`/`svc`/`br`/`blr` terminators and `sp` adjustments/pivots are modelled (`has_endbr64` also tracks leading `bti`).

### Parameters

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `session_id` | string \| null | `null` | Debug session id. With it, `module` resolves live mappings and `verify` checks process memory; without it use `path` for static scans. |
| `module` | string \| null | `null` | Session module selector: `libc` \| `pie`/`binary`/`exe` \| `ld`/`loader` \| `0x<addr>` reverse lookup \| path substring/basename. `libc` never falls back to host libc or `ld.so`. |
| `path` | string \| null | `null` | ELF file path. With `session_id` and no `module`: scan that file and attach the mapped base. Without `session_id`: static scan (offsets only, no `addr`/verify). If `module` is also set in a session, `module` takes precedence and a warning is returned. |
| `preset` | enum \| null | `null` | Semantic template (not a fixed address): `pop_rdi`, `pop_rsi`, `pop_rdx`, `pop_rax`, `pop_rcx`, `pop_rbp`, `leave_ret`, `syscall`, `pivot`, `write_mem`, `ret2csu`. |
| `asm` | string \| null | `null` | Normalized Intel asm template, lowercase with `" ; "` separators (e.g. `'pop rdi ; ret'`). A leading `endbr64 ; ` is ignored unless included. |
| `regex` | string \| null | `null` | Regex searched against normalized asm (case-insensitive, max 256 chars). preset/asm/regex combine with AND. |
| `depth` | int | `6` | Max instructions per gadget (1–10). `ret2csu` auto-raises effective depth to 8. |
| `terminator` | enum | `ret` | `ret` (near `ret`/`ret_imm` only, excludes `retf`), `retf`, `syscall`, `jmp`, `call`, or `any` (all kinds incl. `retf`). Indirect register/memory call/jmp terminators are included only when terminator is `call`, `jmp`, or `any`; they are excluded from default `ret` and `syscall` scans. |
| `constraints` | object \| null | `null` | Optional filters, see table below. |
| `unique` | bool | `true` | `true` groups identical gadget bytes across offsets into one row; `false` expands every offset. |
| `limit` | int | `10` | Page size (1–100). |
| `offset` | int | `0` | Pagination start index into matched items. |
| `detailed` | bool | `false` | Include extended fields: `length`, `depth`, `reads_memory`, `writes_memory`, `regs_read`, `regs_write`, `has_branch`, `has_endbr64`, `unknown_effects`, `has_privileged`, `uses_32bit`, `also_at_count`, `also_at`. |
| `verify` | bool | `true` | With `session_id`, compare scanned bytes with process memory at `base+offset`; mismatches are filtered and reported in `warnings`. |
| `semantic_timeout_ms` | int | `250` | Wall-clock budget for `constraints.semantic` in ms (10–5000). |

### Constraints (`constraints` object)

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `avoid_bytes` | list of hex strings | `null` | Reject gadgets whose raw code bytes contain any of these bytes, e.g. `['0x0a', '0x00']`. |
| `min_insns` / `max_insns` | int | `1` / `depth` | Instruction-count bounds. |
| `no_branches` | bool | `true` | Exclude gadgets with an intermediate jcc/jmp/call (jump instructions are always terminators and cannot appear mid-gadget). |
| `reads_memory` / `writes_memory` | bool \| null | `null` | `false` = forbid that memory access, `true` = require it; conservative on `unknown_effects`. |
| `must_not_clobber` | list of regs | `[]` | Reject gadgets whose `regs_write` intersects this list (conservative on `unknown_effects`). |
| `stack_delta` | `{min, max}` | `null` | Net `rsp` change including the `ret` pop (`pop rdi ; ret` = 16); gadgets with `stack_delta=None` (e.g. `leave;ret`, `mov/xchg rsp`, `retf`) are excluded conservatively. |
| `require_endbr64` | bool | `false` | Require a leading `endbr64` (AArch64: `bti`). |
| `allow_syscall` | bool | `false` | Exclude gadgets containing a side `syscall` unless allowed. Auto-enabled when `preset='syscall'`, `terminator='syscall'`/`'any'`, or `asm`/`regex` explicitly mentions `syscall`. |
| `semantic` | string | `null` | Safe boolean expression over gadget fields: `asm`, `bytes`, `depth`, `length`, `stack_delta`, `reads_memory`, `writes_memory`, `regs_read`, `regs_write`, `tags`, `has_branch`, `has_endbr64`, `unknown_effects`, `has_privileged`, `uses_32bit`, `terminator`, `offset` (no calls/attributes/subscripts), e.g. `"'rdi' in regs_write and not writes_memory"`. Bounded by `semantic_timeout_ms`. |

### Presets & matching rules

- `pop_rdi` / `pop_rsi` / `pop_rdx` / `pop_rax` / `pop_rcx` / `pop_rbp`: target register's final write is `pop <reg>`, ends in near `ret`, no intermediate branch; extra pops allowed (`pop rsi ; pop r15 ; ret`).
- `leave_ret`: `leave ; ret` (optional leading `endbr64`).
- `syscall`: clean entry gadgets only — `syscall`/`svc` is the first instruction after optional `endbr64`/`bti` and occurs exactly once, e.g. `syscall`, `syscall ; ret`, or `syscall ; <non-syscall suffix> ; ret`. Suffixes are allowed, but those containing memory access, privileged instructions, or 32-bit ops rank lower; gadgets with a second syscall are excluded. Prefix-noise forms like `imul ax, ax ; syscall` are excluded from this preset — omit `preset` and use `terminator='syscall'` or `regex`/`asm` instead.
- `pivot`: stack pivots (`leave ; ret`, `pop rsp ; ret`, `mov/xchg rsp, ... ; ret`); full 64-bit pivots rank before 32-bit `esp` pivots.
- `write_mem`: gadgets that write memory and end in near `ret`.
- `ret2csu`: matches both the `__libc_csu_init` pop chain (`pop rbx/rbp/r12-r15 ; ret`, optionally after `add rsp, 8`; effective depth auto-raised to 8) and the setup call gadget (`mov rdx/rsi/edi ... ; call qword ptr [r15+rbx*8]`, or `r15/r14/r13d` variant). With `terminator='call'`, only the call gadget is returned.

### Addresses, ranking & output

- **Module resolution**: with `session_id`, `module` resolves live mappings; `libc` is always the libc loaded in the session. Without `session_id`, pass `path` for a static scan (offsets only, no `addr`/verify). If both `module` and `path` are passed with a session, `module` takes precedence and a warning is emitted; without a session, `path` is scanned and `module` is only a label hint.
- **Addresses**: offsets are ELF virtual addresses; runtime `addr = load_bias + offset`. For PIE/DYN modules `load_bias == base` (e.g. libc `0x7ffff7dd0000`); for non-PIE `ET_EXEC` binaries offsets are already absolute vaddrs, so `base` reports the image base (e.g. `0x400000`), `load_bias` is `0x0` (emitted only when it differs from `base`), and `addr == offset`. The returned `id` (`libc+0x2a3e5`, `pie+0x1234`) can be passed directly to `debug_breakpoints`, `inspect_memory`, or `eval_batch`.
- **Ranking**: cleanliness-first — near `ret` before `ret_imm`/`retf`; no privileged instructions (`in`/`out`/`cli`/`sti`/...), no memory access or `unknown_effects`, no intermediate branch, no stack pivot (unless `preset='pivot'`), no 32-bit partial-register ops (e.g. `xchg esp, eax`); then lower depth, `stack_delta`, offset. For `preset='syscall'`: `syscall ; ret` > `syscall` > other clean entry suffixes.
- **Output**: compact rows `id`, `module`, `offset`, `addr`, `asm`, `bytes`, `terminator`, `stack_delta`, `tags`, `verified`; plus `total_matched`, `returned`, `has_more`, `stats`, optional `hint`, and `warnings`. `stats` holds funnel counts where `matched_before_constraints` is the raw candidate count before constraints and uniqueness; `total_matched` is after filtering/deduplication. 0 results returns a `hint` naming the largest filter and any escape hatch (including the `preset='syscall'` entry rule). `detailed=true` adds the extended fields listed above.
- **Verification & caching**: with `session_id` and `verify=true`, bytes at `base+offset` are compared with process memory; mismatches are filtered and reported in `warnings`. Indexes are cached under `~/.cache/agentic-pwndbg/gadgets` (override with `AGENTIC_PWNDBG_CACHE_DIR`) keyed by ELF SHA-256, architecture, depth tier, terminator policy and Capstone version. Large scans are parallelized with forked worker processes (`AGENTIC_PWNDBG_SCAN_WORKERS=1` disables this). Pass `debug_start(..., prebuild_gadget_index=true)` to warm indexes for loaded `libc`/`pie`/`ld` in a background thread (poll via `SessionManager.gadget_prebuild_status(session_id)`).

### Example

```python
# Live session: clean pop rdi gadgets in the session's libc, avoiding newline/NUL bytes
find_gadgets(
    session_id="...",
    module="libc",
    preset="pop_rdi",
    constraints={"avoid_bytes": ["0x0a", "0x00"], "no_branches": True},
    limit=5,
)

# ret2csu from the target binary (returns pop chain + indirect call setup gadget)
find_gadgets(session_id="...", module="pie", preset="ret2csu", detailed=True)

# Clean syscall entry gadgets in libc
find_gadgets(session_id="...", module="libc", preset="syscall", limit=5)

# Static scan without a session (offsets only)
find_gadgets(path="/path/to/libc.so.6", preset="pop_rdi", constraints={"stack_delta": {"min": 16, "max": 16}})
```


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
