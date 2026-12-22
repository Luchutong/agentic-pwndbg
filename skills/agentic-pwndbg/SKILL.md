---
name: agentic-pwndbg
description: >-
  Workflow and architectural boundary guide for debugging Linux binaries with the
  `agentic-pwndbg` MCP server alongside standalone Python/pwntools scripts. Use
  when debugging native ELF/glibc programs, inspecting memory/heap/registers,
  attaching to script-driven targets, or deciding between MCP tool calls and
  standalone Python scripts.
---

# Agentic Pwndbg Debugging Workflow

Treat `agentic-pwndbg` MCP as a **runtime microscope (Observation Plane)** and standalone Python (`pwntools` / `subprocess`) as the **deterministic driver & deliverable (Execution Plane)**. Never try to replace Python control flow with giant JSON scenarios, and never blind-guess runtime crashes from a script without attaching the debugger.

## 1. Choose the Right Mode (3-Phase Split)

| Phase | When to Use | Primary Pattern |
| :--- | :--- | :--- |
| **1. Quick Exploration** | <= 5–8 linear steps; unknown binary behavior, checksec/mappings, initial offsets, or verifying a single interaction | `debug_start(auto_run="until_stdin")` + `debug_io` or a short `debug_scenario` + `inspect_*` |
| **2. Script-Driven Triage** | >= 8 steps, loops/branches, dynamic leak-then-compute, binary protocol parsing, or diagnosing why a script crashes/misbehaves | Put the interaction logic in a Python **driver script** that pauses before the point of interest, attach via `debug_start(mode="attach", driver_cmd=..., breakpoints=[...])`, resume with `release_driver` |
| **3. Standalone Delivery** | Offsets and runtime assumptions are confirmed; need retries, TCP framing, long runs, or reproducible remote/local delivery | Close MCP (`debug_stop`) and converge to a self-contained Python/pwntools script |

**Escalation trigger (Phase 1 -> Phase 2)**: The moment you need a loop, conditional branch, >8 scenario steps, multi-stage dynamic decoding, or retry logic, stop expanding `debug_scenario` JSON and switch to a Python driver script + `debug_start(mode="attach", driver_cmd=...)`.

## 2. Core Workflow Rules

### Launch & Environment Setup
- **Custom libc / loader**: Pass `libc_path` + `ld_path` (or `library_path`). `debug_start` automatically stages `libc.so.6` when `libc_path` is versioned (e.g., `libc-2.27.so`) and isolates loader env vars (`LD_LIBRARY_PATH`, `LD_PRELOAD`, etc.) from GDB's startup shell.
- **Always check startup compatibility**: Verify `glibc_compatibility.compatible` and `applied` are `true` before trusting crash behavior; if `loader_match == "mismatch"`, fix the libc/loader pair first (use `list_available_libcs` to discover matching local pairs).
- **Zero-SIGINT startup**: Use `auto_run="until_stdin"` (or `debug_run(until="waiting_stdin")`) to pause cleanly at the first `read(0)` via syscall catchpoint without injecting `SIGINT`.

### Script-Driven Attach (Zero-Race Sync)
- Prefer `debug_start(mode="attach", driver_cmd=[...], driver_ready_regex=r"READY PID=(?P<pid>\d+)", breakpoints=[...])` over manual background processes or `sleep && touch` coordination.
- Resume GDB and wake the driver atomically via `debug_run(action="continue", release_driver={"stdin": "GO\n"})` (or `signal_pid` / `touch_file` / `fifo_path`). The server verifies via `/proc/<pid>/stat` that GDB resumed the inferior before releasing the driver.
- For copy-pasteable driver templates (including `PR_SET_PTRACER_ANY` for Ubuntu Yama `ptrace_scope=1`), read [references/patterns.md](./references/patterns.md).

### High-Signal Inspection (Structured First)
- **Skip manual base arithmetic**: Pass `module!symbol±offset` directly to `debug_breakpoints`, `inspect_memory`, `inspect_layout(view="addr_info")`, and `eval_batch` (e.g., `libc!_int_malloc+0x120`, `pie!main+0x20`, `libc!main_arena`, `heap!tcache`).
- **Use lossless & delta views**:
  - `inspect_memory(mode="raw")` for exact, un-truncated bytes (`bytes_hex`, `bytes_b64`, `words_hex`).
  - `inspect_context` for delta registers and pointer chains (pass `full_regs=true` only when needed).
  - `inspect_heap(view="summary"|"tcache"|"bins"|"chunks"|"chunk_at"|"diff"|"pointers")` for allocator state; `debug_heap_trace` for allocation timelines.
  - `eval_batch` for batching multiple expressions (`u64(...)`, `ptr_at(...)`, `cstr(...)`, `sym(...)`).
- **Stripped libc**: `inspect_heap` and `eval_batch` automatically locate `main_arena` and `tcache` (and exported ELF symbols like `&__malloc_hook`) without debuginfo. Only supply `main_arena_addr` if heuristic discovery explicitly reports failure.
- **Reserve `exec_raw` as an escape hatch** for GDB/pwndbg commands that have no structured equivalent.

### Binary I/O & Stop Diagnostics
- Inferior PTY defaults to self-healing raw mode (`pty_raw=true`, verified via `inferior_tty_raw`). Never run `stty` in a shell unless you intentionally switched `raw_mode=false`.
- Send binary bytes with `encoding="hex"` / `"base64"` or `debug_scenario` `data_expr` (`p64(...)`, `bytes(...)`); read lossless output from `stdout_b64` / `stdout_hex`.
- On `debug_io` / `debug_scenario(op="expect")` failure, inspect `error.code` (`signal` with `signal`/`abort`, `exited` with `exit_code`, `breakpoint` with `bp_ids`, vs `timeout`) and `paused_reason` before retrying.

### Lifecycle Hygiene
- Always call `debug_stop(session_id=...)` once investigation finishes or before handing off to pure standalone script testing so GDB, PTYs, and managed driver process groups are cleaned up.

## 3. Anti-Patterns (Avoid)

- **No JSON programming**: Do not cram loops, retries, or >10-step branching logic into `debug_scenario`. Move control flow into Python and attach MCP only where runtime visibility is needed.
- **No MCP polling loops**: Do not call MCP tools repeatedly for brute-force, timing retries, or remote TCP I/O.
- **No blind terminal scraping**: Do not parse `exec_raw` output for memory/heap/registers when `inspect_memory(mode="raw")`, `inspect_heap`, `inspect_context`, or `eval_batch` returns structured JSON.
- **No fragile shell sync for attach**: Do not use `(sleep 1 && touch /tmp/go) &` when `driver_cmd` + `release_driver` provides kernel-verified synchronization.
