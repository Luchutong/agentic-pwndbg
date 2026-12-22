---
name: agentic-pwndbg
description: >-
  Workflow and CLI guide for debugging Linux binaries with `apwn` (the
  `agentic-pwndbg` CLI + on-demand local GDB/pwndbg daemon) alongside standalone
  Python/pwntools scripts. Use when debugging native ELF/glibc programs,
  inspecting memory/heap/registers, attaching to script-driven targets, or
  deciding between `apwn` CLI exploration and standalone Python scripts.
---

# Agentic Pwndbg Debugging Workflow (`apwn` CLI)

Treat `apwn` as a **runtime microscope (Observation Plane)** and standalone Python (`pwntools` / `subprocess`) as the **deterministic driver & deliverable (Execution Plane)**.

The first `apwn start` automatically spawns a per-user background daemon that holds persistent GDB/pwndbg sessions and isolated raw PTYs; subsequent commands reuse the active session automatically without passing `-s/--session`, and the daemon auto-exits when idle with no active sessions.

## 0. Prerequisite Check

Before running debug commands, verify `apwn` is on `PATH` (`command -v apwn`). If missing (requires Linux / WSL2 + Python-enabled `gdb`):
- Install the CLI directly from GitHub: `uv tool install git+https://github.com/Luchutong/agentic-pwndbg.git` (alternatives: `pipx install git+https://github.com/Luchutong/agentic-pwndbg.git`, or inside a venv via `python3 -m venv ~/.local/share/apwn-venv && ~/.local/share/apwn-venv/bin/pip install git+https://github.com/Luchutong/agentic-pwndbg.git`).
- Run `apwn check-env` to verify `gdb_path` is non-null and `bridge_exists` is `true` (if `pwndbg_gdbinit` is null, `apwn` automatically falls back to plain GDB).

## 1. Choose the Right Mode (3-Phase Split)

| Phase | When to Use | Primary Pattern |
| :--- | :--- | :--- |
| **1. Early Exploration** | Unknown binary behavior, <= 5–8 linear steps, verifying checksec/offsets/mappings/initial heap layout | `apwn start ./bin --until-stdin`, then chain `apwn layout bases && apwn heap summary`, `apwn io`, `apwn mem raw`, `apwn eval` |
| **2. Script-Driven Triage** | >= 8 steps, loops/branches, dynamic leak-then-compute, binary protocol parsing, or diagnosing why a script crashes | Put interaction logic in a Python **driver script** that pauses at a sync gate, attach with `apwn start --driver ... --bp ...`, resume with `apwn run continue --release-stdin 'GO\n'` |
| **3. Standalone Delivery** | Offsets and runtime assumptions are verified; need retries, TCP framing, long runs, or reproducible remote/local delivery | Close debugger (`apwn stop`) and converge into a self-contained Python/pwntools script |

**Escalation trigger (Phase 1 -> Phase 2)**: Once you need loops, branching, retries, multi-stage leak parsing, or >8 steps, stop building long `apwn scenario` JSON and switch to a Python driver script + `apwn start --driver ...`.

## 2. High-Leverage `apwn` CLI Habits

All commands print compact JSON to stdout and exit `0` when `"ok": true` (or `1` on failure), so `&&` chaining and `jq` filtering work natively in Bash.

### Launch, Custom Libc & Environment Isolation
- **Custom libc/loader**: Pass `--libc ./libc-2.27.so --ld ./ld-2.27.so`. `apwn start` auto-stages `libc.so.6` in the session scratch dir and isolates loader env vars (`--env LD_LIBRARY_PATH=...`) from GDB's startup shell.
- **Verify startup compatibility**: Check `glibc_compatibility.compatible` and `applied` are `true`; use `apwn libcs` to find local matching libc/loader pairs.
- **Zero-SIGINT startup**: Pass `--until-stdin` (or `apwn run continue_until_stdin`) to pause cleanly at `read(0)` via syscall entry.

### Combine Observations in One Shell Turn
- Because the daemon tracks the current session automatically, batch read-only checks in a single command to save round-trips:
  ```bash
  apwn layout bases && apwn heap summary && apwn eval '&main_arena' '&tcache'
  ```
- **Skip manual base math**: Pass `module!symbol±offset` directly to `apwn bp`, `apwn mem`, `apwn layout addr_info`, and `apwn eval` (e.g., `libc!_int_malloc+0x120`, `pie!main+0x20`, `libc!main_arena`, `heap!tcache`).
- **Prefer structured/lossless views over `apwn raw`**:
  - `apwn mem raw <addr> <size>` for exact `bytes_hex` / `bytes_b64` / `words_hex`.
  - `apwn ctx` for delta registers + pointer chains (`--full-regs` when needed).
  - `apwn heap summary|tcache|bins|chunks|chunk_at|diff|pointers` and `apwn heap-trace` (stripped libc `main_arena` / `tcache` auto-discovered; pass `--main-arena` only if heuristic lookup reports failure).
  - `apwn eval` for batched C/GDB expressions and helpers (`u64(...)`, `ptr_at(...)`, `cstr(...)`, `sym(...)`).

### Binary I/O & Stop Diagnostics
- Inferior PTY defaults to self-healing raw mode (`inferior_tty_raw: true`). Send binary bytes via `apwn io --hex ...` / `--b64 ...` or `apwn scenario` `data_expr`; inspect lossless output in `stdout_b64` / `stdout_hex`.
- When `apwn io --expect ...` fails (exit `1`), inspect `error.code` (`signal` with `signal`/`abort`, `exited` with `exit_code`, `breakpoint` with `bp_ids`, vs `timeout`) and `paused_reason`.

### Managed Driver Attach & Cleanup
- Use `apwn start --driver python3 --driver drive.py --driver-ready-regex 'READY PID=(?P<pid>\d+)' --bp ...` + `apwn run continue --release-stdin 'GO\n'` for kernel-verified zero-race attach/resume.
- Always run `apwn stop` (or `apwn stop --all`) when finished so GDB, PTYs, and driver process groups exit cleanly (and the idle daemon auto-exits).
- For copy-pasteable CLI & driver templates, read [references/patterns.md](./references/patterns.md).

## 3. Anti-Patterns (Avoid)

- **No JSON programming**: Do not cram loops, retries, or >8-step branching flows into `apwn scenario`. Move control flow into Python and attach `apwn` where runtime visibility is needed.
- **No CLI polling loops**: Do not run `apwn` in a tight loop for brute-force, retries, or remote TCP traffic.
- **No blind `apwn raw` scraping**: Use structured `apwn mem raw`, `apwn heap`, `apwn ctx`, `apwn layout`, and `apwn eval` first.
- **No manual `sleep && touch` attach hacks**: Use `--driver` + `--release-stdin` / `--release-touch` / `--release-signal-pid`.
