# agentic-pwndbg

Agent-first **GDB + pwndbg** CLI (`apwn`) + on-demand local daemon + workflow Skill for Linux / WSL2, powered by an in-process Python bridge and an isolated raw PTY.

> **Looking for the legacy MCP server?** The full 18-tool MCP (`stdio` + Streamable HTTP) implementation is preserved on the [`mcp`](https://github.com/Luchutong/agentic-pwndbg/tree/mcp) branch.
> **Setting up for an AI agent?** Follow [SETUP.md](SETUP.md) for installation, smoke checks, and wiring [`skills/agentic-pwndbg/SKILL.md`](skills/agentic-pwndbg/SKILL.md) into Claude Code, Codex CLI, or Antigravity.

## Why Skill + CLI + On-Demand Daemon?

- **Zero idle token tax**: No persistent MCP tool-schema overhead—agents load [`SKILL.md`](skills/agentic-pwndbg/SKILL.md) on demand only when debugging native binaries.
- **Persistent GDB without manual servers**: The first `apwn start` auto-spawns a private per-user Unix-socket daemon holding live GDB sessions and raw PTYs; subsequent commands automatically target the active session and the daemon auto-exits once idle with no active sessions.
- **Native Shell composability**: Every command prints compact structured JSON and exits `0`/`1` matching `"ok"`, so agents can chain `apwn bp ... && apwn run ... && apwn heap summary | jq ...` in one turn.
- **Minimal runtime footprint**: Pure Python stdlib + `capstone` (no `mcp`, `uvicorn`, or `pydantic` overhead).

## Quick Setup

```bash
# Install the `apwn` CLI (requires Linux / WSL2 + Python-enabled gdb)
uv tool install git+https://github.com/Luchutong/agentic-pwndbg.git
# Alternatives without uv:
# pipx install git+https://github.com/Luchutong/agentic-pwndbg.git
# python3 -m venv ~/.local/share/apwn-venv && ~/.local/share/apwn-venv/bin/pip install git+https://github.com/Luchutong/agentic-pwndbg.git

# Verify GDB/pwndbg/bridge environment
apwn check-env

# Install the bundled workflow Skill (choose: claude, codex, antigravity, or all)
apwn install-skill --target claude
```

Confirm `check-env` exits `0` with non-null `gdb_path` and `"bridge_exists": true`.

> **Ask another coding agent to install it for you**: pass this repository URL and ask it to run `uv tool install git+https://github.com/Luchutong/agentic-pwndbg.git` (or `pipx`/`pip`), run `apwn check-env`, and install the skill via `apwn install-skill --target <claude|codex|antigravity|all>`.

---

## Architecture

`agentic-pwndbg` splits debugger control into three clean layers:

1. **Agent Skill (`skills/agentic-pwndbg/`)**:
   - Progressive-disclosure workflow guide (`SKILL.md` + `references/patterns.md`) encoding the Observation-Plane vs Execution-Plane boundary (direct `apwn` exploration -> Python driver + zero-race attach -> standalone script delivery).
2. **CLI & On-Demand Local Daemon (`src/agentic_pwndbg/cli.py`, `src/agentic_pwndbg/server/`)**:
   - `daemon.py`: Lock-protected (`flock`) auto-spawning Unix-socket NDJSON daemon (`SO_PEERCRED` same-UID check, idle auto-shutdown, implicit current-session tracking).
   - `manager.py`, `launch_spec.py` (custom `libc_path` auto-staging & loader compatibility), `attach_sync.py` (managed `driver_cmd` + `/proc`-verified `release_driver`), `inferior_io.py` (self-healing raw PTY), `io_interact.py` (structured `signal`/`exited`/`breakpoint`/`timeout` stop errors), `scenario.py`, `budget.py`, `elf_inspect.py`, `gadgets/`.
3. **In-Process GDB/pwndbg Bridge (`src/agentic_pwndbg/bridge/`)**:
   - Pure Python stdlib + `gdb` + optional `pwndbg` over Unix-socket NDJSON (`rpc_server.py`).
   - `addr.py` (`module!symbol±offset`), `handlers_{exec,heap,inspect}.py` (inferior loader-env isolation from `/bin/sh`), `pwn_{heap,symbols}.py`, `heap_nosym.py` (stripped glibc 2.23–2.43+ `main_arena` & `tcache` discovery), and `delta.py` (register diffs).

---

## Core Workflows

### 1. Early Exploration (Auto-Spawned Daemon + Chained Inspection)

```bash
# Auto-spawns daemon, auto-stages libc.so.6 for libc-2.27.so, stops at read(0) with zero SIGINT
apwn start ./chal --libc ./libc-2.27.so --ld ./ld-2.27.so --until-stdin

# Chain binary I/O + structured layout/heap/symbol inspection in one shell command
apwn io --hex 310a000304 --expect "Menu>" \
  && apwn layout bases \
  && apwn heap summary \
  && apwn eval '&main_arena' '&tcache'

# Lossless raw memory and module-relative breakpoints (no manual base arithmetic)
apwn mem raw libc!__malloc_hook-0x30 64
apwn bp add libc!_int_malloc+0x120
apwn bp add --kind watch libc!__free_hook

apwn stop
```

### 2. Managed Python Driver + Zero-Race Attach

```bash
# Launch external driver, wait for READY PID=..., attach GDB, and arm breakpoints in 1 command
apwn start \
  --target-binary ./chal \
  --driver python3 --driver drive.py \
  --driver-ready-regex 'READY PID=(?P<pid>\d+)' \
  --bp libc!_int_malloc+0x120

# Resume GDB and wake driver only after /proc confirms the inferior left tracing-stop
apwn run continue --release-stdin $'GO\n'

apwn ctx && apwn heap bins
apwn stop
```

---

## CLI Commands (`apwn` / `agentic-pwndbg`)

| Group | Command | Summary |
| :--- | :--- | :--- |
| **Session** | `apwn start [BIN]` | Launch (auto libc/loader staging, `--until-stdin`, `--pty-raw`, `--env` isolation) or attach (`--pid`, `--pid-file`, `--process-name`, `--driver`) with startup `--bp` |
| | `apwn restart` | Restart target preserving libc/ld/debuginfo/env/`main_arena`/PTY mode |
| | `apwn stop [--all]` | Close active/specified session (or all) + managed driver process group |
| | `apwn sessions` | List active sessions and current default session ID |
| **Execution** | `apwn run [ACTION]` | `run`/`continue`/`continue_until_stdin`/`step_*`/`finish`, `--until`, `--until-output`, `--release-stdin` / `--release-driver` |
| | `apwn io` | Binary-safe raw PTY I/O (`--data`/`--hex`/`--b64`), `--expect*`, `--auto-continue`, `--raw`/`--cooked` |
| | `apwn bp` | Batch `list`/`add`/`remove`/`toggle` breakpoints, hardware watchpoints, catchpoints |
| | `apwn trace` / `apwn heap-trace` | Collect breakpoint hits or `malloc`/`calloc`/`realloc`/`free` timelines |
| | `apwn scenario` / `apwn checkpoint` | Short server-side batching or GDB checkpoints |
| **Inspection** | `apwn ctx` | Delta/full registers + pointer chains, disasm, source, backtrace, optional stack |
| | `apwn mem` | `telescope`, `hexdump`, `raw` (lossless), `disasm`, `search` |
| | `apwn layout` | `bases`, `vmmap`, `addr_info`, `got_plt`, `libc` |
| | `apwn heap` | GLibc 2.23–2.43+ `summary`, `tcache`, `bins`, `chunks`, `chunk_at`, `diff`, `pointers` |
| | `apwn eval` / `apwn raw` | Batched C/GDB expressions + memory helpers (`u64`/`ptr_at`/`cstr`/`sym`) or raw GDB/Python escape hatch |
| **Utilities** | `apwn libcs` / `apwn gadgets` | Local libc/loader discovery and Capstone ELF gadget queries (static or live-verified) |
| | `apwn daemon` / `apwn check-env` / `apwn install-skill` | Inspect/stop daemon, verify GDB/pwndbg/bridge, or install bundled agent skill |

---

## Development & Testing

```bash
# Lint
uv run ruff check src tests

# Run full unit + real GDB/pwndbg + CLI/Daemon E2E suite
uv run pytest -q
```

## License

MIT
