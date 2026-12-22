# Agent Setup & Configuration Guide

This guide covers installing the `apwn` (`agentic-pwndbg`) CLI + on-demand local daemon and wiring the bundled workflow Skill into Claude Code, Codex CLI, or Antigravity.

> Looking for the legacy MCP (`stdio` / Streamable HTTP) setup? Checkout the [`mcp`](https://github.com/Luchutong/agentic-pwndbg/tree/mcp) branch.

---

## 1. Prerequisites (Ubuntu / WSL2 Linux)

`agentic-pwndbg` runs on Linux (Ubuntu 22.04 / 24.04 / 26.04 native or WSL2).

```bash
# 1. GDB with embedded Python 3 (required)
gdb --version
gdb -nx -batch -ex "python import sys; print(sys.version)"

# 2. One Python package installer: uv >= 0.5 (recommended), pipx, or python3 -m pip
uv --version || pipx --version || python3 -m pip --version

# 3. Optional C compiler (needed only for running the test suite)
gcc --version
```

If `gdb` or `uv` is missing on Ubuntu:

```bash
sudo apt-get update && sudo apt-get install -y gdb python3 build-essential
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### Optional (Recommended): `pwndbg`

`agentic-pwndbg` automatically searches for `pwndbg/gdbinit.py` in this order:
1. Explicit `--pwndbg-path` flag
2. `PWNDBG_PATH` environment variable (directory containing `gdbinit.py`, or direct file path)
3. `source` directives in `$XDG_CONFIG_HOME/gdb/gdbinit` (`~/.config/gdb/gdbinit`) and `~/.gdbinit` pointing to a pwndbg `gdbinit.py`
4. `~/pwndbg/gdbinit.py`, `/usr/share/pwndbg/gdbinit.py`, `/opt/pwndbg/gdbinit.py`, `/usr/local/share/pwndbg/gdbinit.py`

If `pwndbg` is not installed, `apwn` still works via its plain-GDB fallback (`--gdbinit-mode plain_gdb`).

---

## 2. Install `apwn`

### Option A: Global CLI install directly from GitHub (recommended)

Install `apwn` onto your `PATH` so any agent can invoke `apwn` from any working directory without cloning the repository:

```bash
# With uv (recommended)
uv tool install git+https://github.com/Luchutong/agentic-pwndbg.git

# Or with pipx
pipx install git+https://github.com/Luchutong/agentic-pwndbg.git

# Or inside a dedicated Python 3.11+ venv (works on PEP 668 distros such as Ubuntu 24.04+)
python3 -m venv ~/.local/share/apwn-venv
~/.local/share/apwn-venv/bin/pip install git+https://github.com/Luchutong/agentic-pwndbg.git
export PATH="$HOME/.local/share/apwn-venv/bin:$PATH"

apwn check-env
```

### Option B: Editable local checkout (for development / testing)

```bash
git clone https://github.com/Luchutong/agentic-pwndbg.git
cd agentic-pwndbg
uv sync --extra dev
uv run apwn check-env
# Optional: expose editable checkout globally on PATH
# uv tool install --editable "$PWD"
```

Expected `check-env` output (exit code `0`):

```json
{
  "ok": true,
  "version": "0.8.0",
  "python": "3.12.3",
  "gdb_path": "/usr/bin/gdb",
  "gdb_version": "GNU gdb (Ubuntu 15.1-1ubuntu1~24.04.1) 15.1",
  "pwndbg_gdbinit": "/home/<user>/pwndbg/gdbinit.py",
  "bridge_entry": "/abs/path/to/agentic_pwndbg/bridge/entry.py",
  "bridge_exists": true,
  "skill_source": "/abs/path/to/agentic_pwndbg/_bundled_skill/agentic-pwndbg",
  "skill_exists": true
}
```

Pass criteria:
- `gdb_path` is non-null
- `bridge_exists` is `true`
- `skill_exists` is `true`
- `pwndbg_gdbinit` is non-null if you expect pwndbg features (otherwise `apwn` automatically falls back to plain GDB, or set `PWNDBG_PATH=/path/to/pwndbg`)

---

## 3. Install the Agent Workflow Skill

This repository bundles an agent-neutral workflow skill at [`skills/agentic-pwndbg/`](skills/agentic-pwndbg/SKILL.md) (with templates in [`references/patterns.md`](skills/agentic-pwndbg/references/patterns.md)), and also packages it inside the installed wheel so `apwn install-skill` works without a git checkout.

### Recommended: install via `apwn install-skill`

```bash
# Claude Code (~/.claude/skills/agentic-pwndbg)
apwn install-skill --target claude

# Codex CLI (~/.codex/skills/agentic-pwndbg)
apwn install-skill --target codex

# Antigravity (~/.gemini/antigravity/skills/agentic-pwndbg)
apwn install-skill --target antigravity

# Or install to all three (pass --force to update an existing copy)
apwn install-skill --target all

# Or install into a custom project/workspace skills directory
apwn install-skill --dest ./.claude/skills
```

### Alternative: manual copy from a cloned checkout

```bash
mkdir -p ~/.claude/skills
cp -r /abs/path/to/agentic-pwndbg/skills/agentic-pwndbg ~/.claude/skills/
```

### Prompt template for another AI agent

If you hand this repository URL to another coding agent, a single instruction is enough:

> Install `agentic-pwndbg` from `https://github.com/Luchutong/agentic-pwndbg.git` using `uv tool install` (or `pipx`/`pip`), verify the environment with `apwn check-env`, and install the workflow skill for this agent via `apwn install-skill --target <claude|codex|antigravity>`.

---

## 4. End-to-End Smoke Verification

No server startup is needed—`apwn start` spawns the on-demand background daemon automatically and cleans it up when idle:

```bash
# 1. Start a live session and stop at main
apwn start /bin/true --auto-run start

# 2. Inspect bases and registers on the implicit active session
apwn layout bases && apwn ctx

# 3. Stop session and inspect daemon status
apwn stop && apwn daemon status

# 4. Optional: stop the idle daemon immediately
apwn daemon stop
```

---

## 5. Environment Variables Reference

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AGENTIC_PWNDBG_SOCK_DIR` | `$XDG_RUNTIME_DIR/agentic-pwndbg` or `/tmp/agentic-pwndbg-$UID` | Directory for `daemon.sock`, `daemon.pid`, `daemon.lock`, and `daemon.log` |
| `AGENTIC_PWNDBG_IDLE_TIMEOUT` | `120` | Seconds an idle daemon with 0 active sessions stays alive before auto-exiting (`0` disables idle exit) |
| `PWNDBG_PATH` | auto-discovered (`~/pwndbg`, `/usr/share/pwndbg`, `/opt/pwndbg`) | Directory or `gdbinit.py` path for pwndbg |
| `AGENTIC_PWNDBG_CACHE_DIR` | `$XDG_CACHE_HOME/agentic-pwndbg/gadgets` or `~/.cache/agentic-pwndbg/gadgets` | Disk cache directory for indexed ELF metadata |
| `AGENTIC_PWNDBG_SCAN_WORKERS` | auto (CPU count) | Worker process count for large ELF scans; set `1` to disable forked workers |
| `AGENTIC_PWNDBG_DEBUG` | unset | Set `1` to include full Python tracebacks in bridge error payloads |

---

## 6. Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| `gdb_path: null` in `apwn check-env` | Install GDB (`sudo apt-get install -y gdb`) or pass `--gdb /path/to/gdb`. |
| `pwndbg_gdbinit: null` | Install pwndbg to `~/pwndbg`, set `PWNDBG_PATH=/path/to/pwndbg`, or pass `--gdbinit-mode plain_gdb`. |
| `ptrace: Operation not permitted` when attaching | On Linux hosts, check `/proc/sys/kernel/yama/ptrace_scope` or call `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` in the driver; inside Docker, run with `--cap-add=SYS_PTRACE --security-opt seccomp=unconfined`. |
| Daemon behaves unexpectedly after code upgrade | Run `apwn daemon stop`; the next `apwn start` automatically spawns a fresh daemon on the updated code. |
| Custom `--libc` warns `libc_override_applied: false` or `compatible: false` | No compatible `ld-linux` loader matched that glibc version. Run `apwn libcs` or pass `--ld` explicitly. |
| `fork`/`vfork`/`system()` detaches parent | `apwn start` defaults to `--follow-fork parent`. Pass `--follow-fork child` only when debugging the child process. |
