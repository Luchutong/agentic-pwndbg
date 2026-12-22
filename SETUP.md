# Agent Setup & Configuration Guide

This guide is written so an AI agent (or developer) can install, verify, and wire `agentic-pwndbg` into a local MCP client with minimal back-and-forth.

---

## 1. Prerequisites (Ubuntu / WSL2 Linux)

`agentic-pwndbg` runs on Linux (Ubuntu 22.04 / 24.04 native or WSL2). If your MCP client runs on **Windows** (or macOS / a remote machine), install and run `agentic-pwndbg` inside **WSL2 / Linux** with `--transport streamable-http` and point the client at `http://127.0.0.1:8765/mcp` (see Section 3B).

### Verify system tools

```bash
# 1. GDB with embedded Python 3 (required)
gdb --version
gdb -nx -batch -ex "python import sys; print(sys.version)"

# 2. uv >= 0.5 (required)
uv --version

# 3. Optional C compiler (only needed if running the test suite fixtures)
gcc --version
```

If `gdb` or `uv` is missing on Ubuntu:

```bash
sudo apt-get update && sudo apt-get install -y gdb python3 build-essential
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### Optional (Recommended): `pwndbg`

`agentic-pwndbg` automatically searches for `pwndbg/gdbinit.py` in this order:
1. `PWNDBG_PATH` environment variable (directory containing `gdbinit.py`, or direct file path)
2. `~/pwndbg/gdbinit.py`
3. `/usr/share/pwndbg/gdbinit.py`
4. `/opt/pwndbg/gdbinit.py`

If `pwndbg` is not installed, `agentic-pwndbg` still works via its plain-GDB fallback (`gdbinit_mode="plain_gdb"`).

---

## 2. Clone, Install, and Verify

```bash
git clone https://github.com/Luchutong/agentic-pwndbg.git
cd agentic-pwndbg

# Install runtime dependencies into .venv
uv sync
# (Or include pytest/ruff for local test verification: uv sync --extra dev)

# Built-in environment check
uv run agentic-pwndbg --check-env
```

Expected `--check-env` output (exit code `0`):

```json
{
  "version": "0.7.2",
  "python": "3.12.3",
  "gdb_path": "/usr/bin/gdb",
  "gdb_version": "GNU gdb (Ubuntu 15.1-1ubuntu1~24.04.1) 15.1",
  "pwndbg_gdbinit": "/home/<user>/pwndbg/gdbinit.py",
  "bridge_entry": "/abs/path/to/agentic-pwndbg/src/agentic_pwndbg/bridge/entry.py",
  "bridge_exists": true
}
```

Pass criteria:
- `gdb_path` is non-null
- `bridge_exists` is `true`
- `pwndbg_gdbinit` is non-null if you expect pwndbg features (otherwise set `PWNDBG_PATH=/path/to/pwndbg`)

---

## 3. Configure Your MCP Client

Replace `/abs/path/to/agentic-pwndbg` with the actual cloned directory (`pwd`).

### Option A: `stdio` Transport (Client & GDB on the Same Linux / WSL2 Host)

#### Claude Code
```bash
claude mcp add --transport stdio agentic-pwndbg -- \
  uv --directory /abs/path/to/agentic-pwndbg run agentic-pwndbg --transport stdio
```

If `pwndbg` is in a custom location, pass `-e PWNDBG_PATH=/path/to/pwndbg`:
```bash
claude mcp add --transport stdio -e PWNDBG_PATH=/path/to/pwndbg agentic-pwndbg -- \
  uv --directory /abs/path/to/agentic-pwndbg run agentic-pwndbg --transport stdio
```

#### Codex CLI (`~/.codex/config.toml`)
```toml
[mcp_servers.agentic-pwndbg]
command = "uv"
args = ["--directory", "/abs/path/to/agentic-pwndbg", "run", "agentic-pwndbg", "--transport", "stdio"]

[mcp_servers.agentic-pwndbg.env]
# Optional: only needed if pwndbg is not in ~/pwndbg, /usr/share/pwndbg, or /opt/pwndbg
# PWNDBG_PATH = "/path/to/pwndbg"
```

#### Cursor / Generic `mcpServers` JSON
```json
{
  "mcpServers": {
    "agentic-pwndbg": {
      "command": "uv",
      "args": [
        "--directory",
        "/abs/path/to/agentic-pwndbg",
        "run",
        "agentic-pwndbg",
        "--transport",
        "stdio"
      ]
    }
  }
}
```

---

### Option B: Streamable HTTP Transport (Windows Host -> WSL2, Remote, Docker, or Multi-Client)

#### Step 1: Start the HTTP Server on Linux / WSL2

Foreground (for testing):
```bash
cd /abs/path/to/agentic-pwndbg
uv run agentic-pwndbg \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8765 \
  --path /mcp
```

Background daemon (survives shell exit; bind `0.0.0.0` if accessing from Windows/LAN, and optionally add `--auth-token`):
```bash
cd /abs/path/to/agentic-pwndbg
mkdir -p /tmp/agentic-pwndbg
setsid nohup .venv/bin/agentic-pwndbg \
  --transport streamable-http \
  --host 0.0.0.0 \
  --port 8765 \
  --path /mcp \
  > /tmp/agentic-pwndbg/server.log 2>&1 < /dev/null &
echo $! > /tmp/agentic-pwndbg/server.pid
```

Optional `systemd --user` service (`~/.config/systemd/user/agentic-pwndbg.service`):
```ini
[Unit]
Description=agentic-pwndbg MCP Streamable HTTP server
After=network.target

[Service]
Type=simple
WorkingDirectory=/abs/path/to/agentic-pwndbg
ExecStart=/abs/path/to/agentic-pwndbg/.venv/bin/agentic-pwndbg --transport streamable-http --host 127.0.0.1 --port 8765 --path /mcp
Restart=on-failure
RestartSec=2
# Environment=PWNDBG_PATH=/path/to/pwndbg
# Environment=AGENTIC_PWNDBG_TOKEN=replace-with-secret

[Install]
WantedBy=default.target
```
Enable with:
```bash
systemctl --user daemon-reload
systemctl --user enable --now agentic-pwndbg.service
```

#### Step 2: Point Your MCP Client at the Endpoint

- **Claude Code**:
  ```bash
  claude mcp add --transport http agentic-pwndbg http://127.0.0.1:8765/mcp
  # With auth token:
  # claude mcp add --transport http --header "Authorization: Bearer <token>" agentic-pwndbg http://127.0.0.1:8765/mcp
  ```
- **Codex CLI (`~/.codex/config.toml`)**:
  ```toml
  [mcp_servers.agentic-pwndbg]
  url = "http://127.0.0.1:8765/mcp"
  # bearer_token_env_var = "AGENTIC_PWNDBG_TOKEN"
  ```
- **Generic HTTP MCP JSON (Cursor / T3 Code / other clients)**:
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

---

## 4. End-to-End Smoke Verification

### Verify a running Streamable HTTP server

```bash
cd /abs/path/to/agentic-pwndbg
uv run python - <<'PY'
import asyncio, json
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

async def main():
    async with streamable_http_client("http://127.0.0.1:8765/mcp") as (r, w):
        async with ClientSession(r, w) as s:
            init = await s.initialize()
            tools = await s.list_tools()
            print(f"Server: {init.server_info.name} {init.server_info.version}")
            print(f"Tools ({len(tools.tools)}):", sorted(t.name for t in tools.tools))
            res = await s.call_tool("list_available_libcs", {})
            payload = res.structured_content or json.loads(res.content[0].text)
            print("list_available_libcs ok:", payload.get("ok"), "count:", len(payload.get("libcs", [])))

asyncio.run(main())
PY
```

### Verify via `stdio` (without starting an HTTP server)

```bash
cd /abs/path/to/agentic-pwndbg
uv run python - <<'PY'
import asyncio, sys
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

async def main():
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentic_pwndbg.cli", "--transport", "stdio"],
    )
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            init = await s.initialize()
            tools = await s.list_tools()
            print(f"Server: {init.server_info.name} {init.server_info.version}, tools={len(tools.tools)}")
            assert len(tools.tools) == 18

asyncio.run(main())
PY
```

---

## 5. Install the Agent Workflow Skill (Optional, Recommended)

This repository bundles an agent-neutral workflow skill at [`skills/agentic-pwndbg/`](skills/agentic-pwndbg/SKILL.md) (with templates in [`references/patterns.md`](skills/agentic-pwndbg/references/patterns.md)) following the standard `skills/<name>/SKILL.md` layout. It teaches AI agents when to use MCP directly, when to drive complex interactions via Python + `debug_start(mode="attach", driver_cmd=...)`, and when to converge to a standalone script.

Copy (or symlink) `skills/agentic-pwndbg` into your agent's skill directory:

```bash
# Claude Code
mkdir -p ~/.claude/skills
cp -r /abs/path/to/agentic-pwndbg/skills/agentic-pwndbg ~/.claude/skills/

# Codex CLI
mkdir -p ~/.codex/skills
cp -r /abs/path/to/agentic-pwndbg/skills/agentic-pwndbg ~/.codex/skills/

# Antigravity (global)
mkdir -p ~/.gemini/config/skills
cp -r /abs/path/to/agentic-pwndbg/skills/agentic-pwndbg ~/.gemini/config/skills/
```

---

## 6. Environment Variables Reference

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PWNDBG_PATH` | auto-discovered (`~/pwndbg`, `/usr/share/pwndbg`, `/opt/pwndbg`) | Directory or `gdbinit.py` path for pwndbg |
| `AGENTIC_PWNDBG_TOKEN` | unset (no auth) | Optional Bearer token required for Streamable HTTP requests (same as `--auth-token`) |
| `AGENTIC_PWNDBG_CACHE_DIR` | `$XDG_CACHE_HOME/agentic-pwndbg/gadgets` or `~/.cache/agentic-pwndbg/gadgets` | Disk cache directory for indexed ELF metadata |
| `AGENTIC_PWNDBG_SCAN_WORKERS` | auto (CPU count) | Worker process count for large ELF scans; set `1` to disable forked workers |
| `AGENTIC_PWNDBG_DEBUG` | unset | Set to `1` to include full Python tracebacks in bridge error payloads |

---

## 7. Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| `gdb_path: null` in `--check-env` | Install GDB (`sudo apt-get install -y gdb`) or pass `--gdb /path/to/gdb`. |
| `pwndbg_gdbinit: null` | Install pwndbg to `~/pwndbg`, set `PWNDBG_PATH=/path/to/pwndbg`, or call `debug_start(..., gdbinit_mode="plain_gdb")`. |
| `ptrace: Operation not permitted` when attaching | On Linux hosts, check `/proc/sys/kernel/yama/ptrace_scope`; inside Docker, run with `--cap-add=SYS_PTRACE --security-opt seccomp=unconfined`. |
| MCP client shows fewer than 18 tools after upgrading | Restart the Streamable HTTP server (or restart `stdio` client) and refresh/reconnect the MCP client so cached `tools/list` updates. |
| Custom `libc_path` warns `libc_override_applied: false` | No matching `ld-linux` loader was found for that glibc version. Run `list_available_libcs` or pass `ld_path` explicitly to `debug_start`. |
| `fork`/`vfork`/`system()` detaches parent | `debug_start` defaults to `follow_fork_mode="parent"` (since v0.3.4). Only pass `follow_fork_mode="child"` if you specifically want to debug the child process. |
