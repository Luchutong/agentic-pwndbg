# Agentic Pwndbg Workflow Patterns

Reference templates for the 3-phase debugging workflow described in [SKILL.md](../SKILL.md).

---

## Pattern 1: Managed Python Driver + Zero-Race MCP Attach

Use this pattern whenever reaching the buggy state requires loops, dynamic leak parsing, or complex binary protocol framing.

### 1. Driver script (`drive.py`)

Key rules:
1. Under Ubuntu's default `kernel.yama.ptrace_scope=1`, grant ptrace permission to sibling GDB processes via `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` in `preexec_fn` (note: `pwntools.process` already does this automatically).
2. Complete all setup steps, print a readiness line containing the target PID, flush stdout, and block on `sys.stdin.readline()` until MCP releases it.

```python
import ctypes
import subprocess
import sys

PR_SET_PTRACER = 0x59616D61
PR_SET_PTRACER_ANY = -1


def _allow_ptrace() -> None:
    try:
        ctypes.CDLL(None).prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0)
    except OSError:
        pass


proc = subprocess.Popen(
    ["./ld-2.27.so", "--library-path", ".", "./target"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    preexec_fn=_allow_ptrace,
)

# 1. Run all setup interactions deterministically in Python...
assert proc.stdin and proc.stdout
# proc.stdin.write(...); proc.stdin.flush()

# 2. Signal MCP to attach and arm breakpoints
print(f"READY PID={proc.pid}", flush=True)

# 3. Block until MCP resumes GDB and triggers release_driver
sys.stdin.readline()

# 4. Send the trigger input that hits the GDB breakpoint
proc.stdin.write(b"trigger\n")
proc.stdin.flush()
print(proc.stdout.read(4096).decode("utf-8", errors="replace"), flush=True)
proc.wait()
```

### 2. MCP tool sequence

```python
# Attach, load target/libc metadata, and arm module-relative breakpoints in 1 call
s = debug_start(
    mode="attach",
    target_binary="./target",
    driver_cmd=["python3", "drive.py"],
    driver_ready_regex=r"READY PID=(?P<pid>\d+)",
    breakpoints=[
        {"location": "libc!_int_malloc+0x120"},
        {"location": "libc!__free_hook", "kind": "watch"},
    ],
)
sid = s["session_id"]

# Resume GDB and wake drive.py only after /proc confirms target left tracing-stop
hit = debug_run(
    session_id=sid,
    action="continue",
    release_driver={"stdin": "GO\n"},
)

# Inspect runtime evidence structurally
mem = inspect_memory(session_id=sid, mode="raw", address="libc!__malloc_hook-0x30", size=64)
heap = inspect_heap(session_id=sid, view="summary")
vals = eval_batch(session_id=sid, expressions=["&main_arena", "&tcache", "u64(libc!__free_hook)"])

# Clean up GDB + driver process group
debug_stop(session_id=sid)
```

---

## Pattern 2: Quick Exploration with Custom Stripped Libc

Use this for short (<8 step) verification runs before writing a full driver script.

```python
s = debug_start(
    mode="launch",
    binary="./target",
    libc_path="./libc-2.27.so",   # auto-stages libc.so.6 in session scratch dir
    ld_path="./ld-2.27.so",
    auto_run="until_stdin",       # stops cleanly at first read(0) without SIGINT
)
# Check s["glibc_compatibility"]["compatible"] and s["inferior_tty_raw"] == True
sid = s["session_id"]

# Short binary-safe scenario (use data_expr for packed integers/NUL bytes)
res = debug_scenario(
    session_id=sid,
    steps=[
        {"op": "send", "data_expr": "b'1\\n' + p64(0x41414141) + b'\\x00\\x03\\x04'"},
        {"op": "expect", "text": "Menu>", "timeout_ms": 2000},
        {"op": "inspect_heap", "view": "summary"},
    ],
)
debug_stop(session_id=sid)
```

---

## Pattern 3: Converging to a Standalone Deliverable

Once MCP confirms the runtime facts (offsets, alignment, memory layout, crash cause):
1. Call `debug_stop(session_id=sid)` so no stale debugger holds resources.
2. Remove the `READY PID=...` / `sys.stdin.readline()` attach gate from your Python script (or guard it behind a `--debug` CLI flag).
3. Add robust framing (`recvuntil`/`recvn`), timeouts, and retry loops for remote/production runs.
4. Keep the standalone script as the single source of truth; re-attach MCP via `--debug` only if a new discrepancy appears.
