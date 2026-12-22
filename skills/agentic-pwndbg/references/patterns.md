# Agentic Pwndbg CLI Workflow Patterns

Copy-pasteable recipes for the 3-phase workflow in [SKILL.md](../SKILL.md).

---

## Pattern 1: Early Exploration (`apwn` CLI + Chained Inspection)

First `apwn start` auto-launches the background daemon and sets the current active session so later commands omit `-s`:

```bash
# 1. Launch with custom stripped libc + loader and stop cleanly at first read(0)
apwn start ./chal \
  --libc ./libc-2.27.so \
  --ld ./ld-2.27.so \
  --until-stdin

# 2. Send binary payload (raw PTY enabled by default) and inspect state in one shell turn
apwn io --hex 310a000304 --expect "Menu>" \
  && apwn layout bases \
  && apwn heap summary \
  && apwn eval '&main_arena' '&tcache' 'u64(libc!__free_hook)'

# 3. Lossless raw memory read + module-relative breakpoint
apwn mem raw libc!__malloc_hook-0x30 64
apwn bp add libc!_int_malloc+0x120
apwn bp add --kind watch libc!__free_hook

# 4. Close session (daemon auto-exits once idle with 0 sessions)
apwn stop
```

---

## Pattern 2: Managed Python Driver + Zero-Race Attach

Move complex setup, loops, and dynamic leak parsing into a Python script (`drive.py`), and attach `apwn` only at the target state.

### 1. Driver script (`drive.py`)

Under Ubuntu's default `kernel.yama.ptrace_scope=1`, grant sibling ptrace access via `PR_SET_PTRACER_ANY` (`pwntools.process` does this automatically):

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
    ["./ld-2.27.so", "--library-path", ".", "./chal"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    preexec_fn=_allow_ptrace,
)

# 1. Run deterministic setup interactions in Python...
assert proc.stdin and proc.stdout
# proc.stdin.write(...); proc.stdin.flush()

# 2. Signal apwn to attach and arm breakpoints
print(f"READY PID={proc.pid}", flush=True)

# 3. Wait until apwn confirms GDB resumed the inferior
sys.stdin.readline()

# 4. Trigger the action of interest
proc.stdin.write(b"trigger\n")
proc.stdin.flush()
print(proc.stdout.read(4096).decode("utf-8", errors="replace"), flush=True)
proc.wait()
```

### 2. Attach, release, and inspect via `apwn`

```bash
# Attach, load symbols, and arm breakpoints in 1 command
apwn start \
  --target-binary ./chal \
  --driver python3 --driver drive.py \
  --driver-ready-regex 'READY PID=(?P<pid>\d+)' \
  --bp libc!_int_malloc+0x120 \
  --bp watch:libc!__free_hook

# Resume GDB and wake drive.py only after /proc confirms target left tracing-stop
apwn run continue --release-stdin $'GO\n'

# Inspect runtime evidence
apwn ctx && apwn heap bins && apwn mem raw libc!__malloc_hook-0x30 64

# Clean up GDB + driver process group
apwn stop
```

---

## Pattern 3: Quick `apwn` Command Reference

| Task | Command |
| :--- | :--- |
| Check GDB/pwndbg/bridge env | `apwn check-env` |
| Discover local libc/loader pairs | `apwn libcs` |
| Start & stop at stdin | `apwn start ./bin --until-stdin` |
| Start with inferior args | `apwn start ./bin --until-stdin -- --loop arg2` |
| List active sessions | `apwn sessions` |
| Add breakpoint / watchpoint | `apwn bp add pie!main+0x20` / `apwn bp add --kind watch libc!__free_hook` |
| Continue to location / output | `apwn run continue --until libc!malloc` / `--until-output "OK"` |
| Binary I/O + expect | `apwn io --hex 000304 --expect "Menu>"` |
| Lossless memory / disasm / search | `apwn mem raw libc!main_arena 128` / `apwn mem search --pattern "/bin/sh"` |
| Heap summary / bins / diff | `apwn heap summary` / `apwn heap chunks --save-snapshot s1` / `apwn heap diff --diff-from s1` |
| Heap allocation timeline | `apwn heap-trace --max-events 30 --until-idle-ms 200` |
| Batch expression evaluation | `apwn eval '&main_arena' '&tcache' 'u64($rsp)'` |
| Short JSON scenario | `apwn scenario --steps-json '[{"op":"send","data":"1\n"},{"op":"expect","text":"OK"}]'` |
| Static or live gadget query | `apwn gadgets --path ./bin --preset pop_rdi` / `apwn gadgets --module libc --preset pop_rdi` |
| Restart / stop / daemon control | `apwn restart` / `apwn stop` / `apwn daemon status` / `apwn daemon stop` |

---

## Pattern 4: Converging to a Standalone Script

1. Run `apwn stop` once offsets, alignment, and crash causes are confirmed.
2. Remove the `READY PID=...` / `sys.stdin.readline()` gate from your Python script (or keep it behind `--debug`).
3. Add robust TCP framing (`recvuntil`/`recvn`), timeouts, and retry loops for final local/remote execution.
