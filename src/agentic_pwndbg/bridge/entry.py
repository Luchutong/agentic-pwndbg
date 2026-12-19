"""GDB entry script sourced via `-ex "source .../bridge/entry.py"`.

Sets up `sys.path`, applies non-interactive GDB hygiene, disables pwndbg
auto-context spam, and starts the Unix Domain Socket RPC server.
"""

from __future__ import annotations

import os
import sys

import gdb


def _bootstrap() -> None:
    src_root = os.environ.get("AGENTIC_PWNDBG_SRC")
    if not src_root:
        # Derive `.../src` from `.../src/agentic_pwndbg/bridge/entry.py`
        src_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if src_root not in sys.path:
        sys.path.insert(0, src_root)

    # Non-interactive GDB hygiene
    for cmd in (
        "set pagination off",
        "set confirm off",
        "set width 0",
        "set height 0",
        "set style enabled off",
        "set print pretty off",
        "set print elements 64",
        "set print repeats 8",
        "set disassemble-next-line off",
    ):
        try:
            gdb.execute(cmd, to_string=True)
        except Exception:
            pass

    from agentic_pwndbg.bridge import pwndbg_adapter as pwn
    from agentic_pwndbg.bridge.rpc_server import GdbRpcServer

    pwn.disable_pwndbg_noise()

    # pwndbg overrides GDB's default follow-fork-mode to "child", which detaches
    # the parent on fork/vfork/system(). Reset to "parent" as the deterministic baseline;
    # `init_target` can still override this explicitly per session.
    try:
        gdb.execute("set follow-fork-mode parent", to_string=True)
    except Exception:
        pass

    sock_path = os.environ.get("AGENTIC_PWNDBG_SOCK")
    if not sock_path:
        raise RuntimeError("AGENTIC_PWNDBG_SOCK environment variable is not set")

    server = GdbRpcServer(sock_path)
    # Keep a global reference on `gdb` module so GC cannot collect the server instance.
    gdb._agentic_pwndbg_server = server  # type: ignore[attr-defined]
    server.start()


_bootstrap()
