"""Real Ubuntu GDB + pwndbg integration tests against compiled C fixtures."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from agentic_pwndbg import protocol
from agentic_pwndbg.server.manager import SessionManager
from agentic_pwndbg.server.session import discover_pwndbg_gdbinit

HAS_PWNDBG = discover_pwndbg_gdbinit() is not None

FIXTURES_DIR = Path(__file__).parent / "fixtures"
BIN_DIR = FIXTURES_DIR / "bin"


@pytest.fixture(scope="module", autouse=True)
def build_fixtures() -> None:
    subprocess.run(["make", "-C", str(FIXTURES_DIR), "all"], check=True)


@pytest.fixture()
def manager() -> SessionManager:
    mgr = SessionManager()
    try:
        yield mgr
    finally:
        mgr.close_all()


def test_basic_pwndbg_session_delta_eval_trace_checkpoint(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_basic")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    assert started["pwndbg_loaded"] is HAS_PWNDBG
    sid = started["session_id"]
    session = manager.get_session(sid)

    # Set breakpoint on compute_sum
    bps = session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "compute_sum"}]},
    )
    assert bps["ok"] is True
    assert len(bps["added"]) == 1

    # First stop: full registers + stdout delta ("START_BASIC")
    stop1 = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "standard"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert stop1["ok"] is True
    assert stop1["alive"] is True
    assert stop1["stop_reason"] == "breakpoint"
    assert stop1["registers"]["mode"] == "full"
    assert "START_BASIC" in stop1.get("inferior_stdout_delta", "")
    assert len(stop1["disasm"]) >= 1
    assert len(stop1["backtrace"]) >= 2

    # Save checkpoint at first compute_sum entry
    cp = session.call(protocol.METHOD_CHECKPOINT, {"action": "save"})
    assert cp["ok"] is True
    cp_id = cp["checkpoint_id"]
    assert cp_id is not None

    # Step over -> second stop must return delta registers
    stop2 = session.call(
        protocol.METHOD_RUN,
        {"action": "step_over", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert stop2["ok"] is True
    assert stop2["registers"]["mode"] == "delta"
    assert len(stop2["registers"]["changed_regs"]) >= 1

    # Batch evaluate variables, struct fields, arrays, and strings
    ev = session.call(
        protocol.METHOD_EVAL_BATCH,
        {
            "expressions": [
                "n",
                "packet_head->id",
                "packet_head->name",
                "packet_head->values",
                "packet_head->next->name",
            ],
            "max_depth": 2,
            "max_elements": 8,
        },
    )
    assert ev["ok"] is True
    assert ev["results"]["n"]["value"] == 1
    assert ev["results"]["packet_head->id"]["value"] == 1
    assert ev["results"]["packet_head->name"]["value"] == "head"
    assert ev["results"]["packet_head->values"]["value"] == [1, 2, 3, 4, 5, 6, 7, 8]
    assert ev["results"]["packet_head->next->name"]["value"] == "tail"

    # Restore checkpoint back to first compute_sum entry
    restored = session.call(
        protocol.METHOD_CHECKPOINT,
        {"action": "restore", "checkpoint_id": cp_id},
    )
    assert restored["ok"] is True
    assert restored["snapshot"]["pc"] == stop1["pc"]

    # Remove normal breakpoint and trace 6 consecutive calls to compute_sum in 1 RPC
    session.call(protocol.METHOD_BREAKPOINTS, {"action": "remove"})
    traced = session.call(
        protocol.METHOD_TRACE,
        {
            "locations": ["compute_sum"],
            "collect": ["n"],
            "max_hits": 6,
            "start_action": "continue",
        },
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert traced["ok"] is True
    assert traced["hit_count"] == 6
    assert traced["stopped_reason"] == "max_hits_reached"
    seen_n = [h["values"]["n"] for h in traced["hits"]]
    assert seen_n == [2, 3, 4, 5, 6, 7]

    # Raw escape hatch works and strips ANSI
    raw = session.call(protocol.METHOD_EXEC_RAW, {"command": "info registers rip"})
    assert raw["ok"] is True
    assert "\x1b[" not in raw["output"]


def test_heap_memory_and_layout_with_pwndbg(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_heap")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    assert started["pwndbg_loaded"] is HAS_PWNDBG
    session = manager.get_session(started["session_id"])

    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "heap_inspect_point"}]},
    )
    stop = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "pwn"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert stop["ok"] is True
    assert stop["stop_reason"] == "breakpoint"
    assert "stack" in stop and len(stop["stack"]) >= 4

    # Layout: bases, vmmap, addr_info
    bases_res = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "bases"})
    assert bases_res["ok"] is True
    bases = bases_res["bases"]
    assert "pie" in bases
    assert "heap" in bases
    assert "stack" in bases
    assert "libc" in bases

    vmmap_heap = session.call(
        protocol.METHOD_INSPECT_LAYOUT,
        {"view": "vmmap", "filter": "heap"},
    )
    assert vmmap_heap["ok"] is True
    assert vmmap_heap["returned"] >= 1

    addr_info = session.call(
        protocol.METHOD_INSPECT_LAYOUT,
        {"view": "addr_info", "addresses": ["pie+0x0", "$rsp", "heap+0x10"]},
    )
    assert addr_info["ok"] is True
    assert len(addr_info["results"]) == 3
    assert all("error" not in r for r in addr_info["results"])

    # Heap summary -> should detect initialized glibc heap with non-empty tcache & unsortedbin
    summary = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "summary"})
    assert summary["ok"] is True
    assert summary["initialized"] is True
    assert summary["non_empty_bins"]["tcache"] >= 1
    assert summary["non_empty_bins"]["unsortedbin"] >= 1

    # Heap bins detail
    bins = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "bins", "bin_types": ["tcache", "unsortedbin"]},
    )
    assert bins["ok"] is True
    assert len(bins["bins"]["tcache"]) >= 1
    assert len(bins["bins"]["unsortedbin"]) >= 1

    # Heap chunks walk
    chunks = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "chunks", "limit": 16})
    assert chunks["ok"] is True
    assert chunks["returned"] >= 4

    # Inspect single chunk_at from chunk list
    first_chunk_addr = chunks["chunks"][0]["addr"]
    chunk_at = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "chunk_at", "address": first_chunk_addr},
    )
    assert chunk_at["ok"] is True
    assert chunk_at["chunk"]["addr"] == first_chunk_addr

    # Memory search for marker on heap (string + 0x-prefixed hex preserving zeroes) & telescope around $rsp
    search_res = session.call(
        protocol.METHOD_INSPECT_MEMORY,
        {"mode": "search", "pattern": "CHUNK_B_MARKER", "pattern_type": "string", "mapping": "heap"},
    )
    assert search_res["ok"] is True
    assert search_res["returned"] >= 1

    # Hex search containing leading 0x and 00 bytes ("CHUNK_B_MARKER\0")
    hex_pat = "0x" + b"CHUNK_B_MARKER\x00".hex()
    search_hex = session.call(
        protocol.METHOD_INSPECT_MEMORY,
        {"mode": "search", "pattern": hex_pat, "pattern_type": "hex", "mapping": "heap"},
    )
    assert search_hex["ok"] is True
    assert search_hex["returned"] >= 1

    # Verify private 0700 scratch directory permissions
    assert (session.scratch_dir.stat().st_mode & 0o777) == 0o700

    # Verify out-of-range stack frame returns a clean error instead of silently using oldest frame
    bad_frame = session.call(protocol.METHOD_EVAL_BATCH, {"expressions": ["a"], "frame": 99})
    assert bad_frame["ok"] is False

    tele = session.call(
        protocol.METHOD_INSPECT_MEMORY,
        {"mode": "telescope", "address": "$rsp", "count": 6},
    )
    assert tele["ok"] is True
    assert len(tele["rows"]) == 6


def test_interactive_io_timeout_hint_and_hex_payload(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_interactive")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    session = manager.get_session(started["session_id"])

    # Run without stdin -> should hit timeout, interrupt via SIGINT, and detect stdin wait
    timed = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=1200,
        interrupt_on_timeout=True,
    )
    assert timed["ok"] is True
    assert timed["timed_out"] is True
    assert timed["alive"] is True
    assert "READY" in timed.get("inferior_stdout_delta", "")
    assert timed.get("hint") == "inferior_likely_waiting_for_stdin"

    # Feed binary hex bytes via isolated PTY and continue to completion
    written = session.io.write("deadbeef0a", encoding="hex")
    assert written == 5

    finished = session.call(
        protocol.METHOD_RUN,
        {"action": "continue", "profile": "minimal"},
        timeout_ms=5000,
        interrupt_on_timeout=True,
    )
    assert finished["ok"] is True
    assert finished["alive"] is False
    assert finished["stop_reason"] == "exited"
    assert finished["exit_code"] == 0
    assert "LEN=5 HEX0=de" in finished.get("inferior_stdout_delta", "")


def test_plain_gdb_fallback(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_basic")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="plain_gdb")
    assert started["ok"] is True
    assert started["pwndbg_loaded"] is False
    session = manager.get_session(started["session_id"])

    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "compute_sum"}]},
    )
    stop = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "standard"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert stop["ok"] is True
    assert stop["stop_reason"] == "breakpoint"
    assert stop["registers"]["mode"] == "full"

    ev = session.call(protocol.METHOD_EVAL_BATCH, {"expressions": ["n"]})
    assert ev["ok"] is True
    assert ev["results"]["n"]["value"] == 1

    # Heap tool degrades gracefully via symbol-free heuristic mode even without pwndbg
    heap = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "summary"})
    assert heap["supported"] is True
    assert heap["ok"] is True
