"""End-to-end integration tests for v0.3 upgrades (ezheap scenario)."""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path

import pytest

from agentic_pwndbg import protocol
from agentic_pwndbg.server.manager import SessionManager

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


@pytest.mark.parametrize("gdbinit_mode", ["pwndbg_only", "plain_gdb"])
def test_v03_heap_views_tcache_diff_pointers_and_nosym_fallback(
    manager: SessionManager,
    gdbinit_mode: str,
) -> None:
    target = str(BIN_DIR / "target_ezheap")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode=gdbinit_mode)
    assert started["ok"] is True
    sid = started["session_id"]
    session = manager.get_session(sid)

    session.call(
        protocol.METHOD_BREAKPOINTS,
        {
            "action": "add",
            "specs": [
                {"location": "inspect_point_1"},
                {"location": "inspect_point_2"},
            ],
        },
    )

    # Stop at inspect_point_1: save heap snapshot & check notebook aliases (slots 0 & 2 -> same chunk)
    s1 = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert s1["ok"] is True
    assert s1["stop_reason"] == "breakpoint"

    chunks1 = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "chunks", "save_snapshot": "snap1", "limit": 64},
    )
    assert chunks1["ok"] is True
    assert chunks1["initialized"] is True
    assert chunks1["snapshot_id"] == "snap1"
    assert chunks1["returned"] >= 4

    ptrs1 = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "pointers", "address": "&notebook", "table_count": 6},
    )
    assert ptrs1["ok"] is True
    alias_slots = [set(a["slots"]) for a in ptrs1.get("aliases", [])]
    assert {0, 2} in alias_slots

    # Continue to inspect_point_2: b was freed (now in tcache!), d was allocated, notebook[1] is dangling
    s2 = session.call(
        protocol.METHOD_RUN,
        {"action": "continue", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert s2["ok"] is True
    assert s2["stop_reason"] == "breakpoint"

    tcache = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "tcache"})
    assert tcache["ok"] is True
    assert tcache["tcache"]["found"] is True
    assert tcache["tcache"]["non_empty_count"] >= 1
    assert any(b["chunk_size"] == "0x30" and b["count"] == 1 for b in tcache["tcache"]["bins"])

    diff = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "diff", "diff_from": "snap1"},
    )
    assert diff["ok"] is True
    assert len(diff["added_chunks"]) >= 1 or len(diff["changed_chunks"]) >= 1

    ptrs2 = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "pointers", "address": "&notebook", "table_count": 6},
    )
    assert ptrs2["ok"] is True
    dangling_slots = {d["slot"] for d in ptrs2.get("dangling", [])}
    assert 1 in dangling_slots

    # Test chunk_at on freed b (user data pointer at notebook[1]) -> labeled tcache_free
    ev_b = session.call(protocol.METHOD_EVAL_BATCH, {"expressions": ["ptr_at('notebook', 1)"]})
    b_addr = ev_b["results"]["ptr_at('notebook', 1)"]["value"]
    chunk_b = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "chunk_at", "address": b_addr},
    )
    assert chunk_b["ok"] is True
    assert chunk_b["chunk"]["status"] == "tcache_free"

    # Also verify summary & bins degrade gracefully even under plain_gdb (no pwndbg / no symbols)
    summary = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "summary"})
    assert summary["ok"] is True
    assert summary["initialized"] is True


def test_v03_heap_trace_timeline(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_ezheap")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    session = manager.get_session(started["session_id"])

    # Start at main (skipping ld.so startup allocations) and break at inspect_point_2
    session.call(
        protocol.METHOD_RUN,
        {"action": "start", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "inspect_point_2"}]},
    )

    traced = session.call(
        protocol.METHOD_HEAP_TRACE,
        {"max_events": 20, "start_action": "continue", "ops": ["malloc", "free"]},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert traced["ok"] is True
    assert traced["event_count"] >= 5
    ops = [e["op"] for e in traced["events"]]
    assert ops.count("malloc") == 4
    assert ops.count("free") == 1
    free_ev = next(e for e in traced["events"] if e["op"] == "free")
    assert free_ev.get("tcache_idx") == 1


def test_v03_loader_bases_pie_vs_loader_and_auto_match(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_ezheap")
    # Pass only library_path without ld_path -> auto loader matching should pick compatible ld-linux
    started = manager.create_session(
        mode="launch",
        binary=target,
        library_path="/lib/x86_64-linux-gnu",
        gdbinit_mode="pwndbg_only",
    )
    assert started["ok"] is True
    assert started["launched_via_loader"] is True
    assert started["auto_matched_loader"]["ld_path"] is not None
    assert started["glibc_compatibility"]["compatible"] is True

    session = manager.get_session(started["session_id"])
    # Run to PROMPT> using until_output (much faster than full timeout)
    stopped = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=8000,
        interrupt_on_timeout=True,
        until_output="PROMPT> ",
    )
    assert stopped["ok"] is True
    assert stopped["alive"] is True

    bases_res = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "bases"})
    assert bases_res["ok"] is True
    assert bases_res["launched_via_loader"] is True
    bases = bases_res["bases"]
    assert "target_pie" in bases
    assert "loader" in bases
    assert bases["pie"] == bases["target_pie"]
    assert bases["target_pie"] != bases["loader"]


def test_v03_until_output_auto_continue_scenario_vars_and_eval_helpers(
    manager: SessionManager,
) -> None:
    target = str(BIN_DIR / "target_ezheap")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    sid = started["session_id"]
    session = manager.get_session(sid)

    # 1. Verify compact waiting="stdin" response + paused-state hint in debug_io
    wait_res = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "standard"},
        timeout_ms=8000,
        interrupt_on_timeout=True,
        until_output="PROMPT> ",
    )
    assert wait_res["ok"] is True
    assert wait_res.get("until_matched") == "until_output"
    assert "PROMPT> " in wait_res.get("stdout_text_preview", "")

    # Calling expect while paused without auto_continue should report paused state & hint
    paused_io = manager.io_interact(
        sid,
        expect_text="NEVER_ARRIVES",
        expect_timeout_ms=120,
        auto_continue=False,
    )
    assert paused_io["ok"] is False
    assert paused_io["inferior_state"] == "paused"
    assert "auto_continue" in paused_io.get("hint", "")

    # 2. Full debug_scenario: restart -> run(until_output + extract leak) -> send(data_expr=p64(leak+0x100), auto_continue) -> verify GOT=
    scen = manager.run_scenario(
        sid,
        [
            {"op": "restart", "start_action": "none"},
            {
                "op": "run",
                "until_output": "PROMPT> ",
                "timeout_ms": 8000,
                "extract": {
                    "leak": {"regex": r"LEAK=(0x[0-9a-fA-F]+)", "group": 1, "type": "hex_int"},
                },
            },
            {
                "op": "send",
                "data_expr": "p64(leak + 0x100)",
                "auto_continue": True,
                "until_output": "GOT=",
                "timeout_ms": 5000,
            },
        ],
    )
    assert scen["ok"] is True
    leak_val = scen["vars"]["leak"]
    assert isinstance(leak_val, int) and leak_val > 0x1000
    expected_got = f"GOT={hex(leak_val + 0x100)}".encode()
    step2_raw = base64.b64decode(scen["results"][2]["stdout_b64"])
    assert expected_got in step2_raw

    # 3. Verify eval_batch helpers (`u64`, `ptr_at`, `cstr`) and `include` field filtering
    manager.restart_session(sid, start_action="none", clear_breakpoints=True)
    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "inspect_point_1"}]},
    )
    ctx_min = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "include": ["pc", "location"]},
        timeout_ms=8000,
        interrupt_on_timeout=True,
    )
    assert ctx_min["ok"] is True
    assert "pc" in ctx_min and "location" in ctx_min
    assert "registers" not in ctx_min
    assert "disasm" not in ctx_min

    ev = session.call(
        protocol.METHOD_EVAL_BATCH,
        {
            "expressions": [
                "u64(&notebook)",
                "ptr_at('notebook', 0)",
                "cstr(*(void**)&notebook)",
            ]
        },
    )
    assert ev["ok"] is True
    assert ev["results"]["u64(&notebook)"]["ok"] is True
    assert ev["results"]["ptr_at('notebook', 0)"]["ok"] is True
    assert ev["results"]["cstr(*(void**)&notebook)"]["value"] == "NOTE_A"
