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
    assert "bk" not in chunk_b["chunk"]
    assert chunk_b["chunk"].get("key") is not None

    # Also verify summary & bins degrade gracefully even under plain_gdb (no pwndbg / no symbols)
    summary = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "summary"})
    assert summary["ok"] is True
    assert summary["initialized"] is True


def test_v03_heap_trace_timeline(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_ezheap")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    session = manager.get_session(started["session_id"])

    # 1. Trace directly from start_action="run" (default skip_loader=True) — must skip ld.so startup allocations!
    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "inspect_point_2"}]},
    )

    traced = session.call(
        protocol.METHOD_HEAP_TRACE,
        {"max_events": 20, "start_action": "run", "ops": ["malloc", "calloc", "free"]},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert traced["ok"] is True
    assert traced["event_count"] >= 5
    # Verify no ld-linux startup noise leaked into the timeline
    assert all("ld-linux" not in (e.get("caller") or "") for e in traced["events"])
    ops = [e["op"] for e in traced["events"]]
    assert ops.count("malloc") == 4
    assert ops.count("free") == 1
    free_ev = next(e for e in traced["events"] if e["op"] == "free")
    assert free_ev.get("tcache_idx") == 1
    assert free_ev.get("tcache_count_after") == 1
    malloc_ev = next(e for e in traced["events"] if e["op"] == "malloc")
    assert "tcache_count_after" in malloc_ev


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
                "u64(notebook[0])",
                "u64(ptr_at('notebook', 0))",
                "ptr_at('notebook', 0) + 0x18",
                "bytes_at(ptr_at('notebook', 0), 6)",
                "cstr(ptr_at('notebook', 0))",
            ]
        },
    )
    assert ev["ok"] is True
    assert ev["results"]["u64(&notebook)"]["ok"] is True
    assert ev["results"]["ptr_at('notebook', 0)"]["ok"] is True
    assert ev["results"]["cstr(*(void**)&notebook)"]["value"] == "NOTE_A"
    assert ev["results"]["u64(notebook[0])"]["ok"] is True
    assert ev["results"]["u64(ptr_at('notebook', 0))"]["int"] == ev["results"]["u64(notebook[0])"]["int"]
    base_ptr = ev["results"]["ptr_at('notebook', 0)"]["int"]
    assert ev["results"]["ptr_at('notebook', 0) + 0x18"]["int"] == base_ptr + 0x18
    assert ev["results"]["bytes_at(ptr_at('notebook', 0), 6)"]["ascii"] == "NOTE_A"
    assert ev["results"]["cstr(ptr_at('notebook', 0))"]["value"] == "NOTE_A"


def test_v031_regressions_target_binary_vmmap_assert_output_vars_and_idle(
    manager: SessionManager,
    tmp_path: Path,
) -> None:
    target = str(BIN_DIR / "target_ezheap")

    # 1. Passing target_binary alone (without binary= or ld_path=) must load the binary properly
    started = manager.create_session(target_binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    assert started["profile"]["binary"] is not None
    assert Path(started["profile"]["binary"]).name == "target_ezheap"
    sid = started["session_id"]
    session = manager.get_session(sid)

    # 2. vmmap filter="heap" must match ONLY [heap] even when binary name contains "ezheap"
    session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=8000,
        interrupt_on_timeout=True,
        until_output="PROMPT> ",
    )
    vm_heap = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "vmmap", "filter": "heap"})
    assert vm_heap["ok"] is True
    assert vm_heap["returned"] >= 1
    assert all(m["objfile"] == "[heap]" for m in vm_heap["mappings"])

    # 3. until_idle_ms must stop promptly even when inferior is already idle with zero new output
    idle_res = session.call(
        protocol.METHOD_RUN,
        {"action": "continue", "profile": "minimal"},
        timeout_ms=4000,
        interrupt_on_timeout=True,
        until_idle_ms=200,
    )
    assert idle_res["ok"] is True
    assert idle_res.get("until_matched") == "until_idle_ms"
    assert not idle_res.get("timed_out", False)

    # 4. Scenario: single-object extract {name, regex}, list extract, assert_output reusing previous step,
    #    and assert_expr using scenario_vars (both pure-Python and GDB+var substitution)
    scen = manager.run_scenario(
        sid,
        [
            {"op": "restart", "start_action": "none"},
            {
                "op": "run",
                "until_output": "PROMPT> ",
                "timeout_ms": 8000,
                "extract": {"name": "leak", "regex": r"LEAK=(0x[0-9a-fA-F]+)", "group": 1, "type": "hex_int"},
            },
            {"op": "assert_output", "contains": "PROMPT> "},
            {"op": "assert_output", "step": 1, "contains": "LEAK="},
            {"op": "assert_expr", "expression": "a == 5"},
            {"op": "assert_expr", "expression": "u64(leak) != 0"},
        ],
        initial_vars={"a": 5},
    )
    assert scen["ok"] is True
    assert scen["results"][2]["passed"] is True
    assert scen["results"][3]["passed"] is True
    assert scen["results"][4]["passed"] is True
    assert scen["results"][5]["passed"] is True

    # 5. Unmatched libc_path (fake unmatched version in empty temp dir) must emit warning & libc_override_applied=False
    fake_libc = tmp_path / "glibc-2.99-fake" / "libc.so.6"
    fake_libc.parent.mkdir(parents=True)
    fake_libc.write_bytes(b"not-a-real-libc")
    warn_start = manager.create_session(
        binary=target,
        libc_path=str(fake_libc),
        gdbinit_mode="plain_gdb",
    )
    assert warn_start["ok"] is True
    assert warn_start["launched_via_loader"] is False
    assert warn_start["libc_override_applied"] is False
    assert any("NOT applied" in w for w in warn_start.get("warnings", []))


def test_v033_heap_trace_caller_filter_starti_and_loader_internal(
    manager: SessionManager,
) -> None:
    target = str(BIN_DIR / "target_ezheap")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    session = manager.get_session(started["session_id"])

    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "inspect_point_2"}]},
    )

    # 1. Substring, regex, glob, and non-matching caller_filter on start_action="run"
    for filt, expected_min in [
        ("main", 5),
        ("target_ezheap", 5),
        (".*main.*", 5),
        ("*main*", 5),
        (".*", 5),
    ]:
        res = session.call(
            protocol.METHOD_HEAP_TRACE,
            {"max_events": 20, "start_action": "run", "caller_filter": filt},
            timeout_ms=10000,
            interrupt_on_timeout=True,
        )
        assert res["ok"] is True, f"caller_filter={filt!r} failed: {res}"
        assert res["event_count"] >= expected_min, f"caller_filter={filt!r} got {res}"
        assert res.get("caller_filter") == filt

    miss = session.call(
        protocol.METHOD_HEAP_TRACE,
        {"max_events": 20, "start_action": "run", "caller_filter": "definitely_no_such_caller"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert miss["ok"] is True
    assert miss["event_count"] == 0
    assert miss.get("skipped_by_filter", 0) >= 5

    # Glob non-match must NOT fall back to regex (e.g. "main*" must not match via regex "mai(n*)")
    glob_miss = session.call(
        protocol.METHOD_HEAP_TRACE,
        {"max_events": 20, "start_action": "run", "caller_filter": "main*"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert glob_miss["ok"] is True
    assert glob_miss["event_count"] == 0
    assert glob_miss.get("skipped_by_filter", 0) >= 5

    # 2. starti -> start_action="continue" (libc NOT loaded yet when debug_heap_trace starts!)
    st = session.call(protocol.METHOD_RUN, {"action": "starti", "profile": "minimal"})
    assert st["ok"] is True
    from_starti = session.call(
        protocol.METHOD_HEAP_TRACE,
        {"max_events": 20, "start_action": "continue", "caller_filter": "main"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert from_starti["ok"] is True
    assert from_starti["event_count"] >= 5

    # 3. skip_loader=False must label loader internal calls cleanly without fake ptmalloc metadata
    with_loader = session.call(
        protocol.METHOD_HEAP_TRACE,
        {"max_events": 12, "start_action": "run", "skip_loader": False},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert with_loader["ok"] is True
    assert with_loader["event_count"] > 0
    loader_events = [e for e in with_loader["events"] if e.get("loader_internal")]
    for ev in loader_events:
        if "args_note" in ev:
            assert "chunk_size" not in ev
            assert "tcache_idx" not in ev
        if "elem_size" in ev:
            assert int(ev["elem_size"], 16) < (1 << 36)
        if "size" in ev:
            assert int(ev["size"], 16) < (1 << 36)


def test_default_follow_fork_mode_parent_captures_system_output(manager: SessionManager) -> None:
    """Default debug_start must override pwndbg's follow-fork-mode=child to parent."""
    import base64

    target = str(BIN_DIR / "target_exec")
    started = manager.create_session(
        mode="launch",
        binary=target,
        args=["--system"],
        gdbinit_mode="pwndbg_only",
    )
    assert started["ok"] is True
    assert started["follow_fork_mode"] == "parent"
    sid = started["session_id"]
    session = manager.get_session(sid)

    done = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert done["ok"] is True
    assert done["stop_reason"] == "exited"
    raw = base64.b64decode(done["stdout_b64"])
    assert b"SYSTEM_CHILD_OK" in raw
    assert b"PARENT_AFTER_SYSTEM" in raw

    # Explicit follow_fork_mode="child" must still be honored when requested
    child_started = manager.create_session(
        mode="launch",
        binary=target,
        args=["--system"],
        gdbinit_mode="pwndbg_only",
        follow_fork_mode="child",
    )
    assert child_started["ok"] is True
    assert child_started["follow_fork_mode"] == "child"


def test_inspect_heap_bins_aliases_and_unknown_validation(manager: SessionManager) -> None:
    """inspect_heap(view='bins', bin_types=...) must accept aliases like 'unsorted'/'smallbin' and reject unknown names."""
    target = str(BIN_DIR / "target_heap")
    started = manager.create_session(
        mode="launch",
        binary=target,
        gdbinit_mode="pwndbg_only",
    )
    assert started["ok"] is True
    session = manager.get_session(started["session_id"])

    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "heap_inspect_point"}]},
    )
    hit = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert hit["ok"] is True
    assert hit["stop_reason"] == "breakpoint"

    aliased = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {
            "view": "bins",
            "bin_types": ["unsorted", "fastbin", "smallbin", "largebin", "tcache"],
        },
    )
    assert aliased["ok"] is True
    assert "unsortedbin" in aliased["bins"]
    assert "fastbins" in aliased["bins"]
    assert "smallbins" in aliased["bins"]
    assert "largebins" in aliased["bins"]
    assert "tcache" in aliased["bins"]
    assert len(aliased["bins"]["unsortedbin"]) >= 1

    bad = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "bins", "bin_types": ["unsorted", "bogus_bin"]},
    )
    assert bad["ok"] is False
    assert "Unknown bin_types" in bad["error"]["message"]



