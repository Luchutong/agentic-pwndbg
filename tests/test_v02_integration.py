"""End-to-end integration tests for v0.2 reliability & efficiency upgrades."""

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


def test_lossless_binary_stdout_and_execve_resilience(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_exec")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    sid = started["session_id"]
    session = manager.get_session(sid)

    # Run target_exec to completion and verify raw non-UTF-8 bytes are preserved verbatim in stdout_b64/hex
    res = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert res["ok"] is True
    assert res["stop_reason"] == "exited"
    raw = base64.b64decode(res["stdout_b64"])
    expected_seq = bytes([0xC0, 0x7C, 0x88, 0xF7, 0xFF, 0x7F, ord("\n")])
    assert expected_seq in raw
    assert "c07c88f7ff7f0a" in res["stdout_hex"]
    assert "\ufffd" not in res.get("stdout_text_preview", "")

    # Now test restarting after process exit via debug_restart (with a breakpoint set)
    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "emit_raw_bytes"}]},
    )
    restarted = manager.restart_session(sid, start_action="run", profile="minimal")
    assert restarted["ok"] is True
    assert restarted["restarted"] is True
    assert restarted["alive"] is True
    assert restarted["stop_reason"] == "breakpoint"

    # Continue to exit cleanly, then verify execve mode works without bricking the session
    done = session.call(
        protocol.METHOD_RUN,
        {"action": "continue", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert done["ok"] is True
    assert done["stop_reason"] == "exited"


def test_execve_mode_completes_cleanly_and_self_heals_desync(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_exec")
    started = manager.create_session(
        mode="launch",
        binary=target,
        args=["--exec"],
        gdbinit_mode="pwndbg_only",
    )
    assert started["ok"] is True
    sid = started["session_id"]
    session = manager.get_session(sid)

    # Break before execv, then continue through execv("/bin/echo", ...)
    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "emit_raw_bytes"}]},
    )
    hit = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert hit["ok"] is True
    assert hit["stop_reason"] == "breakpoint"

    after_exec = session.call(
        protocol.METHOD_RUN,
        {"action": "continue", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert after_exec["ok"] is True
    raw_after = base64.b64decode(after_exec["stdout_b64"])
    assert b"EXEC_TRANSITION_OK" in raw_after

    # Simulate a desynced session and verify restart_session auto-recovers GDB under the same session_id
    session._desynced = True
    recovered = manager.restart_session(sid, start_action="start", profile="minimal")
    assert recovered["ok"] is True
    assert recovered["recovered_gdb"] is True
    assert recovered["alive"] is True
    assert manager.get_session(sid).is_healthy is True


def test_loader_launch_target_profile_and_libc_view(manager: SessionManager) -> None:
    ld_path = "/lib64/ld-linux-x86-64.so.2"
    if not Path(ld_path).exists():
        ld_path = "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
    target = str(BIN_DIR / "target_basic")

    started = manager.create_session(
        mode="launch",
        binary=ld_path,
        args=["--library-path", "/lib/x86_64-linux-gnu", target],
        gdbinit_mode="pwndbg_only",
    )
    assert started["ok"] is True
    assert started["launched_via_loader"] is True
    assert Path(started["target_binary"]).name == "target_basic"
    assert Path(started["profile"]["binary"]).name == "target_basic"
    assert "glibc_compatibility" in started
    assert started["glibc_compatibility"]["compatible"] is True

    sid = started["session_id"]
    session = manager.get_session(sid)

    # Start at entry and inspect libc view
    run_res = session.call(
        protocol.METHOD_RUN,
        {"action": "starti", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert run_res["ok"] is True
    assert run_res["alive"] is True

    # Run until compute_sum (if symbols auto-load) or finish and verify inspect_layout(view="libc") on direct launch
    direct = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    dsid = direct["session_id"]
    dsess = manager.get_session(dsid)
    dsess.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "compute_sum"}]},
    )
    dsess.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    libc_view = dsess.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "libc"})
    assert libc_view["ok"] is True
    assert libc_view["loaded"] is True
    assert libc_view["base"] is not None
    assert "puts" in libc_view["symbols"]

    # Verify eval_batch returns a helpful hint for CLI-style commands like `x/s $rax`
    bad_eval = dsess.call(protocol.METHOD_EVAL_BATCH, {"expressions": ["x/s $rax", "n"]})
    assert bad_eval["ok"] is True
    assert bad_eval["results"]["x/s $rax"]["ok"] is False
    assert "inspect_memory" in bad_eval["results"]["x/s $rax"]["hint"]
    assert bad_eval["results"]["n"]["value"] == 1


def test_debug_scenario_multi_step_workflow(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_basic")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    sid = started["session_id"]

    res = manager.run_scenario(
        sid,
        [
            {"op": "breakpoint", "location": "compute_sum"},
            {"op": "run", "profile": "minimal"},
            {"op": "eval_batch", "expressions": ["n", "packet_head->name"]},
            {"op": "inspect_layout", "view": "bases"},
            {"op": "continue", "profile": "minimal"},
            {"op": "eval_batch", "expressions": ["n"]},
        ],
    )
    assert res["ok"] is True
    assert res["steps_executed"] == 6
    assert res["results"][2]["results"]["n"]["value"] == 1
    assert res["results"][2]["results"]["packet_head->name"]["value"] == "head"
    assert "pie" in res["results"][3]["bases"]
    assert res["results"][5]["results"]["n"]["value"] == 2
