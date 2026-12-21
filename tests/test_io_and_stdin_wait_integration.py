"""End-to-end GDB/pwndbg integration tests for v0.5.0 fixes."""

from __future__ import annotations

import base64
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from agentic_pwndbg import protocol
from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.manager import SessionManager
from agentic_pwndbg.server.session import GdbSession, discover_pwndbg_gdbinit

HAS_PWNDBG = discover_pwndbg_gdbinit() is not None

FIXTURES_DIR = Path(__file__).parent / "fixtures"
BIN_DIR = FIXTURES_DIR / "bin"


@pytest.fixture(scope="module", autouse=True)
def build_fixtures() -> None:
    subprocess.run(["make", "-C", str(FIXTURES_DIR), "all"], check=True)


@pytest.fixture
def manager() -> Iterator[SessionManager]:
    mgr = SessionManager()
    try:
        yield mgr
    finally:
        mgr.close_all()


@pytest.fixture
def custom_glibc(tmp_path: Path) -> tuple[Path, Path]:
    target = BIN_DIR / "target_interactive"
    libc = elf_inspect.check_glibc_compatibility(target)["selected_libc"]
    loader = elf_inspect.inspect_elf_file(target)["interpreter"]
    if not libc or not loader or not elf_inspect.is_dynamic_loader(loader):
        pytest.skip("A host glibc and dynamic loader are required")
    custom_dir = tmp_path / "glibc"
    custom_dir.mkdir()
    custom_libc = custom_dir / "libc-2.27.so"
    custom_loader = custom_dir / Path(loader).name
    shutil.copy2(libc, custom_libc)
    shutil.copy2(loader, custom_loader)
    return custom_libc, custom_loader


def test_create_session_stages_custom_libc(
    manager: SessionManager, custom_glibc: tuple[Path, Path],
) -> None:
    libc, loader = custom_glibc
    started = manager.create_session(
        binary=str(BIN_DIR / "target_interactive"),
        libc_path=str(libc),
        gdbinit_mode="plain_gdb",
        auto_run=True,
    )
    assert started["ok"], started
    sid = started["session_id"]
    stage = manager.get_session(sid).scratch_dir / "libstage"
    assert not (libc.parent / "libc.so.6").exists()
    assert (stage / "libc.so.6").resolve() == libc
    assert started["ld_path"] == str(loader)
    assert started["glibc_compatibility"]["selected_libc"] == str(stage / "libc.so.6")
    assert started["glibc_compatibility"]["applied"] is True
    assert started["libc_override_applied"] is True
    maps = Path(f"/proc/{started['inferior_pid']}/maps").read_text()
    assert str(libc) in maps
    manager.close_session(sid)
    assert not stage.parent.exists()


def test_failed_startup_cleans_up_staged_libc(
    manager: SessionManager, custom_glibc: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    libc, loader = custom_glibc
    staged = []

    def fail_start(session: GdbSession) -> None:
        stage = session.scratch_dir / "libstage" / "libc.so.6"
        assert stage.resolve() == libc
        staged.append(stage)
        raise RuntimeError("simulated startup failure")

    monkeypatch.setattr(GdbSession, "start", fail_start)
    with pytest.raises(RuntimeError, match="simulated startup failure"):
        manager.create_session(
            binary=str(BIN_DIR / "target_interactive"), libc_path=str(libc), ld_path=str(loader),
        )
    assert staged and not staged[0].parent.parent.exists()


@pytest.fixture(scope="module")
def static_env_probe(tmp_path_factory: pytest.TempPathFactory) -> Path:
    binary = tmp_path_factory.mktemp("env-probe") / "probe"
    result = subprocess.run(
        ["gcc", "-static", "-g", "-x", "c", "-o", str(binary), "-"],
        input="""
        #include <stdio.h>
        #include <stdlib.h>

        int main(int argc, char **argv) {
            printf("argc=%d\\n", argc);
            for (int i = 1; i < argc; ++i)
                printf("arg=<%s>\\n", argv[i]);
            printf("library=%s\\n", getenv("LD_LIBRARY_PATH"));
            printf("marker=%s\\n", getenv("TEST_MARKER"));
            return 0;
        }
        """,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        pytest.skip(f"Static glibc linking is unavailable: {result.stderr}")
    return binary


@pytest.mark.parametrize("args", [["plain_arg"], ["literal'quote"], ["two words", ""]])
def test_inferior_loader_env_isolated_from_startup_shell(
    manager: SessionManager, static_env_probe: Path, tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch, args: list[str],
) -> None:
    # The static inferior can run with this path, but a dynamic shell or env cannot.
    bad_libs = tmp_path / "incompatible libs"
    bad_libs.mkdir()
    (bad_libs / "libc.so.6").write_text("invalid libc")
    monkeypatch.setenv("SHELL", "/bin/sh")
    started = manager.create_session(
        binary=str(static_env_probe),
        args=args,
        env={"LD_LIBRARY_PATH": str(bad_libs), "TEST_MARKER": "inferior"},
        gdbinit_mode="plain_gdb",
        auto_run="run",
    )
    assert started["ok"], started
    assert started["stop_reason"] == "exited"
    assert base64.b64decode(started["stdout_b64"]).decode() == (
        f"argc={len(args) + 1}\n"
        + "".join(f"arg=<{arg}>\n" for arg in args)
        + f"library={bad_libs}\nmarker=inferior\n"
    )


def test_v05_auto_run_until_stdin_debug_io_auto_continue_and_needs_continue(
    manager: SessionManager,
) -> None:
    """Verify zero-SIGINT auto_run, debug_io auto_continue='auto', and breakpoint protection."""
    target = str(BIN_DIR / "target_interactive")

    # 1. debug_start(auto_run=True) reaches first read(0) via syscall catchpoint (zero SIGINT!)
    started = manager.create_session(
        mode="launch",
        binary=target,
        gdbinit_mode="pwndbg_only",
        auto_run=True,
    )
    assert started["ok"] is True
    assert "initial_run" not in started
    assert isinstance(started["inferior_pid"], int) and started["inferior_pid"] > 0
    assert started["paused_reason"] == "waiting_stdin"
    assert started["waiting"] == "stdin"
    assert started["waiting_mechanism"] == "syscall_entry"
    assert started["needs_continue"] is True
    assert "READY" in started.get("stdout_text_preview", "")

    sid = started["session_id"]

    # 2. debug_io with default auto_continue='auto' auto-continues from waiting_stdin
    io_res = manager.io_interact(
        sid,
        data="hello\n",
        expect_text="LEN=6 HEX0=68",
        expect_timeout_ms=3000,
    )
    assert io_res["ok"] is True
    assert io_res["matched"] is True
    assert io_res["auto_continued"] is True
    assert io_res["bytes_written"] == 6

    # 3. Restart to `start` (paused at user breakpoint `main`), verify auto_continue='auto' refuses to pass bp
    restarted = manager.restart_session(sid, start_action="start", profile="minimal")
    assert restarted["ok"] is True
    assert restarted["paused_reason"] == "breakpoint"
    assert restarted["needs_continue"] is True

    blocked = manager.io_interact(sid, data="hi\n", expect_text="LEN=3")
    assert blocked["ok"] is False
    assert blocked["error"]["code"] == protocol.ERR_NEEDS_CONTINUE
    assert blocked["paused_reason"] == "breakpoint"
    assert blocked["needs_continue"] is True
    assert blocked["bytes_written"] == 0

    # 4. debug_run(action="continue", until="waiting_stdin") reaches read(0) via syscall_entry (zero SIGINT)
    session = manager.get_session(sid)
    to_stdin = session.call(
        protocol.METHOD_RUN,
        {"action": "continue", "until": "waiting_stdin", "profile": "minimal"},
        timeout_ms=5000,
        interrupt_on_timeout=True,
    )
    assert to_stdin["ok"] is True
    assert to_stdin["paused_reason"] == "waiting_stdin"
    assert to_stdin["waiting_mechanism"] == "syscall_entry"

    # 5. expect_b64 + auto_continue='auto' succeeds
    b64_needle = base64.b64encode(b"LEN=6 HEX0=77").decode("ascii")
    b64_res = manager.io_interact(
        sid,
        data="world\n",
        expect_b64=b64_needle,
        expect_timeout_ms=3000,
        auto_continue="auto",
    )
    assert b64_res["ok"] is True
    assert b64_res["matched"] is True

    # 6. Restart with start_action="until_stdin" reaches read(0) cleanly without SIGINT,
    #    and unmatched expect MUST fail with ok=False, matched=False, timed_out=True
    restarted_stdin = manager.restart_session(sid, start_action="until_stdin", profile="minimal")
    assert restarted_stdin["ok"] is True
    assert restarted_stdin["paused_reason"] == "waiting_stdin"
    assert restarted_stdin["waiting_mechanism"] == "syscall_entry"
    assert restarted_stdin["stdout_offset_mode"] == "session_global"

    miss = manager.io_interact(
        sid,
        expect_text="DEFINITELY_NEVER_PRINTED",
        expect_timeout_ms=400,
        auto_continue=True,
    )
    assert miss["ok"] is False
    assert miss["matched"] is False
    assert miss["timed_out"] is True
    assert miss["error"]["code"] == protocol.ERR_TIMEOUT


def test_v05_debug_scenario_send_expect_no_false_positive(manager: SessionManager) -> None:
    """debug_scenario [send, expect] auto-continues cleanly and rejects missing patterns / timeouts."""
    target = str(BIN_DIR / "target_interactive")
    started = manager.create_session(
        mode="launch",
        binary=target,
        gdbinit_mode="pwndbg_only",
        auto_run=True,
    )
    assert started["ok"] is True
    sid = started["session_id"]

    # 1. [send, expect] using shorthand `text` alias auto-continues and matches real output
    scen = manager.run_scenario(
        sid,
        [
            {"op": "send", "data": "alpha\n"},
            {"op": "expect", "text": "LEN=6 HEX0=61", "timeout_ms": 3000},
            {"op": "restart", "start_action": "until_stdin"},
            {"op": "send", "text": "beta\n"},
            {"op": "expect", "regex": r"LEN=5 HEX0=62", "timeout_ms": 3000},
        ],
    )
    assert scen["ok"] is True, f"scenario failed: {scen}"
    assert scen["steps_executed"] == 5
    assert scen["results"][1]["matched"] is True
    assert scen["results"][4]["matched"] is True

    # 2. Missing expect pattern MUST return ERR_INVALID_REQUEST (never ok=True with bytes_read=0!)
    bad_scen = manager.run_scenario(
        sid,
        [{"op": "expect", "timeout_ms": 500}],
    )
    assert bad_scen["ok"] is False
    assert bad_scen["results"][0]["error"]["code"] == protocol.ERR_INVALID_REQUEST

    # 3. Unmatched expect MUST fail with timed_out=True
    timeout_scen = manager.run_scenario(
        sid,
        [
            {"op": "restart", "start_action": "until_stdin"},
            {"op": "expect", "text": "NEVER_SEEN_TOKEN", "timeout_ms": 400},
        ],
    )
    assert timeout_scen["ok"] is False
    assert timeout_scen["results"][1]["ok"] is False
    assert timeout_scen["results"][1]["matched"] is False
    assert timeout_scen["results"][1]["timed_out"] is True
    assert timeout_scen["results"][1]["error"]["code"] == protocol.ERR_TIMEOUT


def test_v05_raw_memory_libc_build_id_and_heuristic_main_arena(manager: SessionManager) -> None:
    """Verify inspect_memory(mode='raw'), libc build_id, and zero-symbol heuristic main_arena in plain_gdb."""
    target = str(BIN_DIR / "target_heap")
    started = manager.create_session(
        mode="launch",
        binary=target,
        gdbinit_mode="plain_gdb",  # forces nosym path (no pwndbg!)
    )
    assert started["ok"] is True
    sid = started["session_id"]
    session = manager.get_session(sid)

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

    # 1. inspect_memory(mode="raw") returns lossless bytes_hex, bytes_b64, and words_hex
    raw_mem = session.call(
        protocol.METHOD_INSPECT_MEMORY,
        {"mode": "raw", "address": "$rsp", "size": 32},
    )
    assert raw_mem["ok"] is True
    assert raw_mem["mode"] == "raw"
    assert raw_mem["size"] == 32
    raw_bytes = bytes.fromhex(raw_mem["bytes_hex"])
    assert len(raw_bytes) == 32
    assert base64.b64decode(raw_mem["bytes_b64"]) == raw_bytes
    assert len(raw_mem["words_hex"]) == 4

    # 2. inspect_layout(view="libc") includes GNU build_id
    libc_layout = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "libc"})
    assert libc_layout["ok"] is True
    assert libc_layout["loaded"] is True
    assert isinstance(libc_layout.get("build_id"), str) and len(libc_layout["build_id"]) >= 16

    # 3. In plain_gdb (no pwndbg), inspect_heap(view="bins") auto-discovers main_arena and reads unsortedbin!
    bins = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "bins", "bin_types": ["unsorted", "tcache"]},
    )
    assert bins["ok"] is True
    assert bins["mode"] == "main_arena_heuristic"
    assert bins.get("main_arena") is not None
    assert bins.get("main_arena_method") in ("malloc_hook_anchor", "top_chunk_scan")
    assert len(bins["bins"]["unsortedbin"]) >= 1


@pytest.mark.skipif(not HAS_PWNDBG, reason="pwndbg not installed")
def test_v051_symbolic_bins_omit_empty_and_respect_limit(manager: SessionManager) -> None:
    """Symbolic inspect_heap(view='bins') must omit empty ['0x0'] buckets by default and honor limit."""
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

    # Default: empty buckets (fd_chain=['0x0'], count=0) omitted
    bins_default = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "bins"})
    assert bins_default["ok"] is True
    assert bins_default["mode"] == "symbolic"
    assert bins_default["bins"]["fastbins"] == {}
    assert bins_default["bins"]["smallbins"] == {}
    assert bins_default["bins"]["largebins"] == {}
    assert len(bins_default["bins"]["tcache"]) == 1
    assert len(bins_default["bins"]["unsortedbin"]) == 1
    # v0.5.3: symbolic chains must strip main_arena bin-head sentinel and trailing 0x0
    unsorted_entry = next(iter(bins_default["bins"]["unsortedbin"].values()))
    assert "0x0" not in unsorted_entry["fd_chain"]
    assert len(unsorted_entry["fd_chain"]) == 1
    if "bk_chain" in unsorted_entry:
        assert "0x0" not in unsorted_entry["bk_chain"]
        assert len(unsorted_entry["bk_chain"]) == 1
    tcache_entry = next(iter(bins_default["bins"]["tcache"].values()))
    assert "0x0" not in tcache_entry["fd_chain"]
    assert len(tcache_entry["fd_chain"]) >= 1

    # Summary non_empty_bins counts must match real non-empty buckets (not 64/10/62/63!)
    summary = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "summary"})
    assert summary["ok"] is True
    assert summary["non_empty_bins"]["tcache"] == 1
    assert summary["non_empty_bins"]["fastbins"] == 0
    assert summary["non_empty_bins"]["smallbins"] == 0
    assert summary["non_empty_bins"]["largebins"] == 0
    assert summary["non_empty_bins"]["unsortedbin"] == 1

    # Explicit include_empty=True + limit=4 caps buckets and sets truncated=True
    bins_limited = session.call(
        protocol.METHOD_INSPECT_HEAP,
        {"view": "bins", "bin_types": ["largebins"], "include_empty": True, "limit": 4},
    )
    assert bins_limited["ok"] is True
    assert len(bins_limited["bins"]["largebins"]) == 4
    assert bins_limited.get("truncated") is True


def test_v052_full_path_zero_sigint_expect_scenario_and_restart_run(
    manager: SessionManager,
) -> None:
    """Verify syscall_entry (zero SIGINT) across debug_start, debug_io(expect/idle), debug_scenario, and debug_restart(run)."""
    target = str(BIN_DIR / "target_interactive")

    # 1. debug_start(auto_run=True) on --loop interactive menu -> syscall_entry
    started = manager.create_session(
        mode="launch",
        binary=target,
        args=["--loop"],
        gdbinit_mode="pwndbg_only",
        auto_run=True,
    )
    assert started["ok"] is True
    assert started["paused_reason"] == "waiting_stdin"
    assert started["waiting_mechanism"] == "syscall_entry"
    assert "signal" not in started
    assert "MENU>" in started.get("stdout_text_preview", "")
    sid = started["session_id"]

    # 2. debug_io with expect_text -> syscall_entry (NO SIGINT!)
    io_exp = manager.io_interact(
        sid,
        data="40\n",
        expect_text="MENU>",
        expect_timeout_ms=3000,
    )
    assert io_exp["ok"] is True
    assert io_exp["matched"] is True
    assert io_exp["paused_reason"] == "waiting_stdin"
    assert io_exp["waiting_mechanism"] == "syscall_entry"
    assert io_exp.get("signal") is None
    assert "ECHO:40" in io_exp.get("stdout_text_preview", "")

    # 3. debug_io with explicit until_idle_ms -> still stops cleanly via syscall_entry (NO SIGINT!)
    io_idle = manager.io_interact(
        sid,
        data="41\n",
        until_idle_ms=150,
    )
    assert io_idle["ok"] is True
    assert io_idle["paused_reason"] == "waiting_stdin"
    assert io_idle["waiting_mechanism"] == "syscall_entry"
    assert io_idle.get("signal") is None
    assert "ECHO:41" in io_idle.get("stdout_text_preview", "")

    # 4. debug_scenario [send, expect] -> syscall_entry (NO SIGINT!)
    scen = manager.run_scenario(
        sid,
        [
            {"op": "send", "data": "42\n"},
            {"op": "expect", "text": "MENU>", "timeout_ms": 3000},
        ],
    )
    assert scen["ok"] is True, f"scenario failed: {scen}"
    exp_step = scen["results"][1]
    assert exp_step["matched"] is True
    assert exp_step["paused_reason"] == "waiting_stdin"
    assert exp_step["waiting_mechanism"] == "syscall_entry"
    assert exp_step.get("signal") is None
    assert "ECHO:42" in exp_step.get("stdout_text_preview", "")

    # 5. debug_restart(start_action="run") -> syscall_entry (NO SIGINT!)
    restarted = manager.restart_session(sid, start_action="run", profile="minimal")
    assert restarted["ok"] is True
    assert restarted["paused_reason"] == "waiting_stdin"
    assert restarted["waiting_mechanism"] == "syscall_entry"
    assert restarted.get("signal") is None
    assert restarted["stdout_offset_mode"] == "session_global"
    assert "MENU>" in restarted.get("stdout_text_preview", "")


def test_v053_heap_trace_idle_stop_reports_waiting_stdin_and_consistent_reason(
    manager: SessionManager,
) -> None:
    """debug_heap_trace stopped by until_idle_ms while blocked on stdin aligns stopped_reason and paused_reason."""
    target = str(BIN_DIR / "target_interactive")
    started = manager.create_session(
        mode="launch",
        binary=target,
        args=["--loop"],
        gdbinit_mode="pwndbg_only",
        auto_run="false",
    )
    assert started["ok"] is True
    assert started.get("inferior_pid") is None
    session = manager.get_session(started["session_id"])

    tr = session.call(
        protocol.METHOD_HEAP_TRACE,
        {
            "max_events": 50,
            "start_action": "run",
            "ops": ["malloc", "free"],
            "skip_loader": True,
        },
        timeout_ms=5000,
        interrupt_on_timeout=True,
        until_idle_ms=250,
    )
    assert tr["ok"] is True
    assert tr.get("until_matched") == "until_idle_ms"
    assert tr.get("stopped_reason") == "until_idle_ms"
    assert tr.get("paused_reason") == "waiting_stdin"
    assert tr.get("waiting") == "stdin"
    assert isinstance(tr.get("has_tcache"), bool)



