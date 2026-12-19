"""End-to-end integration tests for v0.4 gadget search and module-scoped libc symbols."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from agentic_pwndbg import protocol
from agentic_pwndbg.elf_reader import ElfFile
from agentic_pwndbg.server.gadgets import find_gadgets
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


def test_find_gadgets_session_resolution_verify_and_libc_scope(manager: SessionManager) -> None:
    target = str(BIN_DIR / "target_basic")
    started = manager.create_session(mode="launch", binary=target, gdbinit_mode="pwndbg_only")
    assert started["ok"] is True
    sid = started["session_id"]
    session = manager.get_session(sid)
    session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "compute_sum"}]},
    )
    run = session.call(
        protocol.METHOD_RUN,
        {"action": "run", "profile": "minimal"},
        timeout_ms=10000,
        interrupt_on_timeout=True,
    )
    assert run.get("alive") is True

    # ---- libc module resolution + verification + address/id format ----
    libc_res = find_gadgets(
        manager,
        session_id=sid,
        module="libc",
        preset="pop_rdi",
        limit=2,
        detailed=True,
        verify=True,
    )
    assert libc_res["ok"] is True
    assert libc_res["module"]["module"] == "libc"
    assert libc_res["module"]["source"] == "session"
    assert libc_res["module"]["base"] is not None
    base = int(libc_res["module"]["base"], 16)
    assert libc_res["total_matched"] >= 1
    assert libc_res["gadgets"]
    for g in libc_res["gadgets"]:
        assert g["id"] == f"libc+{g['offset']}"
        assert int(g["addr"], 16) == base + int(g["offset"], 16)
        assert g["verified"] is True
        assert "also_at_count" in g and "also_at" in g
    assert not libc_res.get("warnings")

    # ---- target pie + pivot preset ----
    pie_res = find_gadgets(
        manager,
        session_id=sid,
        module="pie",
        preset="pivot",
        limit=2,
        verify=True,
    )
    assert pie_res["ok"] is True
    assert pie_res["module"]["module"] == "pie"
    pie_base = int(pie_res["module"]["base"], 16)
    assert pie_res["total_matched"] >= 1
    for g in pie_res["gadgets"]:
        assert g["id"] == f"pie+{g['offset']}"
        assert int(g["addr"], 16) == pie_base + int(g["offset"], 16)
        assert g["verified"] is True

    # ---- loader module ----
    ld_res = find_gadgets(
        manager,
        session_id=sid,
        module="ld",
        asm="ret",
        limit=1,
        verify=True,
    )
    assert ld_res["ok"] is True
    assert ld_res["module"]["module"] == "ld"
    assert ld_res["gadgets"][0]["verified"] is True

    # ---- address reverse lookup resolves back to libc ----
    first = libc_res["gadgets"][0]
    by_addr = find_gadgets(
        manager,
        session_id=sid,
        module=first["addr"],
        preset="pop_rdi",
        limit=1,
        verify=False,
    )
    assert by_addr["ok"] is True
    assert by_addr["module"]["module"] == "libc"
    assert by_addr["total_matched"] == libc_res["total_matched"]

    # ---- gadget id works directly as a breakpoint location ----
    bp = session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": first["id"]}]},
    )
    assert bp.get("ok") is True
    assert bp.get("added")

    # ---- static path mode returns offsets only ----
    static = find_gadgets(
        manager,
        path="/lib/x86_64-linux-gnu/libc.so.6",
        preset="pop_rdi",
        limit=1,
        verify=False,
    )
    assert static["ok"] is True
    assert static["module"]["source"] == "file"
    assert static["module"]["base"] is None
    assert "addr" not in static["gadgets"][0]

    # ---- both module and path with a session: module takes precedence + warning ----
    both = find_gadgets(
        manager,
        session_id=sid,
        module="libc",
        path="/nonexistent/ignored.so",
        preset="pop_rdi",
        limit=1,
        verify=False,
    )
    assert both["ok"] is True
    assert both["module"]["module"] == "libc"
    assert any("module takes precedence" in w for w in both.get("warnings", []))

    # ---- unknown module gives a clear error ----
    with pytest.raises(ValueError, match="not mapped"):
        find_gadgets(manager, session_id=sid, module="definitely_not_loaded")

    # ---- inspect_layout(view="libc") symbols are ELF-scoped to libc ----
    libc_view = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "libc"})
    assert libc_view["ok"] is True
    assert libc_view["loaded"] is True
    assert libc_view["symbol_resolution"] == "elf"
    lv_base = int(libc_view["base"], 16)
    assert lv_base == base
    elf = ElfFile.from_path(libc_view["path"])
    modules = session.call(protocol.METHOD_GET_MODULES, {}, apply_budget=False)
    libc_module = next(m for m in modules["modules"] if m["path"].rsplit("/", 1)[-1].startswith("libc"))
    libc_lo = min(int(m["start"]) for m in libc_module["mappings"])
    libc_hi = max(int(m["end"]) for m in libc_module["mappings"])
    for name in ("malloc", "free", "system", "execve"):
        sym_info = libc_view["symbols"][name]
        elf_sym = elf.resolve_symbol(name)
        assert elf_sym is not None
        assert sym_info["source"] in ("dynsym", "symtab")
        assert int(sym_info["offset"], 16) == elf_sym.value
        addr = int(sym_info["addr"], 16)
        assert addr == lv_base + elf_sym.value
        assert libc_lo <= addr < libc_hi

    # ---- optional background gadget-index prebuild (Phase 3) ----
    assert manager.gadget_prebuild_status("unknown-sid")["status"] == "idle"
    with pytest.raises(ValueError):
        manager.schedule_gadget_prebuild(sid, depth=0)
    with pytest.raises(ValueError):
        manager.schedule_gadget_prebuild(sid, modules=[])
    scheduled = manager.schedule_gadget_prebuild(sid, depth=4, modules=("pie",))
    assert scheduled["targets"] == ["pie"]
    assert scheduled["status"] in ("running", "completed")
    deadline = time.time() + 15
    st = manager.gadget_prebuild_status(sid)
    while time.time() < deadline:
        st = manager.gadget_prebuild_status(sid)
        if st["status"] in ("completed", "completed_with_errors", "failed"):
            break
        time.sleep(0.05)
    assert st["status"] == "completed", st
    assert st["errors"] == []
    assert st["completed"] and st["completed"][0]["module"] == "pie"
    assert st["completed"][0]["gadget_count"] >= 1
