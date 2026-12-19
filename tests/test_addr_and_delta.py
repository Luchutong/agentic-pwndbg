"""Unit tests for symbolic address resolution and register delta tracking."""

from __future__ import annotations

import pytest

from agentic_pwndbg.bridge.addr import format_offset, parse_symbolic_base, resolve_address
from agentic_pwndbg.bridge.delta import RegisterDeltaTracker


def test_parse_symbolic_base_variants():
    assert parse_symbolic_base("pie+0x1234") == ("pie", 0x1234)
    assert parse_symbolic_base("EXE+0x10") == ("pie", 0x10)
    assert parse_symbolic_base("binary-32") == ("pie", -32)
    assert parse_symbolic_base("libc+0x21a000") == ("libc", 0x21A000)
    assert parse_symbolic_base("heap") == ("heap", 0)
    assert parse_symbolic_base("stack-0x18") == ("stack", -0x18)
    assert parse_symbolic_base("main+0x8") is None
    assert parse_symbolic_base("$rsp+0x10") is None


def test_resolve_address_modes():
    bases = {
        "pie": 0x555555554000,
        "libc": 0x7FFFF7C00000,
        "heap": 0x555555559000,
        "stack": 0x7FFFFFFDE000,
    }
    assert resolve_address(0x401000, bases) == 0x401000
    assert resolve_address("0x401020", bases) == 0x401020
    assert resolve_address("pie+0x1249", bases) == 0x555555555249
    assert resolve_address("stack-0x20", bases) == 0x7FFFFFFDDFE0
    assert resolve_address("$rsp+8", bases, gdb_eval=lambda e: 0x7FFFFFFFE008) == 0x7FFFFFFFE008

    with pytest.raises(ValueError, match="not available"):
        resolve_address("ld+0x10", bases)


def test_format_offset_with_mappings_and_bases():
    mappings = [
        {"start": 0x555555554000, "end": 0x555555556000, "base": 0x555555554000, "objfile": "/tmp/app"},
        {"start": 0x555555559000, "end": 0x55555557A000, "base": 0x555555559000, "objfile": "[heap]"},
    ]
    assert format_offset(0x555555555249, {}, mappings) == "app+0x1249"
    assert format_offset(0x5555555592A0, {}, mappings) == "[heap]+0x2a0"
    assert format_offset(0xDEADBEEF, {}, mappings) == "0xdeadbeef"


def test_register_delta_tracker():
    tracker = RegisterDeltaTracker()

    first = tracker.update(
        {"rax": 0x0, "rbx": 0x10, "rip": 0x555555555100},
        chains={"rip": "pie+0x1100"},
    )
    assert first["mode"] == "full"
    assert first["regs"]["rax"]["val"] == "0x0"
    assert first["regs"]["rip"]["chain"] == "pie+0x1100"

    second = tracker.update(
        {"rax": 0x5555555592A0, "rbx": 0x10, "rip": 0x555555555105},
        chains={"rax": 'heap+0x2a0 -> "hello"'},
    )
    assert second["mode"] == "delta"
    assert set(second["changed_regs"].keys()) == {"rax", "rip"}
    assert second["changed_regs"]["rax"]["old"] == "0x0"
    assert second["changed_regs"]["rax"]["chain"] == 'heap+0x2a0 -> "hello"'
    assert second["unchanged_count"] == 1

    forced = tracker.update({"rax": 0x5555555592A0, "rbx": 0x10, "rip": 0x555555555105}, full=True)
    assert forced["mode"] == "full"
    assert len(forced["regs"]) == 3
