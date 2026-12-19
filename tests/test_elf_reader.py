"""Unit tests for the pure-stdlib ELF reader."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from agentic_pwndbg.elf_reader import PT_LOAD, ElfError, ElfFile

FIXTURES_DIR = Path(__file__).parent / "fixtures"
BIN_DIR = FIXTURES_DIR / "bin"


@pytest.fixture(scope="module", autouse=True)
def build_fixtures() -> None:
    subprocess.run(["make", "-C", str(FIXTURES_DIR), "all"], check=True)


def test_gadget_blob_elf_metadata_and_symbols() -> None:
    elf = ElfFile.from_path(BIN_DIR / "gadget_blob")
    assert elf.arch == "x86_64"
    assert elf.endian == "little"
    assert elf.bits == 64
    assert elf.is_pie is False
    assert elf.image_base() == 0x400000

    ranges = elf.exec_ranges()
    assert any(start <= 0x401001 < end for start, end in ranges)
    assert elf.exec_segments()

    sym = elf.resolve_symbol("g_pop_rdi")
    assert sym is not None
    assert sym.value == 0x401001
    assert sym.shndx != 0
    assert sym.source == "symtab"

    raw = elf.read_vaddr(0x401001, 2)
    assert raw == bytes.fromhex("5fc3")
    off = elf.vaddr_to_offset(0x401001, 2)
    assert off is not None and elf.raw[off : off + 2] == raw
    assert elf.read_vaddr(0xFFFFFF, 4) is None


def test_system_libc_symbols_and_undefined_filtered() -> None:
    elf = ElfFile.from_path("/lib/x86_64-linux-gnu/libc.so.6")
    assert elf.arch == "x86_64"
    for name in ("system", "malloc", "free", "execve", "puts"):
        sym = elf.resolve_symbol(name)
        assert sym is not None, name
        assert sym.value > 0
        assert sym.shndx != 0
        assert elf.vaddr_to_offset(sym.value, 1) is not None or sym.value > 0

    ls = ElfFile.from_path("/bin/ls")
    # Dynamic imports are UND and must never be returned as resolved definitions.
    assert ls.resolve_symbol("__libc_start_main") is None
    assert ls.resolve_symbol("definitely_not_a_real_symbol_xyz") is None


def test_load_bias_computation() -> None:
    elf = ElfFile.from_path(BIN_DIR / "gadget_blob")
    seg0 = next(s for s in elf.segments if s.type == PT_LOAD and s.offset == 0)
    mappings = [{"start": 0x555555554000, "end": 0x555555555000, "offset": 0, "perms": "r--p"}]
    bias = elf.load_bias_from_mappings(mappings)
    assert bias == 0x555555554000 - seg0.vaddr

    # Inconsistent mappings are rejected rather than silently guessed.
    bad = [
        {"start": 0x555555554000, "end": 0x555555555000, "offset": 0},
        {"start": 0x900000000000, "end": 0x900000001000, "offset": 0},
    ]
    assert elf.load_bias_from_mappings(bad) is None
    assert elf.load_bias_from_mappings([]) is None


def test_invalid_and_truncated_elf_raises() -> None:
    with pytest.raises(ElfError):
        ElfFile.from_bytes(b"not an elf at all")
    with pytest.raises(ElfError):
        ElfFile.from_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 40)
    with pytest.raises(ElfError):
        ElfFile.from_path("/nonexistent/path/libfoo.so")
