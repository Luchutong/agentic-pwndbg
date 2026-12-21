"""Unit tests for GNU Build-IDs, separate debuginfo, and symbol-free heap inspection."""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from agentic_pwndbg.bridge import heap_nosym
from agentic_pwndbg.elf_reader import ElfFile, extract_build_id
from agentic_pwndbg.server import elf_inspect

_BUILD_ID_HEX = "a1b2c3d4e5"
_BUILD_ID = bytes.fromhex(_BUILD_ID_HEX)
_LIBC = Path("/lib/x86_64-linux-gnu/libc.so.6")


def _note(order, owner, kind, desc):
    return (
        struct.pack(f"{order}III", len(owner), len(desc), kind)
        + owner
        + bytes(-len(owner) % 4)
        + desc
        + bytes(-len(desc) % 4)
    )


def _elf_image(
    build_id=_BUILD_ID, *, bits=64, endian="little", carrier="segment", debug=None, notes=None
):
    order = "<" if endian == "little" else ">"
    is_64 = bits == 64
    ehsize, phsize, shsize = (64, 56, 64) if is_64 else (52, 32, 40)
    if notes is None:
        # Include odd-sized notes with the wrong type or owner before the Build-ID.
        notes = _note(order, b"GNU\x00", 1, b"abcde") + _note(order, b"XY\x00", 3, b"x")
        if build_id is not None:
            notes += _note(order, b"GNU\x00", 3, build_id)

    has_segment = carrier == "segment"
    note_offset = ehsize + (phsize if has_segment else 0)
    body = bytearray()
    if has_segment:
        if is_64:
            ph = struct.pack(f"{order}IIQQQQQQ", 4, 4, note_offset, 0, 0, len(notes), len(notes), 4)
        else:
            ph = struct.pack(f"{order}IIIIIIII", 4, note_offset, 0, 0, len(notes), len(notes), 4, 4)
        body.extend(ph)
    body.extend(notes)

    section_headers = bytearray()
    shoff = shnum = shstrndx = 0
    if carrier == "section" or debug:
        strings = bytearray(b"\x00")
        section_headers.extend(bytes(shsize))
        section_fmt = f"{order}{'IIQQQQIIQQ' if is_64 else 'IIIIIIIIII'}"

        def add_section(name, kind, offset, size, alignment):
            section_headers.extend(
                struct.pack(section_fmt, len(strings), kind, 0, 0, offset, size, 0, 0, alignment, 0)
            )
            strings.extend(name.encode() + b"\x00")

        if carrier == "section":
            add_section(".note.gnu.build-id", 7, note_offset, len(notes), 4)
        if debug:
            add_section(debug, 1, ehsize + len(body), 4, 1)
            body.extend(b"data")
        shstrndx = len(section_headers) // shsize
        add_section(".shstrtab", 3, ehsize + len(body), len(strings) + len(".shstrtab") + 1, 1)
        body.extend(strings)
        body.extend(bytes(-len(body) % (8 if is_64 else 4)))
        shoff = ehsize + len(body)
        shnum = len(section_headers) // shsize

    ident = b"\x7fELF" + bytes((2 if is_64 else 1, 1 if order == "<" else 2, 1)) + bytes(9)
    header_fmt = f"{order}{'HHIQQQIHHHHHH' if is_64 else 'HHIIIIIHHHHHH'}"
    header = struct.pack(
        header_fmt,
        3,
        62 if is_64 else 3,
        1,
        0,
        ehsize if has_segment else 0,
        shoff,
        0,
        ehsize,
        phsize,
        int(has_segment),
        shsize,
        shnum,
        shstrndx,
    )
    return ident + header + body + section_headers


def _write_elf(path, *args, **kwargs):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_elf_image(*args, **kwargs))
    return path


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("endian", ["little", "big"])
@pytest.mark.parametrize("carrier", ["segment", "section"])
def test_synthetic_build_id(tmp_path, bits, endian, carrier):
    path = _write_elf(tmp_path / "image", bits=bits, endian=endian, carrier=carrier)
    elf = ElfFile.from_path(path)

    assert (elf.bits, elf.endian) == (bits, endian)
    assert elf.build_id == extract_build_id(str(path)) == _BUILD_ID_HEX


def test_system_libc_build_id_matches_readelf():
    if not _LIBC.is_file() or shutil.which("readelf") is None:
        pytest.skip("System x86-64 libc and readelf are required")
    output = subprocess.check_output(
        ["readelf", "-n", _LIBC], text=True, env={**os.environ, "LC_ALL": "C"}
    )
    expected = re.search(r"Build ID:\s*([0-9a-fA-F]+)", output)
    assert expected is not None
    assert ElfFile.from_path(_LIBC).build_id == extract_build_id(_LIBC) == expected[1].lower()
    assert elf_inspect.inspect_elf_file(_LIBC)["build_id"] == expected[1].lower()


def test_missing_invalid_and_truncated_build_id(tmp_path):
    invalid = tmp_path / "invalid"
    invalid.write_bytes(b"not ELF")
    no_id = _write_elf(tmp_path / "no_id", None)
    truncated = struct.pack("<III", 4, 20, 3) + b"GNU\x00short"
    unterminated = _note("<", b"GNU", 3, _BUILD_ID)
    for path in (tmp_path / "missing", invalid, no_id, tmp_path):
        assert extract_build_id(path) is None
    assert ElfFile.from_path(no_id).build_id is None
    assert ElfFile.from_bytes(_elf_image(notes=truncated)).build_id is None
    assert ElfFile.from_bytes(_elf_image(notes=unterminated)).build_id is None
    assert ElfFile.from_bytes(_elf_image()[:-1]).build_id is None


def test_inspect_elf_reports_build_id_without_readelf(tmp_path, monkeypatch):
    binary = _write_elf(tmp_path / "binary")
    monkeypatch.setattr(elf_inspect, "_run_tool", lambda *args: None)
    assert elf_inspect.inspect_elf_file(binary)["build_id"] == _BUILD_ID_HEX
    assert elf_inspect.inspect_elf_file(tmp_path / "missing")["build_id"] is None


@pytest.fixture
def debug_search(tmp_path, monkeypatch):
    home = tmp_path / "home"
    build_id_dir = tmp_path / "usr/lib/debug/.build-id"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(elf_inspect, "_BUILD_ID_DEBUG_DIR", build_id_dir)
    monkeypatch.setattr(elf_inspect, "_SYSTEM_LIBRARY_DIRS", ())
    return home, build_id_dir


def _debug_match(path, *, build_id=_BUILD_ID_HEX, method="exact_build_id"):
    return {"path": str(path.resolve()), "build_id": build_id, "match": method}


def test_debuginfo_search_priority(tmp_path, debug_search):
    home, build_id_dir = debug_search
    binary = _write_elf(tmp_path / "copy/libc.so.6")
    _write_elf(binary.parent / ".debug/libc.so.6", b"other", debug=".debug_info")
    colocated = _write_elf(binary.parent / ".debug/libc-2.23.so", debug=".debug_info")
    adjacent = _write_elf(binary.parent / "debug/libc.so.6", debug=".symtab")
    above = _write_elf(tmp_path / ".debug/libc.so.6.debug", debug=".debug_info")
    standard = _write_elf(build_id_dir / "a1/b2c3d4e5.debug", debug=".debug_info")
    glibc = _write_elf(
        home / "glibc-all-in-one/libs/2.23/.debug/libc-2.23.so",
        carrier="section",
        debug=".debug_info",
    )

    for candidate in (colocated, adjacent, above, standard, glibc):
        assert elf_inspect.find_matching_debuginfo(binary) == _debug_match(candidate)
        candidate.unlink()
    assert elf_inspect.find_matching_debuginfo(binary) is None


def test_debuginfo_uses_extra_dirs_and_rejects_duplicates(tmp_path, debug_search):
    binary = _write_elf(tmp_path / "copy/libc.so.6", debug=".symtab")
    debug_dir = binary.parent / ".debug"
    debug_dir.mkdir()
    (debug_dir / binary.name).symlink_to(binary)
    (debug_dir / "hardlink.debug").hardlink_to(binary)
    (debug_dir / "invalid.debug").write_bytes(b"not ELF")
    _write_elf(debug_dir / "stripped.debug")
    _write_elf(binary.parent / "debug/libc.so.6", debug=".symtab")
    assert elf_inspect.find_matching_debuginfo(binary) is None

    extra = tmp_path / "extra"
    candidate = _write_elf(extra / "2.23/debug/symbols.elf", debug=".zdebug_info")
    assert elf_inspect.find_matching_debuginfo(binary, [str(extra)]) == _debug_match(candidate)


def test_debuginfo_filename_fallback_is_exact_and_colocated(tmp_path, debug_search):
    binary = _write_elf(tmp_path / "copy/libc.so.6", None)
    _write_elf(binary.parent / "debug/libc.so.6", None, debug=".debug_info")
    _write_elf(binary.parent / ".debug/libc-2.23.so", None, debug=".debug_info")
    assert elf_inspect.find_matching_debuginfo(binary) is None
    colocated = _write_elf(binary.parent / ".debug/libc.so.6", None, debug=".debug_info")
    assert elf_inspect.find_matching_debuginfo(binary) == _debug_match(
        colocated, build_id=None, method="colocated_filename"
    )


def test_list_available_libcs_reports_build_id_and_colocated_file(tmp_path, debug_search):
    root = tmp_path / "installs"
    libc = _write_elf(root / "2.23/libc-2.23.so")
    alias = libc.with_name("libc.so.6")
    alias.symlink_to(libc.name)
    symbols = _write_elf(libc.parent / ".debug/libc-2.23.so", debug=".debug_info")
    without_symbols = _write_elf(root / "2.31/libc.so.6", None)

    entries = [
        entry
        for entry in elf_inspect.list_available_libcs([str(root)])
        if Path(entry["dir"]).is_relative_to(root)
    ]
    assert entries == [
        {
            "dir": str(libc.parent),
            "libc": str(alias),
            "ld": None,
            "version": "2.23",
            "build_id": _BUILD_ID_HEX,
            "debug_symbols": str(symbols),
        },
        {
            "dir": str(without_symbols.parent),
            "libc": str(without_symbols),
            "ld": None,
            "version": "2.31",
            "build_id": None,
            "debug_symbols": None,
        },
    ]


@pytest.mark.parametrize(
    ("version", "supported"),
    [("2.23", False), ("2.25", False), ("2.26", True), ("2.31", True), (None, True), ("?", True)],
)
def test_has_tcache_support(version, supported):
    assert heap_nosym.has_tcache_support(version) is supported


def test_inspect_tcache_skips_pre_tcache_heap():
    def unexpected_read(addr, size):
        pytest.fail(f"Attempted to read {size} bytes at {addr:#x}")

    assert heap_nosym.inspect_tcache(unexpected_read, 0x200000, 0x201000, glibc_version="2.23") == {
        "found": False,
        "supported": False,
        "has_tcache": False,
        "bins": [],
        "anomalies": [],
        "entry_map": {},
    }


class ArenaImage:
    def __init__(self, top_offset, *, ptrsize=8, endian="little"):
        self.ptrsize = ptrsize
        self.endian = endian
        self.alignment = 2 * ptrsize
        self.heap_start = 0x200000
        self.heap_end = self.heap_start + 0x1000
        # An unaligned mapping places the top pointer across the 64 KiB scan boundary.
        self.rw_start = 0x600003
        self.rw_end = 0x612000
        self.top_slot = 0x610000
        self.arena = self.top_slot - top_offset
        self.top = self.heap_start + 0x800
        self.unsorted = self.heap_start + 0x100
        self.reads = []
        self.regions = {
            self.heap_start: bytearray(self.heap_end - self.heap_start),
            self.rw_start: bytearray(self.rw_end - self.rw_start),
        }
        self.word(self.top + ptrsize, 0x801)
        self.word(self.top_slot, self.top)
        self.word(self.top_slot + ptrsize, self.unsorted)
        for idx in range(1, 127):
            self.bin(idx, self.sentinel(idx))
        self.bin(1, self.unsorted)
        self.word(self.unsorted + self.alignment, self.sentinel(1))
        self.word(self.unsorted + self.alignment + ptrsize, self.sentinel(1))
        # An earlier aligned top pointer has no valid bin array.
        self.word(0x600100, self.top)

    def sentinel(self, idx):
        return self.top_slot + (idx - 1) * self.alignment

    def bin(self, idx, value):
        fd_addr = self.sentinel(idx) + self.alignment
        self.word(fd_addr, value)
        self.word(fd_addr + self.ptrsize, value)

    def _data(self, addr, size):
        for start, data in self.regions.items():
            if start <= addr <= addr + size <= start + len(data):
                return memoryview(data)[addr - start : addr - start + size]
        raise OSError("Unmapped memory")

    def word(self, addr, value):
        self._data(addr, self.ptrsize)[:] = value.to_bytes(self.ptrsize, self.endian)

    def read(self, addr, size):
        self.reads.append((addr, size))
        return self._data(addr, size)

    def locate(self, **kwargs):
        return heap_nosym.locate_main_arena_nosym(
            self.read,
            self.heap_start,
            self.heap_end,
            ptrsize=self.ptrsize,
            endian=self.endian,
            **kwargs,
        )

    def result(self, method):
        return {
            "main_arena": hex(self.arena),
            "main_arena_int": self.arena,
            "method": method,
            "top_chunk": {"addr": hex(self.top), "size": "0x800"},
        }


@pytest.mark.parametrize(
    ("version", "top_offset", "hook_delta"),
    [("2.23", 0x58, 0x10), ("2.31", 0x60, 0x20), ("2.31", 0x60, -0x18), (None, 0x58, 0x10)],
)
def test_locate_main_arena_from_malloc_hook(version, top_offset, hook_delta):
    memory = ArenaImage(top_offset)
    arena = memory.locate(
        glibc_version=version, rw_segments=[], malloc_hook_addr=memory.arena - hook_delta
    )
    assert arena == memory.result("malloc_hook_anchor")
    if version == "2.23":
        assert (
            memory.locate(
                glibc_version=version,
                rw_segments=[(memory.rw_start, memory.rw_end)],
                malloc_hook_addr=memory.arena - hook_delta,
                top_chunk_addr=memory.top,
            )
            == arena
        )
        assert (memory.rw_start, 0x10000) not in memory.reads
        bins = heap_nosym.inspect_arena_bins(
            memory.read, arena["main_arena_int"], glibc_version=version
        )
        assert bins["top_chunk"] == arena["top_chunk"]
        assert bins["bins"]["unsortedbin"] == {
            "all": {"fd_chain": [hex(memory.unsorted)], "bk_chain": [hex(memory.unsorted)]}
        }
        assert bins["non_empty_bins"] == {
            "fastbins": 0,
            "unsortedbin": 1,
            "smallbins": 0,
            "largebins": 0,
        }


@pytest.mark.parametrize(
    ("version", "top_offset", "ptrsize", "endian"),
    [
        ("2.23", 0x58, 8, "little"),
        ("2.31", 0x60, 8, "little"),
        ("2.39", 0x60, 8, "little"),
        ("2.39", 0x34, 4, "big"),
        (None, 0x60, 8, "little"),
    ],
)
def test_locate_main_arena_from_top_pointer_scan(version, top_offset, ptrsize, endian):
    memory = ArenaImage(top_offset, ptrsize=ptrsize, endian=endian)
    assert memory.locate(
        glibc_version=version,
        rw_segments=[
            (0x1000000, 0x1400001),
            (0x400000, 0x401000),
            (memory.rw_start, memory.rw_end),
        ],
        malloc_hook_addr=0x400100,
        top_chunk_addr=memory.top,
    ) == memory.result("top_chunk_scan")
    assert (memory.rw_start, 0x10000) in memory.reads
    assert (memory.rw_start + 0x10000, memory.rw_end - memory.rw_start - 0x10000) in memory.reads
    assert all(size <= 0x10000 and addr < 0x1000000 for addr, size in memory.reads)


@pytest.mark.parametrize(
    ("valid_bins", "empty_bins", "matches"),
    [(5, 5, False), (6, 3, True), (7, 2, False), (8, 0, True)],
)
def test_locate_main_arena_validates_sampled_bin_pointers(valid_bins, empty_bins, matches):
    memory = ArenaImage(0x60)
    for i, idx in enumerate((1, 2, 3, 4, 10, 20, 40, 64)):
        value = memory.sentinel(idx) if i < empty_bins else memory.unsorted if i < valid_bins else 0
        memory.bin(idx, value)
    assert memory.locate(
        glibc_version="2.39",
        rw_segments=[(memory.rw_start, memory.rw_end)],
        top_chunk_addr=memory.top,
    ) == (memory.result("top_chunk_scan") if matches else None)


@pytest.mark.parametrize("invalid", ["top", "remainder", "small_size", "large_size", "known_top"])
def test_locate_main_arena_rejects_invalid_top_metadata(invalid):
    memory = ArenaImage(0x58)
    known_top = memory.top
    if invalid == "top":
        memory.word(memory.top_slot, memory.heap_end)
    elif invalid == "remainder":
        memory.word(memory.top_slot + 8, memory.heap_end)
    elif invalid == "small_size":
        memory.word(memory.top + 8, 0x9)
    elif invalid == "large_size":
        memory.word(memory.top + 8, 0x1811)
    else:
        known_top += 0x10
    assert (
        memory.locate(
            glibc_version="2.23",
            rw_segments=[],
            malloc_hook_addr=memory.arena - 0x10,
            top_chunk_addr=known_top,
        )
        is None
    )


@pytest.mark.parametrize(
    ("version", "top_offset", "ptrsize", "endian"),
    [
        ("2.23", 0x58, 8, "little"),
        ("2.27", 0x60, 8, "little"),
        ("2.39", 0x60, 8, "little"),
        ("2.43", 0x08, 8, "little"),
        ("2.43", 0x08, 4, "little"),
        ("2.39", 0x34, 4, "big"),
        (None, 0x60, 8, "little"),
    ],
)
def test_locate_main_arena_from_bin_sentinel_scan(version, top_offset, ptrsize, endian):
    """bin_sentinel_scan must locate main_arena with exact alignment without malloc_hook or top_chunk_addr."""
    memory = ArenaImage(top_offset, ptrsize=ptrsize, endian=endian)
    # Deliberately omit both malloc_hook_addr and top_chunk_addr while unsortedbin is non-empty!
    found = memory.locate(
        glibc_version=version,
        rw_segments=[(memory.rw_start, memory.rw_end)],
        malloc_hook_addr=None,
        top_chunk_addr=None,
    )
    assert found == memory.result("bin_sentinel_scan")
    if version == "2.43":
        bins = heap_nosym.inspect_arena_bins(
            memory.read,
            found["main_arena_int"],
            glibc_version="2.43",
            ptrsize=ptrsize,
            endian=endian,
        )
        assert bins["top_chunk"] == found["top_chunk"]
        assert bins["bins"]["fastbins"] == {}
        assert bins["bins"]["unsortedbin"] == {
            "all": {"fd_chain": [hex(memory.unsorted)], "bk_chain": [hex(memory.unsorted)]}
        }



def test_v053_symbolic_bins_strip_sentinel_and_zero_terminator(monkeypatch):
    """Symbolic bin serialization must strip only the exact circular-bin sentinel and trailing 0x0."""
    import importlib
    import sys
    import types

    monkeypatch.setitem(sys.modules, "gdb", types.ModuleType("gdb"))
    sys.modules.pop("agentic_pwndbg.bridge.pwndbg_adapter", None)
    pwn = importlib.import_module("agentic_pwndbg.bridge.pwndbg_adapter")

    arena_addr = 0x7FFFF7BC4B20
    bin_head = arena_addr + 0x58
    other_arena_field = arena_addr + 0x120
    chunk_a = 0x7FFFF7E28000
    chunk_b = 0x7FFFF7E28200

    class _FakeBin:
        def __init__(self, fd_chain, bk_chain=None, count=None, is_corrupted=False):
            self.fd_chain = fd_chain
            self.bk_chain = bk_chain
            self.count = count
            self.is_corrupted = is_corrupted

    unsorted = types.SimpleNamespace(
        bins={
            "all": _FakeBin(
                fd_chain=[chunk_a, bin_head, 0],
                bk_chain=[chunk_a, bin_head, 0],
            ),
            "empty_circ": _FakeBin(fd_chain=[bin_head, 0], bk_chain=[bin_head, 0]),
            "damaged_other_field": _FakeBin(fd_chain=[other_arena_field, 0]),
        }
    )
    ser, trunc = pwn._serialize_bins_collection(
        unsorted,
        include_empty=False,
        sentinel_resolver=lambda _k: bin_head,
    )
    assert trunc is False
    assert ser == {
        "all": {
            "fd_chain": [hex(chunk_a)],
            "bk_chain": [hex(chunk_a)],
        },
        # Non-matching arena field pointer must NOT be silently dropped!
        "damaged_other_field": {
            "fd_chain": [hex(other_arena_field)],
        },
    }

    # Singly-linked tcache/fastbin strips trailing 0x0
    tcache = types.SimpleNamespace(
        bins={
            0x20: _FakeBin(fd_chain=[chunk_a, chunk_b, 0], count=2),
            0x30: _FakeBin(fd_chain=[0], count=0),
        }
    )
    ser_tc, _ = pwn._serialize_bins_collection(tcache, include_empty=False)
    assert ser_tc == {
        "0x20": {
            "fd_chain": [hex(chunk_a), hex(chunk_b)],
            "count": 2,
        }
    }

    # Corrupted bins must preserve raw chains untouched for diagnostics
    corrupted = types.SimpleNamespace(
        bins={
            "all": _FakeBin(
                fd_chain=[chunk_a, 0x4141414141414141, bin_head, 0],
                is_corrupted=True,
            )
        }
    )
    ser_bad, _ = pwn._serialize_bins_collection(
        corrupted,
        include_empty=False,
        sentinel_resolver=lambda _k: bin_head,
    )
    assert ser_bad["all"]["corrupted"] is True
    assert ser_bad["all"]["fd_chain"] == [
        hex(chunk_a),
        "0x4141414141414141",
        hex(bin_head),
        "0x0",
    ]
    assert pwn._is_stdin_read_frame("__GI___libc_read") is True
    assert pwn._is_stdin_read_frame("read") is True
    assert pwn._is_stdin_read_frame("start_thread") is False
    assert pwn._is_stdin_read_frame("pthread_cond_wait") is False
    sys.modules.pop("agentic_pwndbg.bridge.pwndbg_adapter", None)


def test_v053_mcp_tool_schemas_are_portable_and_documented():
    """MCP tools/list schemas must avoid const/mixed-anyOf and declare debug_scenario step fields + debug_run.until."""
    import asyncio
    import json

    from agentic_pwndbg.server.mcp_server import (
        ScenarioStep,
        _coerce_auto_continue,
        _coerce_auto_run,
        _coerce_save_snapshot,
        create_mcp_server,
    )

    mcp, _ = create_mcp_server()
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}

    for name, tool in tools.items():
        raw_schema = json.dumps(tool.input_schema)
        assert '"const":' not in raw_schema, f"{name} schema unexpectedly contains JSON Schema const"
        for prop_name, prop in tool.input_schema.get("properties", {}).items():
            if "anyOf" in prop:
                non_null = [x.get("type") for x in prop["anyOf"] if x.get("type") != "null"]
                assert len(non_null) <= 1, f"{name}.{prop_name} has mixed anyOf: {prop}"

    start_auto_run = tools["debug_start"].input_schema["properties"]["auto_run"]
    assert start_auto_run["type"] == "string"
    assert start_auto_run["default"] == "false"
    assert set(start_auto_run["enum"]) == {"false", "until_stdin", "run", "start", "starti"}

    io_ac = tools["debug_io"].input_schema["properties"]["auto_continue"]
    assert io_ac["type"] == "string"
    assert io_ac["default"] == "auto"
    assert set(io_ac["enum"]) == {"auto", "true", "false"}

    run_until = tools["debug_run"].input_schema["properties"]["until"]
    assert "waiting_stdin" in run_until.get("description", "")

    scen_schema = tools["debug_scenario"].input_schema
    assert "$defs" in scen_schema and "ScenarioStep" in scen_schema["$defs"]
    step_props = scen_schema["$defs"]["ScenarioStep"]["properties"]
    for expected_field in (
        "op",
        "data",
        "text",
        "encoding",
        "expect_text",
        "timeout_ms",
        "auto_continue",
        "expression",
        "equals_hex",
    ):
        assert expected_field in step_props

    # Backward-compatible coercion & literal label preservation
    assert _coerce_auto_run(True) == "until_stdin"
    assert _coerce_auto_run(False) == "false"
    assert _coerce_auto_continue(True) == "true"
    assert _coerce_auto_continue(False) == "false"
    assert _coerce_save_snapshot(True) == ""
    assert _coerce_save_snapshot(False) is None
    assert _coerce_save_snapshot("true") == "true"
    assert _coerce_save_snapshot("1") == "1"
    parsed_step = ScenarioStep.model_validate(
        {
            "op": "assert_mem",
            "address": 0x602000,
            "equals_hex": "deadbeef",
            "auto_continue": False,
            "custom_key": 1,
        }
    )
    dumped = parsed_step.model_dump(exclude_none=True)
    assert dumped["address"] == "0x602000"
    assert dumped["equals_hex"] == "deadbeef"
    assert dumped["auto_continue"] == "false"
    assert dumped["custom_key"] == 1
    assert ScenarioStep.model_validate({"op": "send", "data": 1}).data == "1"
    assert ScenarioStep.model_validate({"data": "missing_op"}).op is None

