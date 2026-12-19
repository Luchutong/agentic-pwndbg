"""Unit tests for symbol-free heap inspection and ELF loader matching."""

from __future__ import annotations

import json

import pytest

from agentic_pwndbg.bridge import heap_nosym
from agentic_pwndbg.server import elf_inspect


class MemoryImage:
    def __init__(self, start=0x555555760000, size=0x1000, ptrsize=8, endian="little"):
        self.start = start
        self.data = bytearray(size)
        self.ptrsize = ptrsize
        self.endian = endian
        self.reads = []

    @property
    def end(self):
        return self.start + len(self.data)

    def read(self, addr, size):
        self.reads.append((addr, size))
        if not self.start <= addr <= addr + size <= self.end:
            raise OSError("Unmapped memory")
        return memoryview(self.data)[addr - self.start : addr - self.start + size]

    def write(self, addr, data):
        offset = addr - self.start
        self.data[offset : offset + len(data)] = data

    def word(self, addr, value, width=None):
        self.write(addr, value.to_bytes(width or self.ptrsize, self.endian))

    def header(self, addr, size, prev_size=0):
        self.word(addr, prev_size)
        self.word(addr + self.ptrsize, size)

    def tcache_bin(self, idx, count, head, width=2):
        struct = self.start + 2 * self.ptrsize
        self.word(struct + width * idx, count, width)
        self.word(struct + width * 64 + self.ptrsize * idx, head)


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("2.31", (2, 31)),
        ("2.39-0ubuntu8.12", (2, 39)),
        ("2.3.4", (2, 3)),
        ("bad", None),
        (None, None),
    ],
)
def test_parse_glibc_minor(label, expected):
    assert heap_nosym.parse_glibc_minor(label) == expected


@pytest.mark.parametrize(
    ("ptrsize", "endian", "padding", "size", "width", "version", "safe_linking"),
    [
        (8, "little", 0, 0x250, 1, "2.29", False),
        (8, "little", 0x10, 0x290, 2, "2.39-0ubuntu8.12", True),
        (4, "big", 0, 0x188, 2, "2.31", False),
    ],
)
def test_detect_tcache_struct(ptrsize, endian, padding, size, width, version, safe_linking):
    memory = MemoryImage(ptrsize=ptrsize, endian=endian)
    chunk = memory.start + padding
    memory.header(chunk, size | 1)

    assert heap_nosym.detect_tcache_struct(
        memory.read, memory.start, memory.end, ptrsize=ptrsize, endian=endian, glibc_version=version
    ) == {
        "chunk_addr": chunk,
        "struct_addr": chunk + 2 * ptrsize,
        "chunk_size": size,
        "num_bins": 64,
        "count_width": width,
        "safe_linking": safe_linking,
    }


def test_inspect_tcache_checks_only_first_chunk():
    memory = MemoryImage()
    memory.header(memory.start, 0x21)
    memory.header(memory.start + 0x20, 0x291)

    assert heap_nosym.inspect_tcache(memory.read, memory.start, memory.end) == {
        "found": False,
        "bins": [],
        "anomalies": [],
        "entry_map": {},
    }


@pytest.mark.parametrize("version", ["2.31", "2.33", "2.39-0ubuntu8.12", None])
def test_inspect_tcache_reads_plain_and_safe_linked_lists(version):
    memory = MemoryImage()
    struct = memory.start + 0x10
    first, second = memory.start + 0x2A0, memory.start + 0x2D0
    memory.header(memory.start, 0x291)
    memory.tcache_bin(1, 2, first)
    safe_linking = version != "2.31"
    key = 0x12345 if version == "2.39-0ubuntu8.12" else struct
    for addr, successor in [(first, second), (second, 0)]:
        memory.word(addr, successor ^ (addr >> 12) if safe_linking else successor)
        memory.word(addr + 8, key)

    result = heap_nosym.inspect_tcache(
        memory.read, memory.start, memory.end, glibc_version=version, include_empty=True
    )

    assert json.loads(json.dumps(result)) == result
    assert result["found"] and result["anomalies"] == []
    assert result["safe_linking"] is (None if version is None else safe_linking)
    assert len(result["bins"]) == 64 and result["non_empty_count"] == 1
    assert result["bins"][-1]["chunk_size"] == "0x410"
    chain = result["bins"][1]["chain"]
    assert [node["next_decoded"] for node in chain] == [hex(second), "0x0"]
    assert chain[0]["key_matches_tcache"] is (key == struct)
    assert result["entry_map"][hex(second)]["position"] == 1
    assert heap_nosym.tcache_user_addr_map(result) == {
        first: {"idx": 1, "chunk_size": "0x30"},
        second: {"idx": 1, "chunk_size": "0x30"},
    }
    assert heap_nosym.safe_link_decode(first, int(chain[0]["next_raw"], 16)) == (
        second if safe_linking else second ^ (first >> 12)
    )


def test_inspect_tcache_count_anomalies_and_truncation():
    memory = MemoryImage()
    first, second = memory.start + 0x260, memory.start + 0x280
    memory.header(memory.start, 0x251)
    memory.tcache_bin(0, 0, first, width=1)
    memory.tcache_bin(1, 4, second, width=1)
    memory.word(first, second)
    for addr in (first, second):
        memory.word(addr + 8, memory.start + 0x10)

    full = heap_nosym.inspect_tcache(memory.read, memory.start, memory.end, glibc_version="2.29")
    assert full["anomalies"] == [
        {
            "type": "count_zero_with_nonnull_entry",
            "idx": 0,
            "chunk_size": "0x20",
            "count": 0,
            "entry": hex(first),
            "message": "tcache count is 0 while entries[idx] still holds a non-NULL "
            "pointer (malloc will skip tcache)",
        },
        {
            "type": "count_chain_mismatch",
            "idx": 1,
            "chunk_size": "0x30",
            "count": 4,
            "actual_len": 1,
        },
    ]
    limited = heap_nosym.inspect_tcache(
        memory.read, memory.start, memory.end, glibc_version="2.29", max_chain=1
    )
    assert limited["anomalies"] == full["anomalies"]
    assert len(limited["bins"][0]["chain"]) == 1

    memory.tcache_bin(0, 4, first, width=1)
    limited = heap_nosym.inspect_tcache(
        memory.read, memory.start, memory.end, glibc_version="2.29", max_chain=1
    )
    assert limited["anomalies"] == full["anomalies"][1:]


def test_inspect_tcache_corrupt_links_are_bounded():
    memory = MemoryImage()
    bad_head = memory.start + 0x2A1
    memory.header(memory.start, 0x291)
    memory.tcache_bin(0, 1, bad_head)
    memory.tcache_bin(1, 1, memory.end)
    memory.word(bad_head, bad_head)

    result = heap_nosym.inspect_tcache(memory.read, memory.start, memory.end, glibc_version="2.31")

    assert [anomaly["type"] for anomaly in result["anomalies"]] == [
        "unaligned_entry",
        "key_mismatch",
        "cycle_detected",
        "unreadable_entry",
        "count_chain_mismatch",
    ]
    assert all(addr + size <= memory.end for addr, size in memory.reads)


@pytest.fixture
def sample_heap():
    memory = MemoryImage(size=0x3E0)
    tcache, cached, arena_free, in_use, top = (
        memory.start + offset for offset in (0, 0x290, 0x2B0, 0x2E0, 0x320)
    )
    for addr, size in zip(
        (tcache, cached, arena_free, in_use, top), (0x291, 0x21, 0x31, 0x40, 0xC1), strict=True
    ):
        memory.header(addr, size)
    user_addr = cached + 0x10
    memory.tcache_bin(0, 1, user_addr)
    memory.word(user_addr, user_addr >> 12)
    memory.word(user_addr + 8, tcache + 0x10)
    memory.write(in_use + 0x10, b"sample\x00")
    tcache_info = heap_nosym.inspect_tcache(
        memory.read, memory.start, memory.end, glibc_version="2.33"
    )
    return memory, tcache_info, cached, arena_free, in_use, top


def test_walk_heap_chunks_labels_and_paginates(sample_heap):
    memory, tcache_info, cached, arena_free, in_use, top = sample_heap

    def walk(**kwargs):
        return heap_nosym.walk_heap_chunks(
            memory.read, memory.start, memory.end, tcache_info=tcache_info, **kwargs
        )

    result = walk()
    assert result["mode"] == "heuristic_nosym"
    assert result["total_scanned"] == result["returned"] == 5
    assert [chunk["status"] for chunk in result["chunks"]] == [
        "tcache_struct",
        "tcache_free",
        "arena_free",
        "in_use",
        "top_chunk",
    ]
    page = walk(start_addr=cached, offset=1, limit=2, max_scan=3)
    assert page["total_scanned"] == 3
    assert [chunk["addr"] for chunk in page["chunks"]] == [hex(arena_free), hex(in_use)]
    assert page["chunks"][1]["preview_hex"] == (b"sample" + b"\x00" * 10).hex()
    assert result["chunks"][-1]["addr"] == hex(top)


def test_heap_walk_stops_at_invalid_size_and_bounds_top_preview():
    memory = MemoryImage(size=0x19)
    assert heap_nosym.walk_heap_chunks(memory.read, memory.start, memory.end)["chunks"] == []

    memory.header(memory.start, 0x101)
    truncated_top = heap_nosym.walk_heap_chunks(memory.read, memory.start, memory.end)
    assert truncated_top["chunks"][0]["is_top_chunk"]
    assert truncated_top["chunks"][0]["preview_hex"] == "00" * 9
    assert all(addr + size <= memory.end for addr, size in memory.reads)


def test_inspect_chunk_at_accepts_cached_user_data_pointer(sample_heap):
    memory, tcache_info, cached, _, in_use, _ = sample_heap
    chunk = heap_nosym.inspect_chunk_at(
        memory.read, cached + 0x10, memory.start, memory.end, tcache_info=tcache_info
    )
    assert chunk["addr"] == hex(cached)
    assert chunk["user_data_addr"] == hex(cached + 0x10)
    assert (
        chunk["note"]
        == "Address matches tcache user-data pointer; showing chunk header at addr - 0x10"
    )
    assert chunk["flags"] == {"prev_inuse": True, "is_mmapped": False, "non_main_arena": False}
    assert chunk["tcache_bin_idx"] == 0 and chunk["status"] == "tcache_free"
    assert chunk["key_matches_tcache"] is True and chunk["key"] == tcache_info["struct_addr"]
    assert chunk["fd_decoded"] == "0x0" and chunk["fd_raw"] != "0x0"
    allocated = heap_nosym.inspect_chunk_at(memory.read, in_use, heap_end=memory.end)
    assert allocated["user_data_ascii"] == "sample" + "." * 26
    assert "error" in heap_nosym.inspect_chunk_at(memory.read, memory.end, heap_end=memory.end)


def test_diff_heap_snapshots_matches_addresses_and_indices():
    old_chunk = {"addr": "0x10", "status": "in_use", "preview_hex": "7a"}
    new_chunk = {**old_chunk, "status": "tcache_free", "preview_hex": "00"}
    removed, added = {"addr": "0x30"}, {"addr": "0x40"}
    old_bin, new_bin = {"idx": 1, "count": 0}, {"idx": 1, "count": 1}
    old = {"chunks": [old_chunk, removed], "tcache": {"bins": [old_bin]}}
    new = {"chunks": [added, new_chunk], "tcache": {"bins": [new_bin, {"idx": 2, "count": 1}]}}

    assert heap_nosym.diff_heap_snapshots(old, new) == {
        "added_chunks": [added],
        "removed_chunks": [removed],
        "changed_chunks": [
            {
                "addr": "0x10",
                "changes": {
                    "status": {"old": "in_use", "new": "tcache_free"},
                    "preview_hex": {"old": "7a", "new": "00"},
                },
            }
        ],
        "tcache_changes": [
            {"idx": 1, "old": old_bin, "new": new_bin},
            {"idx": 2, "old": None, "new": {"idx": 2, "count": 1}},
        ],
    }


def test_scan_pointer_table_finds_interior_aliases_and_dangling_slots():
    memory = MemoryImage(start=0x1000, size=40, ptrsize=4, endian="big")
    for slot, ptr in enumerate([0x2010, 0x2014, 0x2020, 0x2040, 0]):
        memory.word(memory.start + slot * 8 + 4, ptr)
    chunks = [
        {"addr": "0x2000", "real_size": "0x20", "status": "tcache_free"},
        {"addr": "0x2020", "real_size": "0x20", "status": "arena_free"},
    ]

    result = heap_nosym.scan_pointer_table(
        memory.read,
        memory.start,
        6,
        stride=8,
        field_offset=4,
        chunks=chunks,
        ptrsize=4,
        endian="big",
    )

    assert result["aliases"] == [{"chunk_addr": "0x2000", "slots": [0, 1]}]
    assert [item["slot"] for item in result["dangling"]] == [0, 1, 2]
    assert result["entries"][1]["chunk_offset"] == "0x14"
    assert "chunk_addr" not in result["entries"][3]
    assert result["entries"][4]["ptr"] == "0x0"
    assert result["entries"][5]["error"]


def _install_libc(directory, *, with_loader=False):
    directory.mkdir(parents=True)
    libc = directory / "libc.so.6"
    libc.touch()
    if with_loader:
        (directory / "ld-linux-x86-64.so.2").touch()
    return libc


def test_extract_libc_version_str_from_release_directory_and_binary(tmp_path, monkeypatch):
    named = _install_libc(tmp_path / "glibc-2.31-0ubuntu9.9_amd64" / "lib")
    unnamed = _install_libc(tmp_path / "unnamed")
    fallback = _install_libc(tmp_path / "fallback")

    def run_tool(*args):
        if args == ("strings", unnamed):
            return "GNU C Library (Ubuntu GLIBC 2.39-0ubuntu8.12) stable release version 2.39."
        if args == ("readelf", "-V", "-W", fallback):
            return "Version definition section\n  Name: GLIBC_2.39  Flags: none"
        return None

    monkeypatch.setattr(elf_inspect, "_run_tool", run_tool)
    assert elf_inspect.extract_libc_version_str(named) == "2.31-0ubuntu9.9"
    assert elf_inspect.extract_libc_version_str(unnamed) == "2.39-0ubuntu8.12"
    assert elf_inspect.extract_libc_version_str(fallback) == "2.39"
    assert elf_inspect.extract_libc_version_str(tmp_path / "missing") is None


def test_find_matching_loader_prioritizes_full_label_and_local_install(tmp_path, monkeypatch):
    libc = _install_libc(tmp_path / "target" / "2.31-0ubuntu9.9")
    root = tmp_path / "available"
    other_minor = _install_libc(root / "2.32", with_loader=True)
    patch = _install_libc(root / "2.31-0ubuntu9.18", with_loader=True)
    exact = _install_libc(root / "2.31-0ubuntu9.9", with_loader=True)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(elf_inspect, "_SYSTEM_LIBRARY_DIRS", ())
    monkeypatch.setattr(elf_inspect, "_run_tool", lambda *args: None)
    loader_name = "ld-linux-x86-64.so.2"

    def match():
        return elf_inspect.find_matching_loader(libc.parent, extra_dirs=[str(root)])

    result = match()
    assert result["loader_match"] == "exact"
    assert result["ld_path"] == str(exact.with_name(loader_name))
    assert result["libc_path"] == str(libc) and result["glibc_version"] == (2, 31)
    assert result["libc_version"] == "2.31-0ubuntu9.9"

    local_loader = libc.with_name(loader_name)
    local_loader.touch()
    assert elf_inspect.find_matching_loader(libc)["ld_path"] == str(local_loader)
    local_loader.unlink()
    exact.with_name(loader_name).unlink()

    result = match()
    assert result["loader_match"] == "abi_compatible_patch_diff"
    assert result["ld_path"] == str(patch.with_name(loader_name))
    assert all(label in result["note"] for label in ("ABI", libc.parent.name, patch.parent.name))
    patch.with_name(loader_name).unlink()
    assert other_minor.with_name(loader_name).is_file()
    result = match()
    assert result["loader_match"] == "not_found" and result["ld_path"] is None


@pytest.mark.parametrize(
    ("release", "expected"),
    [
        (None, "exact"),
        ("2.31-0ubuntu9.9", "exact"),
        ("2.31-0ubuntu9.18", "abi_compatible_patch_diff"),
        ("2.39", "mismatch"),
        ("unversioned", "unknown"),
    ],
)
def test_check_glibc_compatibility_reports_explicit_or_colocated_loader(
    tmp_path, monkeypatch, release, expected
):
    libc = _install_libc(tmp_path / "libc" / "2.31-0ubuntu9.9", with_loader=True)
    target = tmp_path / "target"
    target.touch()
    loader = libc.with_name("ld-linux-x86-64.so.2")
    if release is not None:
        loader = tmp_path / "ld" / release / loader.name
        loader.parent.mkdir(parents=True)
        loader.touch()

    def run_tool(*args):
        if args[:2] == ("readelf", "-h"):
            return "ELF Header:\n  Class: ELF64\n  Data: little endian\n  Machine: AMD x86-64\n"
        if args[:2] == ("readelf", "-V"):
            section = "needs" if args[-1] == target else "definition"
            return f"Version {section} section\n  Name: GLIBC_2.31  Flags: none"
        return None

    monkeypatch.setattr(elf_inspect, "_run_tool", run_tool)
    result = elf_inspect.check_glibc_compatibility(
        target, str(libc.parent), ld_path=loader if release is not None else None
    )
    assert result["selected_libc"] == str(libc)
    assert result["compatible"], result["warnings"]
    assert result["loader_path"] == str(loader)
    assert result["loader_match"] == expected and result["loader_note"]


def test_get_elf_symbol_info_prefers_defined_default_version(tmp_path, monkeypatch):
    path = tmp_path / "libc.so.6"
    symbols = """
       1: 0000000000000000    0 FUNC GLOBAL DEFAULT UND example
       2: 0000000000000030   16 FUNC GLOBAL DEFAULT  10 example@GLIBC_2.2.5 (2)
       3: 0000000000000040   24 FUNC WEAK   DEFAULT  10 example@@GLIBC_2.34
       4: 0000000000000050 0x20 OBJECT LOCAL DEFAULT  11 example_data
    """

    def run_tool(*args):
        assert args == ("readelf", "-s", "-W", path)
        return symbols

    monkeypatch.setattr(elf_inspect, "_run_tool", run_tool)
    assert elf_inspect.get_elf_symbol_info(path, "example") == {
        "name": "example",
        "value": "0x40",
        "size": 24,
        "type": "FUNC",
        "bind": "WEAK",
    }
    assert elf_inspect.get_elf_symbol_info(path, "example@GLIBC_2.2.5")["size"] == 16
    assert elf_inspect.get_elf_symbol_info(path, "example_data")["size"] == 32
    assert elf_inspect.get_elf_symbol_info(path, "ex") is None
