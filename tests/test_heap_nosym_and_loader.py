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
    memory = MemoryImage(size=0x2000, ptrsize=ptrsize, endian=endian)
    chunk = memory.start + padding
    memory.header(chunk, size | 1)
    memory.header(memory.start + 0x1000, 0x21)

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
    if version == "2.39-0ubuntu8.12":
        assert chain[0]["key_type"] == "random_tcache_key"
        assert chain[0]["key_nonzero"] is True
        assert "key_matches_tcache" not in chain[0]
    else:
        assert chain[0]["key_type"] == "tcache_struct_ptr"
        assert chain[0]["key_matches_tcache"] is True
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


@pytest.mark.parametrize("use_vma_starts", [False, True])
def test_multi_vma_heap_skips_leading_zero_page(use_vma_starts):
    alignment_page = MemoryImage(start=0x7FFFF7FFE000)
    memory = MemoryImage(start=0x7FFFF7FFF000, size=0x21000)
    table = MemoryImage(start=0x600000, size=16)
    cached, allocated, top = (memory.start + offset for offset in (0x290, 0x2B0, 0x2E0))
    memory.header(memory.start, 0x291)
    memory.header(cached, 0x21)
    memory.header(allocated, 0x31)
    memory.header(top, (memory.end - top) | 1)
    cached_user, allocated_user = cached + 0x10, allocated + 0x10
    memory.tcache_bin(0, 1, cached_user)
    memory.word(cached_user + 8, memory.start + 0x10)
    table.word(table.start, cached_user)
    table.word(table.start + 8, allocated_user)

    def read(addr, size):
        for mapping in (alignment_page, memory, table):
            if mapping.start <= addr < mapping.end:
                return mapping.read(addr, size)
        raise OSError("Unmapped memory")

    vma_starts = [alignment_page.start, memory.start] if use_vma_starts else None
    tcache = heap_nosym.inspect_tcache(
        read, alignment_page.start, memory.end, glibc_version="2.31", vma_starts=vma_starts
    )
    assert tcache["found"]
    assert tcache["chunk_addr"] == hex(memory.start)
    assert tcache["struct_addr"] == hex(memory.start + 0x10)
    assert tcache["bins"][0]["chain"][0]["addr"] == hex(cached_user)

    for info in (None, tcache):
        walked = heap_nosym.walk_heap_chunks(
            read, alignment_page.start, memory.end, tcache_info=info, vma_starts=vma_starts
        )
        assert walked["heap_start"] == hex(alignment_page.start)
        assert walked["effective_heap_start"] == hex(memory.start)
        assert [chunk["addr"] for chunk in walked["chunks"]] == [
            hex(addr) for addr in (memory.start, cached, allocated, top)
        ]
    assert [chunk["status"] for chunk in walked["chunks"]] == [
        "tcache_struct",
        "tcache_free",
        "in_use",
        "top_chunk",
    ]

    pointers = heap_nosym.scan_pointer_table(read, table.start, 2, chunks=walked["chunks"])
    assert [(entry["chunk_addr"], entry["chunk_status"]) for entry in pointers["entries"]] == [
        (hex(cached), "tcache_free"),
        (hex(allocated), "in_use"),
    ]
    assert pointers["dangling"] == [
        {
            "slot": 0,
            "ptr": hex(cached_user),
            "chunk_addr": hex(cached),
            "chunk_status": "tcache_free",
        }
    ]


def test_effective_heap_start_checks_vma_starts_beyond_page_scan():
    memory = MemoryImage(size=0x4000)
    far_vma = memory.start + 0x3000
    memory.header(memory.start, 0x40000)
    memory.header(far_vma, 0x291)

    find_start = heap_nosym.find_effective_heap_start
    assert find_start(memory.read, memory.start, memory.end, max_pages=2) == memory.start
    assert (
        find_start(
            memory.read, memory.start, memory.end, vma_starts=[memory.end, far_vma], max_pages=2
        )
        == far_vma
    )
    memory.header(memory.start, 0x251)
    assert (
        find_start(memory.read, memory.start, memory.end, vma_starts=[far_vma], max_pages=2)
        == memory.start
    )
    assert all(memory.start <= addr <= addr + size <= memory.end for addr, size in memory.reads)


@pytest.mark.parametrize(
    ("version", "fastbins_off"), [(None, 0x10), ("2.26", 0x08), ("2.31", 0x10), ("2.39", 0x10)]
)
def test_inspect_arena_bins(version, fastbins_off):
    memory = MemoryImage()
    arena = memory.start
    top, fast, unsorted = (arena + offset for offset in (0x900, 0xE00, 0xE20))
    top_slot = arena + fastbins_off + 0x50
    sentinel = top_slot
    memory.word(top_slot, top)
    memory.word(top_slot + 8, unsorted)
    memory.header(top, 0x101)
    memory.word(arena + fastbins_off, fast)
    memory.header(fast, 0x21)
    memory.word(fast + 0x10, (fast + 0x10) >> 12 if version == "2.39" else 0)
    memory.header(unsorted, 0x421)
    for addr, value in (
        (sentinel + 0x10, unsorted),
        (sentinel + 0x18, unsorted),
        (unsorted + 0x10, sentinel),
        (unsorted + 0x18, sentinel),
    ):
        memory.word(addr, value)
    # A correctly initialized empty bin points to its own sentinel in both directions.
    memory.word(sentinel + 0x20, sentinel + 0x10)
    memory.word(sentinel + 0x28, sentinel + 0x10)

    result = heap_nosym.inspect_arena_bins(memory.read, arena, glibc_version=version)

    assert result == {
        "main_arena": hex(arena),
        "top_chunk": {"addr": hex(top), "size": "0x100"},
        "last_remainder": hex(unsorted),
        "non_empty_bins": {"fastbins": 1, "unsortedbin": 1, "smallbins": 0, "largebins": 0},
        "bins": {
            "fastbins": {"0x20": {"fd_chain": [hex(fast)]}},
            "unsortedbin": {"all": {"fd_chain": [hex(unsorted)], "bk_chain": [hex(unsorted)]}},
            "smallbins": {},
            "largebins": {},
        },
    }
    assert (fast + 0x10, 8) in memory.reads
    assert all(memory.start <= addr <= addr + size <= memory.end for addr, size in memory.reads)


def test_inspect_arena_bins_bounds_and_filters_chains():
    memory = MemoryImage()
    arena = memory.start
    small, large, next_large = (arena + offset for offset in (0x880, 0x8A0, 0x8C0))
    for index, head in ((63, small), (64, large), (127, small)):
        fd = arena + 0x70 + (index - 1) * 0x10
        memory.word(fd, head)
        memory.word(fd + 8, head)
    memory.word(small + 0x10, small)
    memory.word(small + 0x18, memory.end)
    memory.word(large + 0x10, next_large)
    memory.word(large + 0x18, arena + 0x60 + 63 * 0x10)
    memory.word(next_large + 0x10, large)

    result = heap_nosym.inspect_arena_bins(memory.read, arena)
    assert result["bins"]["smallbins"] == {
        "0x3f0": {"fd_chain": [hex(small)], "bk_chain": [hex(small)]}
    }
    assert result["bins"]["largebins"] == {
        "0x40": {"fd_chain": [hex(large), hex(next_large)], "bk_chain": [hex(large)]}
    }
    memory.reads.clear()
    limited = heap_nosym.inspect_arena_bins(
        memory.read, arena, bin_types=["largebins"], max_chain=1
    )
    assert limited["bins"]["largebins"]["0x40"]["fd_chain"] == [hex(large)]
    assert (small + 0x10, 8) not in memory.reads
    assert (next_large + 0x10, 8) not in memory.reads

    # Shorthand/singular aliases should normalize cleanly to canonical bin names
    aliased = heap_nosym.inspect_arena_bins(
        memory.read, arena, bin_types=["smallbin", "large", "unsorted"], max_chain=1
    )
    assert aliased["bins"]["smallbins"] == {
        "0x3f0": {"fd_chain": [hex(small)], "bk_chain": [hex(small)]}
    }
    assert aliased["bins"]["largebins"]["0x40"]["fd_chain"] == [hex(large)]


def test_normalize_bin_types_aliases_and_validation():
    assert heap_nosym.normalize_bin_types(None) == list(heap_nosym.CANONICAL_BIN_TYPES)
    assert heap_nosym.normalize_bin_types(["all"]) == list(heap_nosym.CANONICAL_BIN_TYPES)
    assert heap_nosym.normalize_bin_types(
        ["unsorted", "fastbin", "smallbin", "largebin", "tcachebin"]
    ) == ["tcache", "fastbins", "unsortedbin", "smallbins", "largebins"]
    assert heap_nosym.normalize_bin_types(["FAST", "Unsorted_Bin", "small-bins"]) == [
        "fastbins",
        "unsortedbin",
        "smallbins",
    ]
    assert heap_nosym.normalize_bin_types(["tcache"], allowed=heap_nosym.ARENA_BIN_TYPES) == []
    with pytest.raises(ValueError, match="Unknown bin_types"):
        heap_nosym.normalize_bin_types(["unsorted", "not_a_real_bin"])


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
    assert chunk["key_type"] == "tcache_struct_ptr"
    assert chunk["key_matches_tcache"] is True and chunk["key"] == tcache_info["struct_addr"]
    assert chunk["fd_decoded"] == "0x0" and chunk["fd_raw"] != "0x0"
    allocated = heap_nosym.inspect_chunk_at(memory.read, in_use, heap_end=memory.end)
    assert allocated["user_data_ascii"] == "sample" + "." * 26
    assert "error" in heap_nosym.inspect_chunk_at(memory.read, memory.end, heap_end=memory.end)


@pytest.mark.parametrize("key", [0, 0x229133493191A135])
def test_glibc_239_tcache_reports_random_key(key):
    memory = MemoryImage()
    cached = memory.start + 0x290
    user = cached + 0x10
    memory.header(memory.start, 0x291)
    memory.header(cached, 0x21)
    memory.tcache_bin(0, 1, user)
    memory.word(user, user >> 12)
    memory.word(user + 8, key)

    tcache = heap_nosym.inspect_tcache(memory.read, memory.start, memory.end, glibc_version="2.39")
    chunk = heap_nosym.inspect_chunk_at(
        memory.read, cached, memory.start, memory.end, tcache_info=tcache, glibc_version="2.39"
    )
    for entry in (tcache["bins"][0]["chain"][0], chunk):
        assert entry["key"] == hex(key)
        assert entry["key_type"] == "random_tcache_key"
        assert entry["key_nonzero"] is bool(key)
        assert "key_matches_tcache" not in entry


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


@pytest.mark.parametrize("use_libc_dir", [False, True])
def test_find_matching_loader_in_sibling_directory(tmp_path, monkeypatch, use_libc_dir):
    release = tmp_path / "2.31-0ubuntu9.9"
    libc = _install_libc(release / "lib")
    loader = release / "loader" / "ld-linux-x86-64.so.2"
    loader.parent.mkdir()
    loader.touch()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(elf_inspect, "_SYSTEM_LIBRARY_DIRS", ())
    monkeypatch.setattr(elf_inspect, "_run_tool", lambda *args: None)

    result = elf_inspect.find_matching_loader(libc.parent if use_libc_dir else libc)

    assert result["loader_match"] == "exact"
    assert result["libc_path"] == str(libc)
    assert result["ld_path"] == str(loader)


@pytest.mark.parametrize("root_name", ["how2heap", "glibc-all-in-one", ".cache/glibc"])
def test_loader_discovery_scans_broader_default_roots(tmp_path, monkeypatch, root_name):
    root = tmp_path / root_name
    library = _install_libc(root / "2.31" / "package" / "usr" / "lib", with_loader=True)
    loader = library.with_name("ld-linux-x86-64.so.2")
    _install_libc(library.parent / "too-deep", with_loader=True)
    alias = root / "alias"
    alias.mkdir()
    (alias / library.name).symlink_to(library)
    (alias / loader.name).symlink_to(loader)
    target = _install_libc(tmp_path / "target" / "2.31")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(elf_inspect, "_SYSTEM_LIBRARY_DIRS", ())
    monkeypatch.setattr(elf_inspect, "_run_tool", lambda *args: None)

    entries = elf_inspect.list_available_libcs()
    assert [entry["libc"] for entry in entries if entry["libc"].startswith(str(root))] == [
        str(library)
    ]
    assert elf_inspect.find_matching_loader(target)["ld_path"] == str(loader)


def test_list_available_libcs_keeps_symlinked_default_install_root(tmp_path, monkeypatch):
    installs = tmp_path / "installations"
    libc = _install_libc(installs / "2.31", with_loader=True)
    root = tmp_path / "how2heap"
    root.mkdir()
    (root / "glibc_versions").symlink_to(installs, target_is_directory=True)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(elf_inspect, "_SYSTEM_LIBRARY_DIRS", ())

    assert any(entry["libc"] == str(libc) for entry in elf_inspect.list_available_libcs())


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
    assert result["loader_path"] == str(loader)
    assert result["loader_match"] == expected and result["loader_note"]
    if expected == "mismatch":
        assert not result["compatible"]
        assert result["loader_note"] in result["warnings"]
    else:
        assert result["compatible"], result["warnings"]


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


def test_glibc_243_delayed_76_bin_num_slots_tcache_and_walk():
    """glibc >= 2.42 uses 76 bins, countdown num_slots[], and delayed tcache_init after user chunks."""
    memory = MemoryImage(size=0x2000, ptrsize=8, endian="little")
    # Three user chunks allocated BEFORE tcache_perthread_struct is lazily created on first free().
    chunk_a = memory.start
    chunk_b = chunk_a + 0x30
    chunk_c = chunk_b + 0x50
    tcache_chunk = chunk_c + 0x20
    top_chunk = tcache_chunk + 0x300

    memory.header(chunk_a, 0x31)
    memory.header(chunk_b, 0x51)
    memory.header(chunk_c, 0x21)
    memory.header(tcache_chunk, 0x301)  # 76-bin tcache_perthread_struct on 64-bit
    memory.header(top_chunk, (memory.end - top_chunk) | 1)

    struct_addr = tcache_chunk + 0x10
    entries_offset = 76 * 2  # 152 (0x98), 8-byte aligned
    # Initialize all 76 num_slots to mp_.tcache_count = 7
    for idx in range(76):
        memory.word(struct_addr + idx * 2, 7, width=2)

    # Free chunk_b (size 0x50 -> tc_idx 3): num_slots[3] decrements 7 -> 6, entries[3] = user_b
    user_b = chunk_b + 0x10
    memory.word(struct_addr + 3 * 2, 6, width=2)
    memory.word(struct_addr + entries_offset + 3 * 8, user_b)
    memory.word(user_b, 0 ^ (user_b >> 12))  # safe-linked NULL
    memory.word(user_b + 8, 0xCAFEBABE12345678)  # random tcache_key

    # Disabled bin (num_slots == 0, head == NULL) must report count == 0 without anomaly
    memory.word(struct_addr + 70 * 2, 0, width=2)

    tcache = heap_nosym.inspect_tcache(
        memory.read,
        memory.start,
        memory.end,
        glibc_version="2.43-2ubuntu2.8",
        include_empty=False,
    )
    assert tcache["found"] is True
    assert tcache["chunk_addr"] == hex(tcache_chunk)
    assert tcache["struct_addr"] == hex(struct_addr)
    assert tcache["num_bins"] == 76
    assert tcache["uses_num_slots"] is True
    assert tcache["max_slots"] == 7
    assert tcache["safe_linking"] is True
    assert tcache["anomalies"] == []
    assert tcache["non_empty_count"] == 1
    assert len(tcache["bins"]) == 1
    assert tcache["bins"][0]["idx"] == 3
    assert tcache["bins"][0]["chunk_size"] == "0x50"
    assert tcache["bins"][0]["count"] == 1
    assert tcache["bins"][0]["chain"][0]["addr"] == hex(user_b)

    # include_empty=True exposes all 76 bins including logarithmic large bins
    full = heap_nosym.inspect_tcache(
        memory.read,
        memory.start,
        memory.end,
        glibc_version="2.43",
        include_empty=True,
    )
    assert len(full["bins"]) == 76
    assert full["bins"][63]["chunk_size"] == "0x410"
    assert full["bins"][64]["chunk_size"] == "0x420..0x7f0"
    assert full["bins"][65]["chunk_size"] == "0x800..0xff0"

    # walk_heap_chunks must NOT skip chunks allocated before delayed tcache_perthread_struct
    walked = heap_nosym.walk_heap_chunks(
        memory.read,
        memory.start,
        memory.end,
        tcache_info=tcache,
    )
    assert [c["addr"] for c in walked["chunks"]] == [
        hex(chunk_a),
        hex(chunk_b),
        hex(chunk_c),
        hex(tcache_chunk),
        hex(top_chunk),
    ]
    assert [c["status"] for c in walked["chunks"]] == [
        "in_use",
        "tcache_free",
        "in_use",
        "tcache_struct",
        "top_chunk",
    ]


def test_glibc_243_delayed_tcache_32bit():
    memory = MemoryImage(start=0x56558000, size=0x1000, ptrsize=4, endian="little")
    chunk_a = memory.start
    tcache_chunk = chunk_a + 0x20
    memory.header(chunk_a, 0x21)
    memory.header(tcache_chunk, 0x1D1)  # 76-bin tcache on 32-bit
    struct_addr = tcache_chunk + 8
    for idx in range(76):
        memory.word(struct_addr + idx * 2, 7, width=2)

    layout = heap_nosym.detect_tcache_struct(
        memory.read, memory.start, memory.end, glibc_version="2.43", ptrsize=4, endian="little"
    )
    assert layout is not None
    assert layout["chunk_addr"] == tcache_chunk
    assert layout["num_bins"] == 76
    assert layout["uses_num_slots"] is True


def test_glibc_243_version_filtering_high_tunable_and_all_occupied_bins():
    # 1. On glibc 2.43, an ordinary 0x290 first user chunk must NOT mask a delayed 0x300 tcache.
    memory = MemoryImage(size=0x2000, ptrsize=8, endian="little")
    user_290 = memory.start
    tcache_chunk = user_290 + 0x290
    memory.header(user_290, 0x291)
    memory.header(tcache_chunk, 0x301)
    struct_addr = tcache_chunk + 0x10
    for idx in range(76):
        memory.word(struct_addr + idx * 2, 2048, width=2)  # high tunable tcache_count > 1024

    res = heap_nosym.inspect_tcache(
        memory.read, memory.start, memory.end, glibc_version="2.43"
    )
    assert res["found"] is True
    assert res["chunk_addr"] == hex(tcache_chunk)
    assert res["max_slots"] == 2048
    assert res["anomalies"] == []

    # 2. On glibc 2.39, a 0x300 chunk must NOT be misidentified as a 76-bin tcache.
    mem239 = MemoryImage(size=0x1000, ptrsize=8, endian="little")
    mem239.header(mem239.start, 0x301)
    assert (
        heap_nosym.detect_tcache_struct(
            mem239.read, mem239.start, mem239.end, glibc_version="2.39"
        )
        is None
    )

    # 3. All 76 bins occupied (1 entry each, num_slots == 6) infers max_slots == 7 with zero anomalies.
    mem_full = MemoryImage(size=0x4000, ptrsize=8, endian="little")
    tc_full = mem_full.start + 0x20
    mem_full.header(mem_full.start, 0x21)
    mem_full.header(tc_full, 0x301)
    s_addr = tc_full + 0x10
    entries_off = 76 * 2
    for idx in range(76):
        entry = tc_full + 0x300 + idx * 0x20 + 0x10
        mem_full.word(s_addr + idx * 2, 6, width=2)
        mem_full.word(s_addr + entries_off + idx * 8, entry)
        mem_full.word(entry, 0 ^ (entry >> 12))
        mem_full.word(entry + 8, 0xDEADBEEF)

    full_res = heap_nosym.inspect_tcache(
        mem_full.read, mem_full.start, mem_full.end, glibc_version="2.43"
    )
    assert full_res["found"] is True
    assert full_res["max_slots"] == 7
    assert full_res["non_empty_count"] == 76
    assert full_res["anomalies"] == []
    assert all(b["count"] == 1 for b in full_res["bins"])

    # 4. i386 with 16-byte MALLOC_ALIGNMENT labels bin 63..64 accurately.
    mem_i386 = MemoryImage(start=0x56558000, size=0x1000, ptrsize=4, endian="little")
    mem_i386.header(mem_i386.start, 0x1D1)
    for idx in range(76):
        mem_i386.word(mem_i386.start + 8 + idx * 2, 7, width=2)
    i386_res = heap_nosym.inspect_tcache(
        mem_i386.read,
        mem_i386.start,
        mem_i386.end,
        glibc_version="2.43",
        ptrsize=4,
        include_empty=True,
        malloc_alignment=16,
    )
    assert i386_res["bins"][63]["chunk_size"] == "0x400"
    assert i386_res["bins"][64]["chunk_size"] == "0x410..0x7f0"
