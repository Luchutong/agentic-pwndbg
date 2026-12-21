"""Read glibc heap metadata from a debugger or an offline memory image."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from typing import Any

_NUM_BINS = 64
_NUM_BINS_LARGE = 76  # glibc >= 2.42: TCACHE_SMALL_BINS (64) + TCACHE_LARGE_BINS (12)
_CHUNK_FLAGS = 7
_ReadMemory = Callable[[int, int], bytes]

CANONICAL_BIN_TYPES: tuple[str, ...] = (
    "tcache",
    "fastbins",
    "unsortedbin",
    "smallbins",
    "largebins",
)
ARENA_BIN_TYPES: tuple[str, ...] = (
    "fastbins",
    "unsortedbin",
    "smallbins",
    "largebins",
)
_BIN_TYPE_ALIASES: dict[str, str] = {
    "tcache": "tcache",
    "tcachebin": "tcache",
    "tcachebins": "tcache",
    "fast": "fastbins",
    "fastbin": "fastbins",
    "fastbins": "fastbins",
    "unsorted": "unsortedbin",
    "unsortedbin": "unsortedbin",
    "unsortedbins": "unsortedbin",
    "small": "smallbins",
    "smallbin": "smallbins",
    "smallbins": "smallbins",
    "large": "largebins",
    "largebin": "largebins",
    "largebins": "largebins",
}


def normalize_bin_types(
    bin_types: list[str] | None,
    *,
    allowed: tuple[str, ...] = CANONICAL_BIN_TYPES,
) -> list[str]:
    """Normalize heap `bin_types` aliases to canonical names and reject unknown entries."""
    if not bin_types:
        return list(allowed)
    selected: set[str] = set()
    unknown: list[str] = []
    for raw in bin_types:
        key = re.sub(r"[\s_-]+", "", str(raw).strip().lower())
        if key == "all":
            selected.update(allowed)
            continue
        canonical = _BIN_TYPE_ALIASES.get(key)
        if canonical is None:
            unknown.append(str(raw))
        elif canonical in allowed:
            selected.add(canonical)
    if unknown:
        raise ValueError(
            f"Unknown bin_types: {unknown!r}. Valid values: "
            "tcache, fastbins (or fast/fastbin), unsortedbin (or unsorted), "
            "smallbins (or small/smallbin), largebins (or large/largebin), all."
        )
    return [name for name in allowed if name in selected]


def parse_glibc_minor(glibc_version: str | None) -> tuple[int, int] | None:
    """Extract the major and minor version from a glibc release label."""
    match = re.match(r"\s*(\d+)\.(\d+)", glibc_version or "")
    if match is None:
        return None
    return int(match[1]), int(match[2])


def has_tcache_support(glibc_version: str | None) -> bool:
    """Return whether the glibc release can have a tcache."""
    version = parse_glibc_minor(glibc_version)
    return version is None or version >= (2, 26)


def safe_link_decode(entry_addr: int, raw_next: int) -> int:
    """Decode a free-list pointer stored at entry_addr."""
    return raw_next ^ (entry_addr >> 12)


def _read(read_memory: _ReadMemory, addr: int, length: int) -> bytes | None:
    if length == 0:
        return b""
    try:
        data = bytes(read_memory(addr, length))
    except Exception:
        # Debuggers and offline readers use different exceptions for missing memory.
        return None
    return data if len(data) == length else None


def _read_header(
    read_memory: _ReadMemory, addr: int, ptrsize: int, endian: str
) -> tuple[int, int] | None:
    data = _read(read_memory, addr, 2 * ptrsize)
    if data is None:
        return None
    return int.from_bytes(data[:ptrsize], endian), int.from_bytes(data[ptrsize:], endian)


def find_effective_heap_start(
    read_memory: _ReadMemory,
    heap_start: int,
    heap_end: int,
    *,
    vma_starts: list[int] | None = None,
    ptrsize: int = 8,
    endian: str = "little",
    max_pages: int = 16,
) -> int:
    """Find the first plausible chunk header across heap mapping boundaries."""
    alignment = 2 * ptrsize
    pages = range(heap_start + 0x1000, min(heap_start + (max_pages + 1) * 0x1000, heap_end), 0x1000)
    candidates = dict.fromkeys((heap_start, *(vma_starts or ()), *pages))
    for addr in candidates:
        if not heap_start <= addr <= heap_end - alignment:
            continue
        header = _read_header(read_memory, addr, ptrsize, endian)
        if header is None:
            continue
        size = header[1] & ~_CHUNK_FLAGS
        if size >= alignment and not size % alignment and addr + size <= heap_end:
            return addr
    return heap_start


def _tcache_entries_offset(num_bins: int, count_width: int, ptrsize: int) -> int:
    return (num_bins * count_width + ptrsize - 1) & -ptrsize


def _tcache_chunk_size(num_bins: int, count_width: int, ptrsize: int) -> int:
    alignment = 2 * ptrsize
    struct_size = _tcache_entries_offset(num_bins, count_width, ptrsize) + num_bins * ptrsize
    return (struct_size + ptrsize + alignment - 1) & -alignment


def _looks_like_num_slots_tcache(
    read_memory: _ReadMemory,
    struct_addr: int,
    num_bins: int,
    count_width: int,
    ptrsize: int,
    endian: str,
    heap_start: int,
    heap_end: int,
) -> bool:
    """Verify a delayed-init glibc >= 2.42 tcache_perthread_struct candidate."""
    alignment = 2 * ptrsize
    entries_offset = _tcache_entries_offset(num_bins, count_width, ptrsize)
    data = _read(read_memory, struct_addr, entries_offset + num_bins * ptrsize)
    if data is None:
        return False
    slots = [
        int.from_bytes(data[i * count_width : (i + 1) * count_width], endian)
        for i in range(num_bins)
    ]
    heads = [
        int.from_bytes(data[entries_offset + i * ptrsize : entries_offset + (i + 1) * ptrsize], endian)
        for i in range(num_bins)
    ]
    non_null_heads = []
    for head in heads:
        if head != 0:
            if head % alignment != 0 or not heap_start <= head < heap_end:
                return False
            non_null_heads.append(head)
    empty_pos = [slots[i] for i in range(num_bins) if heads[i] == 0 and slots[i] > 0]
    if len(empty_pos) >= 2:
        mode_slots, mode_freq = Counter(empty_pos).most_common(1)[0]
        if mode_slots == 0 or mode_freq * 2 < len(empty_pos):
            return False
        return all(s <= mode_slots for s in slots)
    if len(empty_pos) == 1:
        cap = empty_pos[0]
        return bool(non_null_heads) and all(s <= cap for s in slots)
    # All bins populated (or disabled): verify at least one readable head with a valid next link.
    if not non_null_heads:
        return False
    for head in non_null_heads[:4]:
        words = _read_header(read_memory, head, ptrsize, endian)
        if words is None:
            return False
        decoded = safe_link_decode(head, words[0])
        if decoded != 0 and not (heap_start <= decoded < heap_end):
            return False
    return True


def detect_tcache_struct(
    read_memory: _ReadMemory,
    heap_start: int,
    heap_end: int,
    *,
    glibc_version: str | None = None,
    ptrsize: int = 8,
    endian: str = "little",
    vma_starts: list[int] | None = None,
    start_addr: int | None = None,
) -> dict[str, Any] | None:
    """Recognize a glibc tcache_perthread_struct (64-bin legacy or 76-bin glibc >= 2.42)."""
    version = parse_glibc_minor(glibc_version)
    if ptrsize not in (4, 8) or (version is not None and version < (2, 26)):
        return None

    alignment = 2 * ptrsize
    size_64_1 = _tcache_chunk_size(_NUM_BINS, 1, ptrsize)
    size_64_2 = _tcache_chunk_size(_NUM_BINS, 2, ptrsize)
    size_large = _tcache_chunk_size(_NUM_BINS_LARGE, 2, ptrsize)

    # Narrow candidate chunk sizes using the known glibc version so ordinary allocations
    # matching another release's tcache size are not misidentified.
    size_specs: dict[int, tuple[int, int, bool]] = {}
    if version is None:
        size_specs[size_64_1] = (_NUM_BINS, 1, False)
        size_specs[size_64_2] = (_NUM_BINS, 2, False)
        size_specs[size_large] = (_NUM_BINS_LARGE, 2, True)
    elif version < (2, 30):
        size_specs[size_64_1] = (_NUM_BINS, 1, False)
    elif version < (2, 42):
        size_specs[size_64_2] = (_NUM_BINS, 2, False)
    else:
        size_specs[size_large] = (_NUM_BINS_LARGE, 2, True)

    def _build_layout(addr: int, real_size: int, spec: tuple[int, int, bool]) -> dict[str, Any]:
        num_bins, count_width, uses_num_slots = spec
        out: dict[str, Any] = {
            "chunk_addr": addr,
            "struct_addr": addr + alignment,
            "chunk_size": real_size,
            "num_bins": num_bins,
            "count_width": count_width,
            "safe_linking": True
            if (uses_num_slots and (version is None or version >= (2, 32)))
            else (version is not None and version >= (2, 32)),
        }
        if uses_num_slots:
            out["uses_num_slots"] = True
        return out

    effective_start = heap_start
    if start_addr is None:
        effective_start = find_effective_heap_start(
            read_memory, heap_start, heap_end, vma_starts=vma_starts, ptrsize=ptrsize, endian=endian
        )
        # An allocation can start a few alignment words into the first mapping.
        starts = (heap_start, effective_start) if effective_start != heap_start else (heap_start,)
    else:
        starts = (start_addr,)
    for base in starts:
        if base < heap_start:
            continue
        for addr in range(base, min(base + 64, heap_end - alignment + 1), alignment):
            header = _read_header(read_memory, addr, ptrsize, endian)
            if header is None:
                break
            if header == (0, 0):
                continue
            size_field = header[1]
            real_size = size_field & ~_CHUNK_FLAGS
            spec = size_specs.get(real_size)
            if spec is None or size_field & 2 or addr + real_size > heap_end:
                break
            if start_addr is None and spec[2] and not _looks_like_num_slots_tcache(
                read_memory,
                addr + alignment,
                spec[0],
                spec[1],
                ptrsize,
                endian,
                heap_start,
                heap_end,
            ):
                break
            return _build_layout(addr, real_size, spec)

    # glibc >= 2.42 lazily initializes tcache on the first free() (tcache_free_init),
    # so the 76-bin tcache_perthread_struct can appear after earlier user allocations.
    if start_addr is None and (version is None or version >= (2, 42)):
        addr = effective_start
        for _ in range(256):
            if not (heap_start <= addr and addr + alignment <= heap_end):
                break
            header = _read_header(read_memory, addr, ptrsize, endian)
            if header is None:
                break
            size_field = header[1]
            real_size = size_field & ~_CHUNK_FLAGS
            if real_size < alignment or real_size % alignment or addr + real_size > heap_end:
                break
            if (
                real_size == size_large
                and not (size_field & 2)
                and _looks_like_num_slots_tcache(
                    read_memory,
                    addr + alignment,
                    _NUM_BINS_LARGE,
                    2,
                    ptrsize,
                    endian,
                    heap_start,
                    heap_end,
                )
            ):
                return _build_layout(addr, real_size, (_NUM_BINS_LARGE, 2, True))
            addr += real_size
    return None


def _next_entry(
    curr: int, raw_next: int, safe_linking: bool | None, heap_start: int, heap_end: int
) -> int:
    decoded = safe_link_decode(curr, raw_next)
    if safe_linking is None:
        # A plain NULL is already terminated. Safe-linked NULL stores curr >> 12.
        safe_linking = bool(
            raw_next
            and not heap_start <= raw_next < heap_end
            and (decoded == 0 or heap_start <= decoded < heap_end)
        )
    return decoded if safe_linking else raw_next


def _tcache_key_fields(
    key: int, struct_addr: int | None, version: tuple[int, int] | None
) -> dict[str, Any]:
    if version is not None and version >= (2, 34):
        return {"key": hex(key), "key_type": "random_tcache_key", "key_nonzero": bool(key)}
    return {
        "key": hex(key),
        "key_type": "tcache_struct_ptr",
        "key_matches_tcache": key == struct_addr,
    }


def inspect_tcache(
    read_memory: _ReadMemory,
    heap_start: int,
    heap_end: int,
    *,
    glibc_version: str | None = None,
    ptrsize: int = 8,
    endian: str = "little",
    include_empty: bool = False,
    max_chain: int = 16,
    vma_starts: list[int] | None = None,
    start_addr: int | None = None,
    malloc_alignment: int | None = None,
) -> dict[str, Any]:
    """Read tcache bins and report inconsistencies in the captured metadata."""
    result: dict[str, Any] = {"found": False, "bins": [], "anomalies": [], "entry_map": {}}
    if not has_tcache_support(glibc_version):
        return {**result, "supported": False, "has_tcache": False}

    layout = detect_tcache_struct(
        read_memory,
        heap_start,
        heap_end,
        glibc_version=glibc_version,
        ptrsize=ptrsize,
        endian=endian,
        vma_starts=vma_starts,
        start_addr=start_addr,
    )
    if layout is None:
        return result

    struct_addr = layout["struct_addr"]
    count_width = layout["count_width"]
    num_bins = int(layout.get("num_bins", _NUM_BINS))
    uses_num_slots = bool(layout.get("uses_num_slots", False))
    entries_offset = _tcache_entries_offset(num_bins, count_width, ptrsize)
    data = _read(read_memory, struct_addr, entries_offset + num_bins * ptrsize)
    if data is None:
        return result

    version = parse_glibc_minor(glibc_version)
    safe_linking = (
        True
        if uses_num_slots and (version is None or version >= (2, 32))
        else (layout["safe_linking"] if version is not None else None)
    )
    bins, anomalies, entry_map = result["bins"], result["anomalies"], result["entry_map"]
    non_empty_count = 0
    alignment = 2 * ptrsize
    step = malloc_alignment if (malloc_alignment and malloc_alignment >= alignment) else alignment
    minsize = max(4 * ptrsize, step)
    max_chain = max(0, max_chain)
    raw_counts = [
        int.from_bytes(data[i * count_width : (i + 1) * count_width], endian)
        for i in range(num_bins)
    ]
    heads = [
        int.from_bytes(data[entries_offset + i * ptrsize : entries_offset + (i + 1) * ptrsize], endian)
        for i in range(num_bins)
    ]
    max_small = (_NUM_BINS - 1) * step + minsize
    large_base_shift = max_small.bit_length()

    def _chunk_size_label(idx: int) -> str:
        if idx < _NUM_BINS:
            return hex(idx * step + minsize)
        if idx == _NUM_BINS:
            return f"{hex(max_small + step)}..{hex((1 << large_base_shift) - step)}"
        low = 1 << (large_base_shift + idx - _NUM_BINS - 1)
        high = (1 << (large_base_shift + idx - _NUM_BINS)) - step
        return f"{hex(low)}..{hex(high)}"

    # Walk all chains first so glibc >= 2.42 capacity inference can fall back to
    # `raw_slots[idx] + len(chain)` when every bin is populated.
    walked_bins: list[tuple[int, dict[str, Any], int, list[dict[str, Any]], bool, bool]] = []
    for idx in range(num_bins):
        bin_info = {"idx": idx, "chunk_size": _chunk_size_label(idx)}
        head = heads[idx]
        curr = head
        chain: list[dict[str, Any]] = []
        visited: set[int] = set()
        truncated = False
        while curr:
            address = hex(curr)
            entry = {**bin_info, "entry": address}
            if curr in visited:
                anomalies.append({"type": "cycle_detected", **entry})
                break
            if len(chain) == max_chain:
                truncated = True
                break
            if curr % alignment:
                anomalies.append({"type": "unaligned_entry", **entry})
            words = None
            if heap_start <= curr and curr + alignment <= heap_end:
                words = _read_header(read_memory, curr, ptrsize, endian)
            if words is None:
                anomalies.append({"type": "unreadable_entry", **entry})
                break

            raw_next, key = words
            next_decoded = _next_entry(curr, raw_next, safe_linking, heap_start, heap_end)
            # The second word became a key in 2.29 and a random value in 2.34.
            if version is None or version >= (2, 29):
                if key == 0 or (version is not None and version < (2, 34) and key != struct_addr):
                    anomalies.append({"type": "key_mismatch", **entry, "key": hex(key)})
            entry_map[address] = {**bin_info, "position": len(chain)}
            chain.append(
                {
                    "addr": address,
                    "next_raw": hex(raw_next),
                    "next_decoded": hex(next_decoded),
                    **_tcache_key_fields(key, struct_addr, version),
                }
            )
            visited.add(curr)
            curr = next_decoded
        reached_null = curr == 0
        walked_bins.append((idx, bin_info, head, chain, truncated, reached_null))

    max_slots: int | None = None
    if uses_num_slots:
        empty_pos = [raw_counts[i] for i in range(num_bins) if heads[i] == 0 and raw_counts[i] > 0]
        if empty_pos:
            max_slots = Counter(empty_pos).most_common(1)[0][0]
        else:
            inferred_caps = [
                raw_counts[idx] + len(chain)
                for idx, _bin_info, head, chain, truncated, reached_null in walked_bins
                if head and not truncated and reached_null
            ]
            if inferred_caps:
                max_slots = Counter(inferred_caps).most_common(1)[0][0]

    for idx, bin_info, head, chain, truncated, _reached_null in walked_bins:
        count_known = True
        if uses_num_slots:
            raw_slot = raw_counts[idx]
            if raw_slot == 0 and head == 0:
                count: int | None = 0
            elif max_slots is not None:
                count = max(0, max_slots - raw_slot)
            else:
                count = None
                count_known = False
        else:
            count = raw_counts[idx]

        if count_known and count is not None:
            if count == 0 and head:
                anomalies.append(
                    {
                        "type": "count_zero_with_nonnull_entry",
                        **bin_info,
                        "count": 0,
                        "entry": hex(head),
                        "message": "tcache count is 0 while entries[idx] still holds a non-NULL "
                        "pointer (malloc will skip tcache)",
                    }
                )
            elif count != len(chain) and not truncated:
                anomalies.append(
                    {
                        "type": "count_chain_mismatch",
                        **bin_info,
                        "count": count,
                        "actual_len": len(chain),
                    }
                )

        if (count or 0) or head:
            non_empty_count += 1
        if include_empty or (count or 0) or head:
            bins.append({**bin_info, "count": count, "entry": hex(head), "chain": chain})

    result.update(
        found=True,
        struct_addr=hex(struct_addr),
        chunk_addr=hex(layout["chunk_addr"]),
        count_width=count_width,
        safe_linking=safe_linking,
        non_empty_count=non_empty_count,
    )
    if uses_num_slots:
        result.update(num_bins=num_bins, uses_num_slots=True, max_slots=max_slots)
    return result


def tcache_user_addr_map(tcache_result: dict[str, Any] | None) -> dict[int, dict[str, Any]]:
    """Index bin membership by integer user-data address."""
    return {
        int(node["addr"], 16): {"idx": bin_info["idx"], "chunk_size": bin_info["chunk_size"]}
        for bin_info in (tcache_result or {}).get("bins", [])
        for node in bin_info["chain"]
    }


def _as_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else value


def _chunk_details(
    read_memory: _ReadMemory,
    addr: int,
    header: tuple[int, int],
    heap_end: int | None,
    ptrsize: int,
    endian: str,
    struct_chunk: int | None,
    tcache_index: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    prev_size, size_field = header
    real_size = size_field & ~_CHUNK_FLAGS
    user_addr = addr + 2 * ptrsize
    flags = {
        "prev_inuse": bool(size_field & 1),
        "is_mmapped": bool(size_field & 2),
        "non_main_arena": bool(size_field & 4),
    }
    next_addr = addr + real_size
    is_top = (
        not flags["is_mmapped"]
        and real_size >= 2 * ptrsize
        and heap_end is not None
        and addr < heap_end <= next_addr
    )
    bin_info = tcache_index.get(user_addr)
    if addr == struct_chunk:
        status = "tcache_struct"
    elif is_top:
        status = "top_chunk"
    elif bin_info is not None:
        status = "tcache_free"
    else:
        successor = None
        if (
            real_size >= 2 * ptrsize
            and not flags["is_mmapped"]
            and (heap_end is None or next_addr + 2 * ptrsize <= heap_end)
        ):
            successor = _read_header(read_memory, next_addr, ptrsize, endian)
        status = "arena_free" if successor is not None and not successor[1] & 1 else "in_use"
    return {
        "addr": hex(addr),
        "user_data_addr": hex(user_addr),
        "prev_size": hex(prev_size),
        "size": hex(size_field),
        "real_size": hex(real_size),
        "flags": flags,
        "prev_inuse": flags["prev_inuse"],
        "is_top_chunk": is_top,
        "in_use": status in ("tcache_struct", "in_use"),
        "status": status,
        "tcache_bin_idx": bin_info["idx"] if status == "tcache_free" else None,
    }


def _read_payload(read_memory: _ReadMemory, user_addr: int, end: int, length: int) -> bytes | None:
    return _read(read_memory, user_addr, max(0, min(length, end - user_addr)))


def walk_heap_chunks(
    read_memory: _ReadMemory,
    heap_start: int,
    heap_end: int,
    *,
    start_addr: int | None = None,
    limit: int = 32,
    offset: int = 0,
    ptrsize: int = 8,
    endian: str = "little",
    tcache_info: dict[str, Any] | None = None,
    max_scan: int = 1024,
    vma_starts: list[int] | None = None,
) -> dict[str, Any]:
    """Walk a bounded range of adjacent ptmalloc chunks and return one page."""
    info = tcache_info or {}
    struct_chunk = _as_int(info["chunk_addr"]) if info.get("chunk_addr") is not None else None
    tcache_index = tcache_user_addr_map(info)
    effective_start = heap_start
    if start_addr is None:
        effective_start = find_effective_heap_start(
            read_memory, heap_start, heap_end, vma_starts=vma_starts, ptrsize=ptrsize, endian=endian
        )
        if struct_chunk is not None and heap_start <= struct_chunk < heap_end:
            eff_hdr = _read_header(read_memory, effective_start, ptrsize, endian)
            eff_size = (eff_hdr[1] & ~_CHUNK_FLAGS) if eff_hdr is not None else 0
            eff_valid = (
                eff_hdr is not None
                and eff_size >= 2 * ptrsize
                and not eff_size % (2 * ptrsize)
                and effective_start + eff_size <= heap_end
            )
            if struct_chunk < effective_start or not eff_valid:
                effective_start = struct_chunk
    addr = start_addr if start_addr is not None else effective_start
    out: list[dict[str, Any]] = []
    scanned = 0
    alignment = 2 * ptrsize
    while heap_start <= addr and addr + alignment <= heap_end and scanned < max_scan:
        header = _read_header(read_memory, addr, ptrsize, endian)
        if header is None:
            break
        real_size = header[1] & ~_CHUNK_FLAGS
        if real_size < alignment:
            break
        next_addr = addr + real_size
        if next_addr > heap_end and header[1] & 2:
            break
        if scanned >= offset and len(out) < limit:
            chunk = _chunk_details(
                read_memory, addr, header, heap_end, ptrsize, endian, struct_chunk, tcache_index
            )
            preview = _read_payload(read_memory, addr + alignment, min(next_addr, heap_end), 16)
            chunk["preview_hex"] = preview.hex() if preview is not None else None
            out.append(chunk)
        scanned += 1
        addr = next_addr

    result = {
        "mode": "heuristic_nosym",
        "heap_start": hex(heap_start),
        "heap_end": hex(heap_end),
        "offset": offset,
        "returned": len(out),
        "total_scanned": scanned,
        "chunks": out,
    }
    if effective_start != heap_start:
        result["effective_heap_start"] = hex(effective_start)
    return result


def inspect_chunk_at(
    read_memory: _ReadMemory,
    addr: int,
    heap_start: int | None = None,
    heap_end: int | None = None,
    *,
    ptrsize: int = 8,
    endian: str = "little",
    tcache_info: dict[str, Any] | None = None,
    safe_linking: bool = False,
    glibc_version: str | None = None,
) -> dict[str, Any]:
    """Inspect a chunk header and its first 32 payload bytes."""
    info = tcache_info or {}
    tcache_index = tcache_user_addr_map(info)
    alignment = 2 * ptrsize
    note = None
    if addr in tcache_index:
        addr -= alignment
        note = f"Address matches tcache user-data pointer; showing chunk header at addr - {alignment:#x}"
    header = None
    if (heap_start is None or addr >= heap_start) and (
        heap_end is None or addr + alignment <= heap_end
    ):
        header = _read_header(read_memory, addr, ptrsize, endian)
    if header is None:
        return {"addr": hex(addr), "error": "Unable to read chunk header"}
    struct_chunk = _as_int(info["chunk_addr"]) if info.get("chunk_addr") is not None else None
    chunk = _chunk_details(
        read_memory, addr, header, heap_end, ptrsize, endian, struct_chunk, tcache_index
    )
    if note is not None:
        chunk["note"] = note

    user_addr = addr + alignment
    end = addr + (header[1] & ~_CHUNK_FLAGS)
    if heap_end is not None:
        end = min(end, heap_end)
    payload = _read_payload(read_memory, user_addr, end, 32)
    if payload is None:
        payload = _read_payload(read_memory, user_addr, end, alignment)
    data = payload or b""
    fd = int.from_bytes(data[:ptrsize], endian) if len(data) >= ptrsize else None
    second = int.from_bytes(data[ptrsize:alignment], endian) if len(data) >= alignment else None
    is_tcache = chunk["status"] == "tcache_free"
    decoded = fd
    if fd is not None and (safe_linking or (is_tcache and info.get("safe_linking"))):
        decoded = safe_link_decode(user_addr, fd)
    elif is_tcache and fd is not None and info.get("safe_linking") is None:
        if heap_start is not None and heap_end is not None:
            decoded = _next_entry(user_addr, fd, None, heap_start, heap_end)
    struct_addr = info.get("struct_addr")
    chunk.update(
        fd_raw=hex(fd) if fd is not None else None,
        fd_decoded=hex(decoded) if decoded is not None else None,
        user_data_hex=data.hex(),
        user_data_ascii="".join(chr(byte) if 32 <= byte < 127 else "." for byte in data),
    )
    if is_tcache and second is not None:
        chunk.update(
            _tcache_key_fields(
                second,
                _as_int(struct_addr) if struct_addr is not None else None,
                parse_glibc_minor(glibc_version),
            )
        )
    else:
        chunk["bk"] = hex(second) if second is not None else None
        chunk.update(key=None, key_matches_tcache=None)
    return chunk


def _walk_bin_chain(
    read_memory: _ReadMemory,
    head: int,
    link_offset: int,
    sentinel: int,
    max_chain: int,
    ptrsize: int,
    endian: str,
    *,
    safe_linking: bool = False,
) -> list[str]:
    chain: list[str] = []
    visited: set[int] = set()
    curr = head
    while curr and curr != sentinel and curr not in visited and len(chain) < max_chain:
        link_addr = curr + link_offset
        data = _read(read_memory, link_addr, ptrsize)
        if data is None:
            break
        chain.append(hex(curr))
        visited.add(curr)
        link = int.from_bytes(data, endian)
        curr = safe_link_decode(link_addr, link) if safe_linking else link
    return chain


def _arena_offsets(
    state_offset: int, ptrsize: int, *, has_fastbins: bool = True
) -> tuple[int | None, int, int]:
    aligned = (state_offset + ptrsize - 1) // ptrsize * ptrsize
    if not has_fastbins:
        return None, aligned, aligned + 2 * ptrsize
    top_offset = aligned + 10 * ptrsize
    return aligned, top_offset, top_offset + 2 * ptrsize


def locate_main_arena_nosym(
    read_memory: _ReadMemory,
    heap_start: int,
    heap_end: int,
    *,
    rw_segments: list[tuple[int, int]],
    glibc_version: str | None = None,
    malloc_hook_addr: int | None = None,
    top_chunk_addr: int | None = None,
    ptrsize: int = 8,
    endian: str = "little",
) -> dict[str, Any] | None:
    """Locate main_arena using a malloc hook or a known top chunk address.

    With an unknown glibc version, prefer the newer layout when both validate
    for the same anchor or pointer slot.
    """
    if ptrsize not in (4, 8) or endian not in ("little", "big") or heap_start >= heap_end:
        return None
    version = parse_glibc_minor(glibc_version)
    alignment = 2 * ptrsize
    # glibc >= 2.43 removed fastbinsY[10] and have_fastchunks, placing `top` right after mutex+flags (offset 8).
    # glibc 2.27..2.42 has mutex+flags+have_fastchunks (12 bytes) before fastbinsY[10]; < 2.27 has 8 bytes.
    if version is not None and version >= (2, 43):
        layouts = [_arena_offsets(8, ptrsize, has_fastbins=False)[1:]]
    elif version is None:
        layouts = [
            _arena_offsets(12, ptrsize)[1:],
            _arena_offsets(8, ptrsize)[1:],
            _arena_offsets(8, ptrsize, has_fastbins=False)[1:],
        ]
    else:
        state_offset = 12 if version >= (2, 27) else 8
        layouts = [_arena_offsets(state_offset, ptrsize)[1:]]

    def _validate_arena(
        candidate_arena: int, top_offset: int, bins_offset: int
    ) -> dict[str, Any] | None:
        if candidate_arena < 0 or candidate_arena % ptrsize:
            return None
        state = _read_header(read_memory, candidate_arena + top_offset, ptrsize, endian)
        if state is None:
            return None
        top_addr, last_remainder = state
        if not heap_start <= top_addr < heap_end:
            return None
        if top_chunk_addr is not None and top_addr != top_chunk_addr:
            return None
        if last_remainder and not heap_start <= last_remainder < heap_end:
            return None
        top_header = _read_header(read_memory, top_addr, ptrsize, endian)
        if top_header is None:
            return None
        real_size = top_header[1] & ~_CHUNK_FLAGS
        if real_size < alignment or top_addr + real_size > heap_end + 0x1000:
            return None

        valid_bins = empty_bins = 0
        for idx in (1, 2, 3, 4, 10, 20, 40, 64):
            fd_addr = candidate_arena + bins_offset + (idx - 1) * alignment
            heads = _read_header(read_memory, fd_addr, ptrsize, endian)
            if heads is None:
                continue
            fd, bk = heads
            sentinel = fd_addr - alignment
            if fd == sentinel and bk == sentinel:
                empty_bins += 1
                valid_bins += 1
            elif heap_start <= fd < heap_end and heap_start <= bk < heap_end:
                valid_bins += 1
        if valid_bins < 6 or (empty_bins < 3 and valid_bins < 8):
            return None
        return {
            "main_arena": hex(candidate_arena),
            "main_arena_int": candidate_arena,
            "top_chunk": {"addr": hex(top_addr), "size": hex(real_size)},
        }

    if malloc_hook_addr is not None:
        hook_offsets = (
            0x10,
            0x20,
            0x08,
            0x18,
            0x28,
            0x30,
            0x40,
            0x48,
            0x50,
            0x60,
            *range(-0x60, 0, 8),
        )
        for hook_offset in hook_offsets:
            candidate = malloc_hook_addr + hook_offset
            for top_offset, bins_offset in layouts:
                if arena := _validate_arena(candidate, top_offset, bins_offset):
                    return {**arena, "method": "malloc_hook_anchor"}

    block_size = 0x10000
    if (
        top_chunk_addr is not None
        and heap_start <= top_chunk_addr < heap_end
        and 0 <= top_chunk_addr < 1 << (8 * ptrsize)
    ):
        needle = top_chunk_addr.to_bytes(ptrsize, endian)
        for start, end in rw_segments:
            if not 0 < end - start <= 4 * 1024 * 1024:
                continue
            tail = b""
            for addr in range(start, end, block_size):
                block = _read(read_memory, addr, min(block_size, end - addr))
                if block is None:
                    tail = b""
                    continue
                data = tail + block
                base = addr - len(tail)
                index = data.find(needle)
                while index != -1:
                    slot = base + index
                    if slot % ptrsize == 0:
                        for top_offset, bins_offset in layouts:
                            if arena := _validate_arena(slot - top_offset, top_offset, bins_offset):
                                return {**arena, "method": "top_chunk_scan"}
                    index = data.find(needle, index + 1)
                # Preserve pointers that straddle a read boundary.
                tail = data[-(ptrsize - 1) :]

    # Fallback: scan RW segments for glibc's circular bin self-sentinel run
    # (`fd == bk == slot_addr - 2 * ptrsize`), which requires neither __malloc_hook
    # nor a pre-walked top chunk pointer.
    checked_arenas: set[tuple[int, int]] = set()
    for start, end in rw_segments:
        if not 0 < end - start <= 4 * 1024 * 1024:
            continue
        tail = b""
        for addr in range(start, end, block_size):
            block = _read(read_memory, addr, min(block_size, end - addr))
            if block is None:
                tail = b""
                continue
            data = tail + block
            base = addr - len(tail)
            first_off = (ptrsize - (base % ptrsize)) % ptrsize
            limit_off = len(data) - alignment
            for off in range(first_off, limit_off + 1, ptrsize):
                slot_addr = base + off
                expected = slot_addr - alignment
                if int.from_bytes(data[off : off + ptrsize], endian) != expected:
                    continue
                if int.from_bytes(data[off + ptrsize : off + alignment], endian) != expected:
                    continue
                # Confirm a cluster of nearby empty circular bins before backtracking.
                neighbor_hits = 0
                for step_idx in range(1, 6):
                    probe = slot_addr + step_idx * alignment
                    heads = _read_header(read_memory, probe, ptrsize, endian)
                    if heads == (probe - alignment, probe - alignment):
                        neighbor_hits += 1
                if neighbor_hits < 3:
                    continue
                # Collect all valid arena candidates for this bin cluster and prefer the
                # one whose top chunk reaches heap_end (preventing +1 bin shift when
                # unsortedbin is non-empty).
                best_match: tuple[tuple[int, int, int], dict[str, Any]] | None = None
                for bin_idx in range(126):
                    bins_start = slot_addr - bin_idx * alignment
                    if bins_start < start:
                        break
                    for top_offset, bins_offset in layouts:
                        candidate = bins_start - bins_offset
                        key = (candidate, top_offset)
                        if key in checked_arenas:
                            continue
                        checked_arenas.add(key)
                        arena = _validate_arena(candidate, top_offset, bins_offset)
                        if arena is None:
                            continue
                        top_addr = int(arena["top_chunk"]["addr"], 16)
                        top_size = int(arena["top_chunk"]["size"], 16)
                        state_pair = _read_header(
                            read_memory, candidate + top_offset, ptrsize, endian
                        )
                        last_rem = state_pair[1] if state_pair is not None else 0
                        score = (
                            1 if top_addr + top_size >= heap_end else 0,
                            1 if last_rem != top_addr else 0,
                            -candidate,
                        )
                        if best_match is None or score > best_match[0]:
                            best_match = (score, arena)
                if best_match is not None:
                    return {**best_match[1], "method": "bin_sentinel_scan"}
            tail = data[-(alignment - 1) :] if len(data) >= alignment - 1 else data
    return None


def inspect_arena_bins(
    read_memory: _ReadMemory,
    main_arena_addr: int,
    *,
    glibc_version: str | None = None,
    ptrsize: int = 8,
    endian: str = "little",
    bin_types: list[str] | None = None,
    max_chain: int = 24,
) -> dict[str, Any]:
    """Read main_arena metadata using the ptmalloc layout for the given glibc version."""
    version = parse_glibc_minor(glibc_version)
    alignment = 2 * ptrsize
    has_fastbins = version is None or version < (2, 43)
    # glibc >= 2.43 removed fastbinsY and have_fastchunks; 2.27..2.42 have have_fastchunks after mutex+flags.
    state_offset = 8 if not has_fastbins else (12 if version is None or version >= (2, 27) else 8)
    fastbins_offset, top_offset, bins_offset = _arena_offsets(
        state_offset, ptrsize, has_fastbins=has_fastbins
    )
    fastbins_addr = (main_arena_addr + fastbins_offset) if fastbins_offset is not None else None
    top_addr_slot = main_arena_addr + top_offset
    bins_addr = main_arena_addr + bins_offset
    bins: dict[str, dict[str, Any]] = {name: {} for name in ARENA_BIN_TYPES}
    requested = set(normalize_bin_types(bin_types, allowed=ARENA_BIN_TYPES))

    top_addr, last_remainder = _read_header(read_memory, top_addr_slot, ptrsize, endian) or (0, 0)
    top_header = _read_header(read_memory, top_addr, ptrsize, endian) if top_addr else None
    top_chunk = (
        {"addr": hex(top_addr), "size": hex(top_header[1] & ~_CHUNK_FLAGS)}
        if top_header is not None
        else None
    )

    if "fastbins" in requested and fastbins_addr is not None:
        safe_linking = version is not None and version >= (2, 32)
        for idx in range(10):
            slot = _read(read_memory, fastbins_addr + idx * ptrsize, ptrsize)
            head = int.from_bytes(slot, endian) if slot is not None else 0
            if head:
                chain = _walk_bin_chain(
                    read_memory,
                    head,
                    alignment,
                    0,
                    max_chain,
                    ptrsize,
                    endian,
                    safe_linking=safe_linking,
                )
                bins["fastbins"][hex((idx + 2) * alignment)] = {"fd_chain": chain}

    # The fake chunk header for each free list starts two words before its fd slot.
    for name, indices in (
        ("unsortedbin", range(1, 2)),
        ("smallbins", range(2, 64)),
        ("largebins", range(64, 127)),
    ):
        if name not in requested:
            continue
        for idx in indices:
            fd_addr = bins_addr + (idx - 1) * alignment
            sentinel = fd_addr - alignment
            heads = _read_header(read_memory, fd_addr, ptrsize, endian)
            if heads is None or all(head in (0, sentinel) for head in heads):
                continue
            fd, bk = heads
            if name == "unsortedbin":
                label = "all"
            elif name == "smallbins":
                label = hex(idx * alignment)
            else:
                label = hex(idx)
            bins[name][label] = {
                "fd_chain": _walk_bin_chain(
                    read_memory, fd, alignment, sentinel, max_chain, ptrsize, endian
                ),
                "bk_chain": _walk_bin_chain(
                    read_memory, bk, alignment + ptrsize, sentinel, max_chain, ptrsize, endian
                ),
            }

    return {
        "main_arena": hex(main_arena_addr),
        "top_chunk": top_chunk,
        "last_remainder": hex(last_remainder) if last_remainder else None,
        "non_empty_bins": {name: len(entries) for name, entries in bins.items()},
        "bins": bins,
    }


def diff_heap_snapshots(old_snap: dict[str, Any], new_snap: dict[str, Any]) -> dict[str, Any]:
    """Compare two captures by chunk address and tcache bin index."""
    old_chunks = {chunk["addr"]: chunk for chunk in old_snap.get("chunks", [])}
    new_chunks = {chunk["addr"]: chunk for chunk in new_snap.get("chunks", [])}
    changed_chunks = []
    for addr, new in new_chunks.items():
        if addr not in old_chunks:
            continue
        old = old_chunks[addr]
        changes = {
            field: {"old": old.get(field), "new": new.get(field)}
            for field in sorted(old.keys() | new.keys())
            if old.get(field) != new.get(field) or (field in old) != (field in new)
        }
        if changes:
            changed_chunks.append({"addr": addr, "changes": changes})

    old_bins = {item["idx"]: item for item in (old_snap.get("tcache") or {}).get("bins", [])}
    new_bins = {item["idx"]: item for item in (new_snap.get("tcache") or {}).get("bins", [])}
    return {
        "added_chunks": [chunk for addr, chunk in new_chunks.items() if addr not in old_chunks],
        "removed_chunks": [chunk for addr, chunk in old_chunks.items() if addr not in new_chunks],
        "changed_chunks": changed_chunks,
        "tcache_changes": [
            {"idx": idx, "old": old_bins.get(idx), "new": new_bins.get(idx)}
            for idx in sorted(old_bins.keys() | new_bins.keys())
            if old_bins.get(idx) != new_bins.get(idx)
        ],
    }


def scan_pointer_table(
    read_memory: _ReadMemory,
    table_addr: int,
    count: int,
    *,
    stride: int | None = None,
    field_offset: int = 0,
    chunks: list[dict[str, Any]] | None = None,
    ptrsize: int = 8,
    endian: str = "little",
) -> dict[str, Any]:
    """Read pointers and identify slots that refer to the same or a free chunk."""
    stride = stride or ptrsize
    ranges = []
    for chunk in chunks or []:
        addr, size = chunk.get("addr"), chunk.get("real_size")
        if addr is not None and size is not None:
            start = _as_int(addr)
            ranges.append((start, start + _as_int(size), chunk.get("status")))

    entries: list[dict[str, Any]] = []
    dangling = []
    slots_by_chunk: dict[str, list[int]] = {}
    for slot in range(count):
        field_addr = table_addr + slot * stride + field_offset
        data = _read(read_memory, field_addr, ptrsize)
        entry: dict[str, Any] = {"slot": slot, "addr": hex(field_addr), "ptr": None}
        entries.append(entry)
        if data is None:
            entry["error"] = "Unable to read pointer"
            continue
        ptr = int.from_bytes(data, endian)
        entry["ptr"] = hex(ptr)
        if ptr == 0:
            continue
        for start, end, status in ranges:
            if not start <= ptr < end:
                continue
            chunk_addr = hex(start)
            entry.update(chunk_addr=chunk_addr, chunk_offset=hex(ptr - start), chunk_status=status)
            slots_by_chunk.setdefault(chunk_addr, []).append(slot)
            if status in ("tcache_free", "arena_free"):
                dangling.append(
                    {
                        "slot": slot,
                        "ptr": hex(ptr),
                        "chunk_addr": chunk_addr,
                        "chunk_status": status,
                    }
                )
            break

    return {
        "table_addr": hex(table_addr),
        "count": count,
        "stride": stride,
        "field_offset": field_offset,
        "entries": entries,
        "aliases": [
            {"chunk_addr": addr, "slots": slots}
            for addr, slots in slots_by_chunk.items()
            if len(slots) > 1
        ],
        "dangling": dangling,
    }
