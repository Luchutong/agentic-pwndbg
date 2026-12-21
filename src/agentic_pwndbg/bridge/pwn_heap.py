"""Structured ptmalloc inspection and bin serialization."""

from __future__ import annotations

import re
from typing import Any

# Resolve shared debugger state and helpers through the adapter at call time.
# The adapter re-exports these functions and callers can patch its attributes.


def _find_heap_region(
    mappings: list[dict[str, Any]] | None = None,
) -> tuple[int, int, list[int]] | None:
    """Find and merge all `[heap]` VMAs, preserving each sub-VMA start for leading-zero-page scanning."""
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    mappings = mappings if mappings is not None else pwn.get_vmmap()
    heap_vmas = [m for m in mappings if (m.get("objfile") or "") == "[heap]"]
    if not heap_vmas:
        return None
    heap_vmas.sort(key=lambda m: int(m["start"]))
    # Group contiguous/adjacent [heap] VMAs and pick the largest merged span
    groups: list[list[dict[str, Any]]] = []
    for m in heap_vmas:
        if not groups or int(m["start"]) > int(groups[-1][-1]["end"]):
            groups.append([m])
        else:
            groups[-1].append(m)
    best = max(groups, key=lambda g: int(g[-1]["end"]) - int(g[0]["start"]))
    merged_start = int(best[0]["start"])
    merged_end = int(best[-1]["end"])
    vma_starts = [int(m["start"]) for m in best]
    return merged_start, merged_end, vma_starts


def _detect_glibc_version() -> str | None:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if pwn.HAS_PWNDBG and pwn.pwndbg_libc is not None:
        try:
            v = pwn.pwndbg_libc.version()
            if v:
                return ".".join(str(x) for x in v)
        except Exception:
            pass
    # Fallback: parse libc path in vmmap (e.g. libc-2.31.so or 2.31-0ubuntu9.9) or bounded local target libc banner scan
    import os

    libc_paths: list[str] = []
    for m in pwn.get_vmmap():
        obj = m.get("objfile") or ""
        base = obj.rsplit("/", 1)[-1]
        base_low = base.lower()
        if base_low.startswith(("libc.so", "libc-")):
            if obj not in libc_paths:
                libc_paths.append(obj)
            m_ver = re.search(r"libc-(\d+\.\d+(?:[-.\w]+)?)", base)
            if m_ver:
                return m_ver.group(1)
    pid = pwn.fb.get_inferior_pid()
    is_local_target = bool(pid and os.path.exists(f"/proc/{pid}/exe"))
    if is_local_target and pid is not None:
        for lp in libc_paths:
            if not lp.startswith("/"):
                continue
            target_lp = f"/proc/{pid}/root{lp}"
            if not os.path.isfile(target_lp):
                continue
            try:
                with open(target_lp, "rb") as fh:
                    blob = fh.read(8 * 1024 * 1024)
                m_ban = re.search(rb"GNU C Library[^\x00]{0,120}?release version (\d+\.\d+)", blob)
                if m_ban:
                    return m_ban.group(1).decode("ascii")
            except Exception:
                pass
    for lp in libc_paths:
        m_ver = re.search(r"(\d+\.\d+(?:[-.\w]+)?)", lp)
        if m_ver:
            return m_ver.group(1)
    return None


def _read_mem_bytes(addr: int, size: int) -> bytes:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if pwn.HAS_PWNDBG:
        try:
            return bytes(pwn.pwndbg.aglib.memory.read(addr, size))
        except Exception:
            pass
    return pwn.fb.read_memory(addr, size)


def _sanitize_symbolic_fallback_reason(exc: Exception) -> str:
    msg = str(exc).strip()
    if isinstance(exc, (TypeError, AttributeError)) and (
        "NoneType" in msg or "subscriptable" in msg or "has no attribute" in msg
    ):
        return "stripped_libc_missing_debuginfo"
    return msg or type(exc).__name__


def _libc_rw_segments_and_malloc_hook() -> tuple[list[tuple[int, int]], int | None]:
    """Return writable libc VMA ranges and runtime `__malloc_hook` address (if exported in dynsym)."""
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    mappings = pwn.get_vmmap()
    libc_path = next((m["objfile"] for m in mappings if pwn.is_libc_path(m.get("objfile") or "")), None)
    if libc_path is None:
        return [], None
    libc_maps = pwn.find_module_mappings(libc_path, mappings)
    rw_segments: list[tuple[int, int]] = []
    for m in libc_maps:
        perms = str(m.get("perms") or "")
        if "r" in perms and "w" in perms:
            rw_segments.append((int(m["start"]), int(m["end"])))

    elf = pwn.get_local_elf(libc_path, local=pwn.fb.is_local_native_target())
    bias = pwn.module_load_bias(elf, libc_maps)
    start, end = pwn.module_address_range(libc_maps, mappings, elf, bias)
    # Include adjacent anonymous rw .bss mappings covered by libc's final PT_LOAD memsz.
    seen_segs = set(rw_segments)
    for m in mappings:
        if m.get("objfile"):
            continue
        perms = str(m.get("perms") or "")
        if "r" not in perms or "w" not in perms:
            continue
        m_start, m_end = int(m["start"]), int(m["end"])
        if start <= m_start < end:
            seg = (m_start, min(m_end, end))
            if seg not in seen_segs and seg[1] > seg[0]:
                rw_segments.append(seg)
                seen_segs.add(seg)

    if elf is None:
        if pwn.is_deleted_mapping(libc_path):
            return rw_segments, None
        return rw_segments, pwn.module_gdb_symbol("__malloc_hook", start, end)
    try:
        match = pwn.module_elf_symbol("__malloc_hook", elf, bias, start, end, module_key="libc")
    except pwn.ThreadLocalSymbolError:
        return rw_segments, None
    if match is not None:
        return rw_segments, match[0]
    return rw_segments, pwn.module_gdb_symbol("__malloc_hook", start, end)


def _resolve_tcache_chunk_addr(
    heap_region: tuple[int, int, list[int]] | None,
    ptrsize: int,
) -> int | None:
    """Resolve libc's static `malloc.c::tcache` chunk header via GDB debuginfo when available."""
    if heap_region is None:
        return None
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    try:
        # Scope to malloc.c so an application local/global named `tcache` is never resolved.
        struct_addr = int(pwn.gdb.parse_and_eval("(unsigned long)'malloc.c'::tcache"))
    except Exception:
        return None
    chunk_addr = struct_addr - 2 * ptrsize
    # Ignore NULL and glibc >= 2.42 static __tcache_dummy.inactive (outside [heap]).
    if heap_region[0] <= chunk_addr < heap_region[1]:
        return chunk_addr
    return None


def _inspect_tcache_with_fallback(
    nosym: Any,
    read_mem: Any,
    heap_region: tuple[int, int, list[int]],
    *,
    glibc_version: str | None,
    ptrsize: int,
    endian: str,
    include_empty: bool = False,
    start_addr: int | None = None,
    malloc_alignment: int | None = None,
) -> dict[str, Any]:
    res = nosym.inspect_tcache(
        read_mem,
        heap_region[0],
        heap_region[1],
        glibc_version=glibc_version,
        ptrsize=ptrsize,
        endian=endian,
        include_empty=include_empty,
        vma_starts=heap_region[2],
        start_addr=start_addr,
        malloc_alignment=malloc_alignment,
    )
    if not res.get("found") and start_addr is not None:
        res = nosym.inspect_tcache(
            read_mem,
            heap_region[0],
            heap_region[1],
            glibc_version=glibc_version,
            ptrsize=ptrsize,
            endian=endian,
            include_empty=include_empty,
            vma_starts=heap_region[2],
            start_addr=None,
            malloc_alignment=malloc_alignment,
        )
    return res


def inspect_heap(
    view: str = "summary",
    address: int | None = None,
    bin_types: list[str] | None = None,
    limit: int = 32,
    offset: int = 0,
    *,
    main_arena_addr: int | None = None,
    symbol_files: list[str] | None = None,
    heap_start: int | None = None,
    heap_end: int | None = None,
    include_empty: bool = False,
    table_count: int = 16,
    stride: int | None = None,
    field_offset: int = 0,
) -> dict[str, Any]:
    """Structured GLibc ptmalloc heap inspection with multi-VMA symbol-free fallback & main_arena_addr support."""
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if not pwn.fb.is_process_alive():
        return {"supported": False, "error": "No live process"}

    # Optionally load extra symbol files (e.g. libc debuginfo) before querying
    if symbol_files:
        for sf in symbol_files:
            try:
                gdb_sf = str(sf).replace("\\", "\\\\").replace(" ", "\\ ")
                pwn.gdb.execute(f"add-symbol-file {gdb_sf}", to_string=True)
            except Exception:
                pass

    from agentic_pwndbg.bridge import heap_nosym as nosym

    norm_bin_types = (
        nosym.normalize_bin_types(bin_types)
        if view == "bins" and bin_types is not None
        else None
    )

    arch_info = pwn.fb.get_arch_info()
    ptrsize = int(arch_info["ptrsize"])
    endian = str(arch_info["endian"])
    arch_name = str(arch_info.get("arch") or "").lower()
    glibc_ver = pwn._detect_glibc_version()
    glibc_ver_tuple = nosym.parse_glibc_minor(glibc_ver)
    # i386 glibc >= 2.26 uses 16-byte MALLOC_ALIGNMENT despite 4-byte pointers.
    malloc_alignment = (
        16
        if ptrsize == 4
        and any(tok in arch_name for tok in ("i386", "i686", "x86"))
        and (glibc_ver_tuple is None or glibc_ver_tuple >= (2, 26))
        else 2 * ptrsize
    )
    has_tcache = nosym.has_tcache_support(glibc_ver)
    detected_region = pwn._find_heap_region()
    if heap_start is not None or heap_end is not None:
        h_start = heap_start if heap_start is not None else (detected_region[0] if detected_region else None)
        h_end = heap_end if heap_end is not None else (detected_region[1] if detected_region else (h_start + 0x21000 if h_start else None))
        vma_starts = [h_start] if h_start is not None else []
        if detected_region:
            for vs in detected_region[2]:
                if h_start is not None and h_end is not None and h_start <= vs < h_end and vs not in vma_starts:
                    vma_starts.append(vs)
        heap_region = (h_start, h_end, vma_starts) if h_start is not None and h_end is not None else None
    else:
        heap_region = detected_region

    tcache_start = _resolve_tcache_chunk_addr(heap_region, ptrsize) if has_tcache else None

    # Dedicated views powered directly by symbol-free memory inspection (always work even on stripped libc!)
    if view == "tcache":
        if not has_tcache:
            return {
                "supported": False,
                "has_tcache": False,
                "initialized": heap_region is not None,
                "glibc_version": glibc_ver,
                "message": f"glibc {glibc_ver} does not have tcache (introduced in glibc 2.26).",
                "tcache": {"found": False, "has_tcache": False, "bins": [], "anomalies": []},
            }
        if heap_region is None:
            return {"supported": True, "initialized": False, "message": "No [heap] mapping found yet."}
        tcache = _inspect_tcache_with_fallback(
            nosym,
            pwn._read_mem_bytes,
            heap_region,
            glibc_version=glibc_ver,
            ptrsize=ptrsize,
            endian=endian,
            include_empty=include_empty,
            start_addr=tcache_start,
            malloc_alignment=malloc_alignment,
        )
        return {
            "supported": True,
            "has_tcache": True,
            "initialized": True,
            "glibc_version": glibc_ver,
            "tcache": tcache,
        }

    if view == "pointers":
        if address is None:
            return {"supported": True, "error": "'address' is required for view='pointers'"}
        tcache = None
        chunks_list: list[dict[str, Any]] = []
        if heap_region is not None:
            if has_tcache:
                tcache = _inspect_tcache_with_fallback(
                    nosym,
                    pwn._read_mem_bytes,
                    heap_region,
                    glibc_version=glibc_ver,
                    ptrsize=ptrsize,
                    endian=endian,
                    start_addr=tcache_start,
                    malloc_alignment=malloc_alignment,
                )
            walked = nosym.walk_heap_chunks(
                pwn._read_mem_bytes,
                heap_region[0],
                heap_region[1],
                limit=512,
                offset=0,
                ptrsize=ptrsize,
                endian=endian,
                tcache_info=tcache,
                vma_starts=heap_region[2],
            )
            chunks_list = walked.get("chunks", [])
        table_res = nosym.scan_pointer_table(
            pwn._read_mem_bytes,
            address,
            count=max(1, min(int(table_count or 16), 256)),
            stride=stride,
            field_offset=field_offset,
            chunks=chunks_list,
            ptrsize=ptrsize,
            endian=endian,
        )
        return {
            "supported": True,
            "initialized": heap_region is not None,
            "table_addr": hex(address),
            **table_res,
        }

    # Check whether pwndbg symbolic allocator works safely (never crash on stripped libc!)
    pwndbg_ready = False
    allocator = None
    pwndbg_err: str | None = None
    if pwn.HAS_PWNDBG:
        try:
            allocator = getattr(pwn.pwndbg.aglib.heap, "current", None)
            if allocator is not None:
                if main_arena_addr is not None:
                    try:
                        pwn.gdb.execute(f"set main-arena {hex(main_arena_addr)}", to_string=True)
                    except Exception:
                        pass
                if allocator.is_initialized() and allocator.main_arena is not None:
                    pwndbg_ready = True
        except Exception as exc:
            pwndbg_err = pwn._sanitize_symbolic_fallback_reason(exc)

    # Prepare tcache metadata when heap exists and glibc supports tcache (>= 2.26)
    tcache_meta = (
        _inspect_tcache_with_fallback(
            nosym,
            pwn._read_mem_bytes,
            heap_region,
            glibc_version=glibc_ver,
            ptrsize=ptrsize,
            endian=endian,
            start_addr=tcache_start,
            malloc_alignment=malloc_alignment,
        )
        if heap_region is not None and has_tcache
        else None
    )

    if view == "chunk_at":
        if address is None:
            return {"supported": True, "error": "address is required for view='chunk_at'"}
        if heap_region is not None:
            gl_ver_tuple = nosym.parse_glibc_minor(glibc_ver)
            safe_link = bool(gl_ver_tuple and gl_ver_tuple >= (2, 32))
            info = nosym.inspect_chunk_at(
                pwn._read_mem_bytes,
                address,
                heap_region[0],
                heap_region[1],
                ptrsize=ptrsize,
                endian=endian,
                tcache_info=tcache_meta,
                safe_linking=safe_link,
                glibc_version=glibc_ver,
            )
            return {
                "supported": True,
                "mode": "symbolic" if pwndbg_ready else "heuristic_nosym",
                "glibc_version": glibc_ver,
                "chunk": info,
            }
        if pwndbg_ready:
            return pwn._heap_chunk_at(allocator, address)
        return {"supported": True, "error": "No [heap] mapping and libc symbols unavailable"}

    if view == "chunks":
        if heap_region is not None:
            walked = nosym.walk_heap_chunks(
                pwn._read_mem_bytes,
                heap_region[0],
                heap_region[1],
                start_addr=address,
                limit=limit,
                offset=offset,
                ptrsize=ptrsize,
                endian=endian,
                tcache_info=tcache_meta,
                vma_starts=heap_region[2],
            )
            return {
                "supported": True,
                "initialized": True,
                "glibc_version": glibc_ver,
                **walked,
            }
        if pwndbg_ready:
            return pwn._heap_chunks(allocator, glibc_ver, start_addr=address, limit=limit, offset=offset)
        return {"supported": True, "initialized": False, "message": "No [heap] mapping found yet."}

    # Direct symbol-free main_arena parsing when caller passed `main_arena_addr` OR via automatic heuristic discovery
    walked_for_summary: dict[str, Any] | None = None
    arena_nosym: dict[str, Any] | None = None
    arena_mode = "main_arena_nosym"
    arena_method: str | None = "explicit" if main_arena_addr is not None else None
    resolved_arena_addr = main_arena_addr

    if not pwndbg_ready and resolved_arena_addr is None and heap_region is not None and view in ("summary", "bins"):
        walked_for_summary = nosym.walk_heap_chunks(
            pwn._read_mem_bytes,
            heap_region[0],
            heap_region[1],
            limit=256,
            offset=0,
            ptrsize=ptrsize,
            endian=endian,
            tcache_info=tcache_meta,
            vma_starts=heap_region[2],
        )
        top_entry = next((c for c in reversed(walked_for_summary["chunks"]) if c.get("is_top_chunk")), None)
        top_chunk_int = int(top_entry["addr"], 16) if top_entry and top_entry.get("addr") else None
        try:
            rw_segs, malloc_hook_addr = pwn._libc_rw_segments_and_malloc_hook()
            located = nosym.locate_main_arena_nosym(
                pwn._read_mem_bytes,
                heap_region[0],
                heap_region[1],
                rw_segments=rw_segs,
                glibc_version=glibc_ver,
                malloc_hook_addr=malloc_hook_addr,
                top_chunk_addr=top_chunk_int,
                ptrsize=ptrsize,
                endian=endian,
            )
            if located is None and top_chunk_int is not None:
                # Retry without pinning top_chunk_addr in case a truncated/damaged chunk walk misidentified top.
                located = nosym.locate_main_arena_nosym(
                    pwn._read_mem_bytes,
                    heap_region[0],
                    heap_region[1],
                    rw_segments=rw_segs,
                    glibc_version=glibc_ver,
                    malloc_hook_addr=malloc_hook_addr,
                    top_chunk_addr=None,
                    ptrsize=ptrsize,
                    endian=endian,
                )
            if located is not None:
                resolved_arena_addr = int(located["main_arena_int"])
                arena_mode = "main_arena_heuristic"
                arena_method = str(located.get("method") or "heuristic")
        except Exception:
            pass

    if not pwndbg_ready and resolved_arena_addr is not None:
        try:
            arena_nosym = nosym.inspect_arena_bins(
                pwn._read_mem_bytes,
                resolved_arena_addr,
                glibc_version=glibc_ver,
                ptrsize=ptrsize,
                endian=endian,
                bin_types=norm_bin_types if view == "bins" else None,
            )
        except Exception as exc:
            pwndbg_err = pwn._sanitize_symbolic_fallback_reason(exc)

    if view == "summary":
        if pwndbg_ready:
            try:
                res = pwn._heap_summary(allocator, glibc_ver)
                res["mode"] = "symbolic"
                res["has_tcache"] = has_tcache
                if tcache_meta and tcache_meta.get("anomalies"):
                    res["tcache_anomalies"] = tcache_meta["anomalies"]
                return res
            except Exception as exc:
                pwndbg_err = pwn._sanitize_symbolic_fallback_reason(exc)
        if heap_region is None and arena_nosym is None:
            return {
                "supported": True,
                "has_tcache": has_tcache,
                "initialized": False,
                "message": "Heap allocator is not yet initialized (no [heap] mapping observed).",
            }
        walked = walked_for_summary or (
            nosym.walk_heap_chunks(
                pwn._read_mem_bytes,
                heap_region[0],
                heap_region[1],
                limit=256,
                offset=0,
                ptrsize=ptrsize,
                endian=endian,
                tcache_info=tcache_meta,
                vma_starts=heap_region[2],
            )
            if heap_region is not None
            else {"chunks": [], "total_scanned": 0}
        )
        top = next((c for c in reversed(walked["chunks"]) if c.get("is_top_chunk")), None)
        non_empty: dict[str, int] = {}
        if has_tcache:
            non_empty["tcache"] = tcache_meta.get("non_empty_count", 0) if tcache_meta else 0
        if arena_nosym is not None:
            non_empty.update(arena_nosym.get("non_empty_bins", {}))
            out_sum: dict[str, Any] = {
                "supported": True,
                "has_tcache": has_tcache,
                "initialized": True,
                "mode": arena_mode,
                "glibc_version": glibc_ver,
                "main_arena": arena_nosym.get("main_arena"),
                "heap_start": hex(heap_region[0]) if heap_region else None,
                "heap_end": hex(heap_region[1]) if heap_region else None,
                "top_chunk": arena_nosym.get("top_chunk") or ({"addr": top["addr"], "size": top["size"]} if top else None),
                "chunk_count_scanned": walked["total_scanned"],
                "non_empty_bins": non_empty,
                "tcache_anomalies": tcache_meta.get("anomalies", []) if tcache_meta else [],
            }
            if arena_method:
                out_sum["main_arena_method"] = arena_method
            if walked.get("effective_heap_start"):
                out_sum["effective_heap_start"] = walked["effective_heap_start"]
            return out_sum

        out_sum = {
            "supported": True,
            "has_tcache": has_tcache,
            "initialized": True,
            "mode": "heuristic_nosym",
            "glibc_version": glibc_ver,
            "heap_start": hex(heap_region[0]) if heap_region else None,
            "heap_end": hex(heap_region[1]) if heap_region else None,
            "top_chunk": {"addr": top["addr"], "size": top["size"]} if top else None,
            "chunk_count_scanned": walked["total_scanned"],
            "non_empty_bins": non_empty,
            "tcache_anomalies": tcache_meta.get("anomalies", []) if tcache_meta else [],
            "hint": (
                "libc debug symbols unavailable (stripped) and main_arena could not be located heuristically. "
                "Pass `main_arena_addr` or `symbol_files` to inspect arena fast/unsorted/small/large bins."
            ),
            **({"symbolic_fallback_reason": pwndbg_err} if pwndbg_err else {}),
        }
        if walked.get("effective_heap_start"):
            out_sum["effective_heap_start"] = walked["effective_heap_start"]
        return out_sum

    if view == "bins":
        req_list = norm_bin_types if norm_bin_types is not None else list(nosym.CANONICAL_BIN_TYPES)
        req_types = set(req_list)
        if pwndbg_ready:
            try:
                res = pwn._heap_bins(
                    allocator,
                    glibc_ver,
                    bin_types=req_list,
                    include_empty=include_empty,
                    limit=limit,
                )
                res["mode"] = "symbolic"
                res["has_tcache"] = has_tcache
                if not has_tcache:
                    res.get("bins", {}).pop("tcache", None)
                if tcache_meta and tcache_meta.get("anomalies"):
                    res["tcache_anomalies"] = tcache_meta["anomalies"]
                return res
            except Exception as exc:
                pwndbg_err = pwn._sanitize_symbolic_fallback_reason(exc)
        if arena_nosym is not None:
            bins_combined: dict[str, Any] = {}
            truncated_bins = False
            if has_tcache and "tcache" in req_types:
                tcache_rows = tcache_meta.get("bins", []) if tcache_meta else []
                if limit and len(tcache_rows) > limit:
                    tcache_rows = tcache_rows[:limit]
                    truncated_bins = True
                bins_combined["tcache"] = tcache_rows
            for k, v in (arena_nosym.get("bins") or {}).items():
                if k in req_types:
                    if isinstance(v, dict) and limit and len(v) > limit:
                        bins_combined[k] = dict(list(v.items())[:limit])
                        truncated_bins = True
                    else:
                        bins_combined[k] = v
            out_arena: dict[str, Any] = {
                "supported": True,
                "has_tcache": has_tcache,
                "initialized": True,
                "mode": arena_mode,
                "glibc_version": glibc_ver,
                "main_arena": arena_nosym.get("main_arena"),
                "bins": bins_combined,
                "tcache_anomalies": tcache_meta.get("anomalies", []) if tcache_meta else [],
            }
            if truncated_bins:
                out_arena["truncated"] = True
            if arena_method:
                out_arena["main_arena_method"] = arena_method
            return out_arena

        if not has_tcache:
            unavailable = [name for name in req_list if name != "tcache"]
            return {
                "supported": False,
                "has_tcache": False,
                "initialized": heap_region is not None,
                "mode": "heuristic_nosym",
                "glibc_version": glibc_ver,
                "reason": pwndbg_err or "stripped_libc_missing_debuginfo",
                "bins": {},
                "unavailable_bin_types": unavailable,
                "hint": (
                    f"glibc {glibc_ver} has no tcache and main_arena could not be located on stripped libc. "
                    "Pass `main_arena_addr` (e.g. via `debug_start` or `inspect_heap`) or matching `.debug` `symbol_files`."
                ),
            }

        # Partial fallback for glibc >= 2.26: still return tcache bins without failing!
        partial_bins: dict[str, Any] = {}
        partial_truncated = False
        if "tcache" in req_types:
            tcache_rows = tcache_meta.get("bins", []) if tcache_meta else []
            if limit and len(tcache_rows) > limit:
                tcache_rows = tcache_rows[:limit]
                partial_truncated = True
            partial_bins["tcache"] = tcache_rows
        unavailable = [name for name in req_list if name != "tcache"]
        out_partial: dict[str, Any] = {
            "supported": True,
            "has_tcache": True,
            "initialized": heap_region is not None,
            "mode": "heuristic_nosym",
            "partial": True,
            "glibc_version": glibc_ver,
            "bins": partial_bins,
            "tcache_anomalies": tcache_meta.get("anomalies", []) if tcache_meta else [],
            "hint": (
                "libc is stripped and main_arena bins (fast/unsorted/small/large) could not be resolved; "
                "returning heuristic tcache bins. Pass `main_arena_addr` or `symbol_files` to inspect arena bins."
            ),
            **({"symbolic_fallback_reason": pwndbg_err} if pwndbg_err else {}),
        }
        if partial_truncated:
            out_partial["truncated"] = True
        if unavailable:
            out_partial["unavailable_bin_types"] = unavailable
        return out_partial

    return {"supported": True, "error": f"Unknown heap view: {view!r}"}


def _parse_chain_int(item: Any) -> int | None:
    if isinstance(item, int):
        return item
    if isinstance(item, str):
        s = item.strip()
        if not s:
            return None
        try:
            return int(s, 0)
        except ValueError:
            return None
    return None


def _circular_bin_sentinel_resolver(
    allocator: Any,
    arena: Any,
    bin_kind: str,
) -> Any:
    """Return a `key -> exact bin_at(index) sentinel address` resolver for circular arena bins."""
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if bin_kind not in ("unsortedbin", "smallbins", "largebins") or arena is None:
        return None
    try:
        ptrsize = int(pwn.fb.get_arch_info()["ptrsize"])
        gdb_val = getattr(arena, "_gdbValue", None)
        if gdb_val is None:
            return None
        bins_base = int(gdb_val["bins"].address) - (ptrsize * 2)
    except Exception:
        return None

    min_chunk = int(getattr(allocator, "min_chunk_size", 4 * ptrsize))
    align = int(getattr(allocator, "malloc_alignment", 2 * ptrsize))

    def _resolve(key: Any) -> int | None:
        if bin_kind == "unsortedbin":
            return bins_base
        if bin_kind == "smallbins" and isinstance(key, int) and align > 0:
            idx = 2 + (key - min_chunk) // align
            if 2 <= idx <= 63:
                return bins_base + ((idx - 1) * ptrsize * 2)
        if bin_kind == "largebins" and isinstance(key, int):
            idx = 64 + key
            if 64 <= idx <= 126:
                return bins_base + ((idx - 1) * ptrsize * 2)
        return None

    return _resolve


def _clean_bin_chain(
    chain: list[Any],
    *,
    sentinel_addr: int | None = None,
    is_corrupted: bool = False,
) -> list[str]:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    items = list(chain[:24])
    if is_corrupted:
        return [hex(int(x)) if isinstance(x, int) else str(x) for x in items]
    while items and pwn._parse_chain_int(items[-1]) == 0:
        items.pop()
    if sentinel_addr is not None:
        while items and pwn._parse_chain_int(items[-1]) == sentinel_addr:
            items.pop()
        while items and pwn._parse_chain_int(items[0]) == sentinel_addr:
            items.pop(0)
        while items and pwn._parse_chain_int(items[-1]) == 0:
            items.pop()
    return [hex(int(x)) if isinstance(x, int) else str(x) for x in items]


def _serialize_bins_collection(
    bins_obj: Any,
    *,
    include_empty: bool = False,
    limit: int | None = None,
    sentinel_resolver: Any = None,
) -> tuple[dict[str, Any], bool]:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if bins_obj is None:
        return {}, False
    result: dict[str, Any] = {}
    bins_map = getattr(bins_obj, "bins", None)
    if not isinstance(bins_map, dict):
        return {}, False
    truncated = False
    for size_or_key, b in bins_map.items():
        fd_chain = getattr(b, "fd_chain", None) or []
        bk_chain = getattr(b, "bk_chain", None) or []
        count = getattr(b, "count", None)
        is_corrupted = bool(getattr(b, "is_corrupted", False))
        expected_sentinel = sentinel_resolver(size_or_key) if sentinel_resolver is not None else None
        fd_clean = pwn._clean_bin_chain(
            fd_chain,
            sentinel_addr=expected_sentinel,
            is_corrupted=is_corrupted,
        )
        bk_clean = pwn._clean_bin_chain(
            bk_chain,
            sentinel_addr=expected_sentinel,
            is_corrupted=is_corrupted,
        )
        has_entries = bool(fd_clean) or bool(bk_clean)
        is_empty = not is_corrupted and not count and not has_entries
        if is_empty and not include_empty:
            continue
        if limit is not None and len(result) >= limit:
            truncated = True
            break
        key_str = hex(size_or_key) if isinstance(size_or_key, int) else str(size_or_key)
        entry: dict[str, Any] = {"fd_chain": fd_clean}
        if count is not None:
            entry["count"] = int(count)
        if bk_clean or (bk_chain and include_empty):
            entry["bk_chain"] = bk_clean
        if is_corrupted:
            entry["corrupted"] = True
        result[key_str] = entry
    return result, truncated


def _heap_summary(allocator: Any, glibc_ver: str | None) -> dict[str, Any]:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    arena = allocator.main_arena
    arena_addr = int(arena.address) if arena is not None else None
    top_addr = None
    top_size = None
    try:
        top_addr = int(arena.top)
        top_chunk = pwn._chunk_from_addr(allocator, top_addr)
        top_size = top_chunk.get("size") if top_chunk else None
    except Exception:
        pass

    bin_counts: dict[str, int] = {}
    for name, getter in (
        ("tcache", lambda: allocator.tcachebins(None)),
        ("fastbins", lambda: allocator.fastbins(arena.address)),
        ("unsortedbin", lambda: allocator.unsortedbin(arena.address)),
        ("smallbins", lambda: allocator.smallbins(arena.address)),
        ("largebins", lambda: allocator.largebins(arena.address)),
    ):
        try:
            col = getter()
            serialized, _ = pwn._serialize_bins_collection(
                col,
                include_empty=False,
                sentinel_resolver=pwn._circular_bin_sentinel_resolver(allocator, arena, name),
            )
            bin_counts[name] = len(serialized)
        except Exception:
            bin_counts[name] = 0

    return {
        "supported": True,
        "initialized": True,
        "glibc_version": glibc_ver,
        "allocator": type(allocator).__name__,
        "main_arena": hex(arena_addr) if arena_addr is not None else None,
        "top_chunk": {"addr": hex(top_addr), "size": top_size} if top_addr is not None else None,
        "non_empty_bins": bin_counts,
    }


def _heap_bins(
    allocator: Any,
    glibc_ver: str | None,
    bin_types: list[str] | None = None,
    *,
    include_empty: bool = False,
    limit: int | None = None,
) -> dict[str, Any]:
    from agentic_pwndbg.bridge import heap_nosym as nosym
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    arena = allocator.main_arena
    has_tcache = nosym.has_tcache_support(glibc_ver)
    requested = set(nosym.normalize_bin_types(bin_types))
    getters = {
        "tcache": lambda: allocator.tcachebins(None),
        "fastbins": lambda: allocator.fastbins(arena.address),
        "unsortedbin": lambda: allocator.unsortedbin(arena.address),
        "smallbins": lambda: allocator.smallbins(arena.address),
        "largebins": lambda: allocator.largebins(arena.address),
    }
    bins_out: dict[str, Any] = {}
    any_truncated = False
    for name in ("tcache", "fastbins", "unsortedbin", "smallbins", "largebins"):
        if name not in requested:
            continue
        if name == "tcache" and not has_tcache:
            bins_out[name] = {}
            continue
        try:
            col = getters[name]()
            serialized, was_trunc = pwn._serialize_bins_collection(
                col,
                include_empty=include_empty,
                limit=limit,
                sentinel_resolver=pwn._circular_bin_sentinel_resolver(allocator, arena, name),
            )
            bins_out[name] = serialized
            if was_trunc:
                any_truncated = True
        except Exception as exc:
            bins_out[name] = {"error": str(exc)}
    out: dict[str, Any] = {
        "supported": True,
        "has_tcache": has_tcache,
        "initialized": True,
        "glibc_version": glibc_ver,
        "bins": bins_out,
    }
    if any_truncated:
        out["truncated"] = True
    return out


def _chunk_from_addr(allocator: Any, addr: int) -> dict[str, Any] | None:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    try:
        from pwndbg.aglib.heap.ptmalloc import Chunk  # type: ignore[import-not-found]

        c = Chunk(addr)
        size = int(c.size) if c.size is not None else None
        real_size = int(c.real_size) if c.real_size is not None else None
        info: dict[str, Any] = {
            "addr": hex(int(c.address)),
            "size": hex(size) if size is not None else None,
            "real_size": hex(real_size) if real_size is not None else None,
            "flags": {
                "prev_inuse": bool(c.prev_inuse),
                "is_mmapped": bool(c.is_mmapped),
                "non_main_arena": bool(c.non_main_arena),
            },
            "is_top_chunk": bool(c.is_top_chunk),
        }
        try:
            info["in_use"] = bool(not c.is_top_chunk and pwn._is_chunk_in_use(c))
        except Exception:
            pass
        return info
    except Exception:
        return None


def _is_chunk_in_use(chunk: Any) -> bool:
    nxt = chunk.next_chunk()
    if nxt is None:
        return True
    return bool(nxt.prev_inuse)


def _heap_chunks(
    allocator: Any,
    glibc_ver: str | None,
    start_addr: int | None = None,
    limit: int = 32,
    offset: int = 0,
) -> dict[str, Any]:
    from pwndbg.aglib.heap.ptmalloc import Heap  # type: ignore[import-not-found]

    try:
        heap = Heap(start_addr) if start_addr is not None else allocator.main_arena.active_heap
        chunks: list[dict[str, Any]] = []
        total = 0
        for c in heap:
            if total >= offset and len(chunks) < limit:
                size = int(c.size) if c.size is not None else None
                real_size = int(c.real_size) if c.real_size is not None else None
                entry: dict[str, Any] = {
                    "addr": hex(int(c.address)),
                    "size": hex(size) if size is not None else None,
                    "real_size": hex(real_size) if real_size is not None else None,
                    "prev_inuse": bool(c.prev_inuse),
                    "is_top_chunk": bool(c.is_top_chunk),
                }
                chunks.append(entry)
            total += 1
            if total >= offset + limit + 512:
                break
        return {
            "supported": True,
            "initialized": True,
            "glibc_version": glibc_ver,
            "heap_start": hex(int(heap.start)),
            "heap_end": hex(int(heap.end)),
            "offset": offset,
            "returned": len(chunks),
            "total_scanned": total,
            "chunks": chunks,
        }
    except Exception as exc:
        return {"supported": True, "error": str(exc)}


def _heap_chunk_at(allocator: Any, addr: int) -> dict[str, Any]:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    info = pwn._chunk_from_addr(allocator, addr)
    if info is None:
        return {"supported": True, "error": f"Failed to parse chunk at {hex(addr)}"}
    # Add short payload/fd-bk preview
    try:
        ptrsize = pwn.fb.get_arch_info()["ptrsize"]
        raw = pwn.pwndbg.aglib.memory.read(addr + 2 * ptrsize, min(32, max(16, 2 * ptrsize)))
        info["user_data_addr"] = hex(addr + 2 * ptrsize)
        info["user_data_hex"] = raw.hex()
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
        info["user_data_ascii"] = printable
    except Exception:
        pass
    return {"supported": True, "chunk": info}
