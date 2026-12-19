"""Native pwndbg (`pwndbg.aglib.*` / `pwndbg.chain`) structured adapter.

Gracefully degrades to `gdb_fallback` when pwndbg is absent or when an individual
pwndbg subsystem (e.g. heap before libc initialization) is unavailable.
Strictly stdlib + `gdb` + optional `pwndbg` only.
"""

from __future__ import annotations

import os
import re
from functools import cached_property, lru_cache
from typing import Any

import gdb

from agentic_pwndbg.bridge import gdb_fallback as fb
from agentic_pwndbg.elf_reader import PT_LOAD, ElfFile, Symbol

_STT_TLS = 6

try:
    import pwndbg  # type: ignore[import-not-found]
    import pwndbg.aglib  # type: ignore[import-not-found]
    import pwndbg.aglib.disasm  # type: ignore[import-not-found]
    import pwndbg.aglib.elf  # type: ignore[import-not-found]
    import pwndbg.aglib.heap  # type: ignore[import-not-found]
    import pwndbg.aglib.memory  # type: ignore[import-not-found]
    import pwndbg.aglib.symbol  # type: ignore[import-not-found]
    import pwndbg.aglib.vmmap  # type: ignore[import-not-found]
    import pwndbg.chain  # type: ignore[import-not-found]
    import pwndbg.search  # type: ignore[import-not-found]

    try:
        import pwndbg.libc as pwndbg_libc  # type: ignore[import-not-found]
    except Exception:
        pwndbg_libc = None  # type: ignore[assignment]

    HAS_PWNDBG = True
except Exception:
    pwndbg = None  # type: ignore[assignment]
    pwndbg_libc = None  # type: ignore[assignment]
    HAS_PWNDBG = False


def disable_pwndbg_noise() -> None:
    """Disable pwndbg auto-context printing and tips so bridge stays silent and fast."""
    if not HAS_PWNDBG:
        return
    try:
        pwndbg.config.context_sections.value = ""
    except Exception:
        try:
            gdb.execute('set context-sections ""', to_string=True)
        except Exception:
            pass
    for param_name, val in (
        ("show_tips", False),
        ("disable_colors", True),
    ):
        try:
            param = getattr(pwndbg.config, param_name, None)
            if param is not None:
                param.value = val
        except Exception:
            pass


def get_binary_profile() -> dict[str, Any]:
    base = fb.get_binary_profile()
    if not HAS_PWNDBG:
        return base
    base["pwndbg_loaded"] = True
    base["pwndbg_version"] = getattr(pwndbg, "__version__", "unknown")

    # Best-effort checksec extraction
    checksec: dict[str, Any] = {}
    try:
        out = fb.strip_ansi(gdb.execute("checksec", to_string=True))
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                key = k.strip().lower().replace(" ", "_")
                if key in ("relro", "stack", "nx", "pie", "canary", "fortify", "rpath", "runpath", "stripped", "debuginfo"):
                    checksec[key] = v.strip()
    except Exception:
        pass
    base["checksec"] = checksec

    try:
        entry = pwndbg.aglib.elf.entry()
        if entry:
            base["entry_point"] = hex(int(entry))
    except Exception:
        pass
    return base


def get_vmmap() -> list[dict[str, Any]]:
    if not HAS_PWNDBG or not fb.is_process_alive():
        return fb.get_vmmap()
    try:
        pages = pwndbg.aglib.vmmap.get()
        entries: list[dict[str, Any]] = []
        first_seen_base: dict[str, int] = {}
        for p in pages:
            start = int(p.vaddr)
            size = int(p.memsz)
            end = start + size
            obj = str(getattr(p, "objfile", "") or "")
            if obj and obj not in first_seen_base:
                first_seen_base[obj] = start
            entries.append(
                {
                    "start": start,
                    "end": end,
                    "size": size,
                    "perms": str(getattr(p, "permstr", getattr(p, "permstring", ""))),
                    "offset": int(getattr(p, "offset", 0)),
                    "objfile": obj,
                    "base": first_seen_base.get(obj, start),
                }
            )
        if entries:
            return entries
    except Exception:
        pass
    return fb.get_vmmap()


def get_auxv_target_base(mappings: list[dict[str, Any]]) -> int | None:
    """Infer main executable mapping base via Linux auxv (AT_PHDR / AT_ENTRY)."""
    if not fb.is_process_alive():
        return None
    try:
        out = fb.strip_ansi(gdb.execute("info auxv", to_string=True))
    except Exception:
        return None
    candidates: list[int] = []
    for key in ("AT_PHDR", "AT_ENTRY"):
        m = re.search(rf"\b{key}\b.*?(0x[0-9a-fA-F]+)", out)
        if m:
            candidates.append(int(m.group(1), 16))
    for addr in candidates:
        for seg in mappings:
            if seg["start"] <= addr < seg["end"]:
                obj = seg.get("objfile") or ""
                base_name = obj.rsplit("/", 1)[-1]
                # Skip dynamic loader mapping
                if base_name.startswith(("ld-linux", "ld-")):
                    continue
                return int(seg["base"])
    return None


def get_bases(
    mappings: list[dict[str, Any]] | None = None,
    *,
    target_binary: str | None = None,
) -> dict[str, int]:
    mappings = mappings if mappings is not None else get_vmmap()
    bases = fb.get_bases(mappings)
    launched_via_loader = False

    # Identify dynamic loader mapping explicitly
    for m in mappings:
        obj = m.get("objfile") or ""
        bname = obj.rsplit("/", 1)[-1]
        if bname.startswith(("ld-linux", "ld-")):
            bases["ld"] = int(m["base"])
            bases["loader"] = int(m["base"])
            break

    # Resolve real target_pie with strict priority:
    # 1. Exact/basename match against explicit `target_binary` in vmmap
    # 2. auxv AT_PHDR / AT_ENTRY mapping (non-loader)
    # 3. pwndbg.aglib.elf.exe() ONLY when it is not the dynamic loader
    target_pie: int | None = None
    if target_binary:
        real_target = os.path.realpath(target_binary)
        target_name = os.path.basename(real_target)
        for m in mappings:
            obj = m.get("objfile") or ""
            if not obj:
                continue
            if obj == real_target or os.path.basename(obj) == target_name:
                target_pie = int(m["base"])
                break

    if target_pie is None:
        target_pie = get_auxv_target_base(mappings)

    if target_pie is None and HAS_PWNDBG and fb.is_process_alive():
        try:
            exe_base = pwndbg.aglib.elf.exe()
            if exe_base is not None:
                cand = int(exe_base.address)
                if cand != bases.get("loader"):
                    target_pie = cand
        except Exception:
            pass

    if target_pie is not None:
        bases["pie"] = target_pie
        bases["target_pie"] = target_pie
    elif "pie" in bases and bases["pie"] == bases.get("loader"):
        # Never misreport loader base as target PIE
        launched_via_loader = True
        bases.pop("pie", None)

    if launched_via_loader:
        pass
    return bases


def format_chain(value: int, limit: int = 5) -> str:
    if not HAS_PWNDBG or not fb.is_process_alive():
        return ""
    try:
        formatted = pwndbg.chain.format(value, limit=limit)
        cleaned = fb.strip_ansi(str(formatted)).strip()
        # Avoid redundant output when chain is just the raw hex value itself
        if cleaned.lower() in (hex(value).lower(), f"0x{value:x}", "0x0"):
            return ""
        return cleaned
    except Exception:
        return ""


def get_registers_and_chains() -> tuple[dict[str, int], dict[str, str]]:
    regs = fb.get_registers()
    chains: dict[str, str] = {}
    if not HAS_PWNDBG or not fb.is_process_alive():
        return regs, chains

    # Prefer pwndbg.aglib.regs when available for architecture completeness
    try:
        gpr_names = list(pwndbg.aglib.regs.gpr)
        extra = [n for n in (pwndbg.aglib.regs.pc_name, pwndbg.aglib.regs.stack, pwndbg.aglib.regs.frame, "eflags", "cpsr") if n]
        ordered = []
        for n in gpr_names + extra:
            if n and n not in ordered:
                ordered.append(n)
        pw_regs: dict[str, int] = {}
        for name in ordered:
            val = pwndbg.aglib.regs[name]
            if val is not None:
                pw_regs[name] = int(val)
        if pw_regs:
            regs = pw_regs
    except Exception:
        pass

    skip_chain = {"eflags", "cpsr", "flags", "cs", "ss", "ds", "es", "fs", "gs"}
    for name, val in regs.items():
        if name in skip_chain or val < 0x1000:
            continue
        ch = format_chain(val, limit=4)
        if ch:
            chains[name] = ch
    return regs, chains


def get_disasm(address: int | None = None, before: int = 2, after: int = 6) -> list[dict[str, Any]]:
    if not HAS_PWNDBG or not fb.is_process_alive():
        return fb.get_disasm(address=address, before=before, after=after)
    pc = fb.get_pc()
    target = address if address is not None else pc
    if target is None:
        return []
    try:
        insns, _ = pwndbg.aglib.disasm.near(target, instructions=max(1, after + 1), emulate=True)
        out: list[dict[str, Any]] = []
        for ins in insns:
            addr = int(ins.address)
            mnemonic = getattr(ins, "mnemonic", "")
            op_str = getattr(ins, "op_str", "")
            asm_str = f"{mnemonic} {op_str}".strip()
            entry: dict[str, Any] = {
                "addr": hex(addr),
                "current": addr == pc,
                "asm": asm_str,
            }
            target_const = getattr(ins, "target_const", None)
            target_val = getattr(ins, "target", None)
            if target_val is not None:
                sym = None
                try:
                    sym = pwndbg.aglib.symbol.resolve_addr(int(target_val))
                except Exception:
                    pass
                if sym:
                    entry["target"] = sym
            cond = getattr(ins, "condition", None)
            if cond is not None and str(cond) not in ("InstructionCondition.UNDETERMINED", "UNDETERMINED"):
                entry["branch"] = str(cond).split(".")[-1].lower()
            if addr == pc and mnemonic.startswith("call"):
                args_summary = _get_call_args_summary()
                if args_summary:
                    entry["call_args"] = args_summary
            if target_const is not None and "target" not in entry:
                entry["target_const"] = hex(int(target_const))
            out.append(entry)
        if out:
            return out
    except Exception:
        pass
    return fb.get_disasm(address=address, before=before, after=after)


def _get_call_args_summary() -> list[str]:
    try:
        import pwndbg.arguments  # type: ignore[import-not-found]

        args = pwndbg.arguments.get(pwndbg.aglib.disasm.one(fb.get_pc()))
        res: list[str] = []
        for arg, val in args[:6]:
            name = getattr(arg, "name", None) or "arg"
            val_int = int(val)
            ch = format_chain(val_int, limit=3)
            res.append(f"{name}={ch or hex(val_int)}")
        return res
    except Exception:
        return []


def telescope(addr: int, count: int = 8) -> list[dict[str, Any]]:
    if not HAS_PWNDBG or not fb.is_process_alive():
        return fb.telescope_plain(addr, count=count)
    ptrsize = fb.get_arch_info()["ptrsize"]
    endian = fb.get_arch_info()["endian"]
    rows: list[dict[str, Any]] = []
    try:
        raw = pwndbg.aglib.memory.read(addr, ptrsize * count)
    except Exception as exc:
        return [{"error": str(exc)}]
    for i in range(count):
        slot_addr = addr + i * ptrsize
        val = int.from_bytes(raw[i * ptrsize : (i + 1) * ptrsize], endian)
        chain_str = format_chain(val, limit=5) or hex(val)
        rows.append(
            {
                "offset": f"+0x{i * ptrsize:02x}",
                "addr": hex(slot_addr),
                "val": hex(val),
                "chain": chain_str,
            }
        )
    return rows


def search_memory(
    pattern: bytes,
    perms_filter: str | None = None,
    mapping_filter: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    if not HAS_PWNDBG or not fb.is_process_alive():
        return fb.search_memory_plain(
            pattern, perms_filter=perms_filter, mapping_filter=mapping_filter, limit=limit
        )
    try:
        mappings = get_vmmap()
        selected_mappings = []
        for m in mappings:
            if "r" not in m["perms"]:
                continue
            if perms_filter and any(c not in m["perms"] for c in perms_filter if c != "-"):
                continue
            if mapping_filter and mapping_filter.lower() not in (m["objfile"] or "").lower():
                continue
            selected_mappings.append(m)

        hits: list[dict[str, Any]] = []
        has_more = False
        for m in selected_mappings:
            remaining = limit - len(hits)
            if remaining <= 0:
                has_more = True
                break
            try:
                gen = pwndbg.search.search(
                    pattern,
                    start=m["start"],
                    end=m["end"],
                    limit=remaining + 1,
                )
                for found in gen:
                    if len(hits) < limit:
                        addr = int(found)
                        obj = m["objfile"].rsplit("/", 1)[-1] if m["objfile"] else "anon"
                        hits.append(
                            {
                                "addr": hex(addr),
                                "mapping": obj,
                                "offset": hex(addr - m["base"]),
                                "perms": m["perms"],
                            }
                        )
                    else:
                        has_more = True
                        break
            except Exception:
                continue
        return {"returned": len(hits), "has_more": has_more, "hits": hits}
    except Exception:
        return fb.search_memory_plain(
            pattern, perms_filter=perms_filter, mapping_filter=mapping_filter, limit=limit
        )


def get_got_plt(limit: int = 60, name_filter: str | None = None) -> dict[str, Any]:
    if not HAS_PWNDBG:
        return {"supported": False, "reason": "pwndbg not loaded", "entries": []}
    try:
        out = fb.strip_ansi(gdb.execute("got", to_string=True))
        entries: list[dict[str, Any]] = []
        # Typical pwndbg got line: `[0x555555558018] puts@GLIBC_2.2.5 -> 0x7ffff7e05be0 (puts)`
        pat = re.compile(r"\[(0x[0-9a-fA-F]+)\]\s+(\S+)\s*->\s*(.+)")
        for line in out.splitlines():
            m = pat.search(line)
            if not m:
                continue
            sym = m.group(2)
            if name_filter and name_filter.lower() not in sym.lower():
                continue
            entries.append({"got_addr": m.group(1), "symbol": sym, "target": m.group(3).strip()})
            if len(entries) >= limit:
                break
        return {"supported": True, "count": len(entries), "entries": entries}
    except Exception as exc:
        return {"supported": False, "error": str(exc), "entries": []}


def _find_heap_region(
    mappings: list[dict[str, Any]] | None = None,
) -> tuple[int, int, list[int]] | None:
    """Find and merge all `[heap]` VMAs, preserving each sub-VMA start for leading-zero-page scanning."""
    mappings = mappings if mappings is not None else get_vmmap()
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
    if HAS_PWNDBG and pwndbg_libc is not None:
        try:
            v = pwndbg_libc.version()
            if v:
                return ".".join(str(x) for x in v)
        except Exception:
            pass
    # Fallback: parse libc path in vmmap (e.g. libc-2.31.so or 2.31-0ubuntu9.9) or bounded local target libc banner scan
    import os

    libc_paths: list[str] = []
    for m in get_vmmap():
        obj = m.get("objfile") or ""
        base = obj.rsplit("/", 1)[-1]
        base_low = base.lower()
        if base_low.startswith(("libc.so", "libc-")):
            if obj not in libc_paths:
                libc_paths.append(obj)
            m_ver = re.search(r"libc-(\d+\.\d+(?:[-.\w]+)?)", base)
            if m_ver:
                return m_ver.group(1)
    pid = fb.get_inferior_pid()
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
    if HAS_PWNDBG:
        try:
            return bytes(pwndbg.aglib.memory.read(addr, size))
        except Exception:
            pass
    return fb.read_memory(addr, size)


def _sanitize_symbolic_fallback_reason(exc: Exception) -> str:
    msg = str(exc).strip()
    if isinstance(exc, (TypeError, AttributeError)) and (
        "NoneType" in msg or "subscriptable" in msg or "has no attribute" in msg
    ):
        return "stripped_libc_missing_debuginfo"
    return msg or type(exc).__name__


def _libc_rw_segments_and_malloc_hook() -> tuple[list[tuple[int, int]], int | None]:
    """Return writable libc VMA ranges and runtime `__malloc_hook` address (if exported in dynsym)."""
    mappings = get_vmmap()
    libc_path = next((m["objfile"] for m in mappings if is_libc_path(m.get("objfile") or "")), None)
    if libc_path is None:
        return [], None
    libc_maps = [m for m in mappings if m.get("objfile") == libc_path]
    rw_segments: list[tuple[int, int]] = []
    for m in libc_maps:
        perms = str(m.get("perms") or "")
        if "r" in perms and "w" in perms:
            rw_segments.append((int(m["start"]), int(m["end"])))

    elf = get_local_elf(libc_path, local=fb.is_local_native_target())
    if elf is None:
        return rw_segments, None
    bias = module_load_bias(elf, libc_maps)
    start, end = module_address_range(libc_maps, mappings, elf, bias)
    try:
        match = module_elf_symbol("__malloc_hook", elf, bias, start, end, module_key="libc")
    except ThreadLocalSymbolError:
        return rw_segments, None
    return rw_segments, match[0] if match is not None else None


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
    if not fb.is_process_alive():
        return {"supported": False, "error": "No live process"}

    # Optionally load extra symbol files (e.g. libc debuginfo) before querying
    if symbol_files:
        for sf in symbol_files:
            try:
                gdb_sf = str(sf).replace("\\", "\\\\").replace(" ", "\\ ")
                gdb.execute(f"add-symbol-file {gdb_sf}", to_string=True)
            except Exception:
                pass

    from agentic_pwndbg.bridge import heap_nosym as nosym

    norm_bin_types = (
        nosym.normalize_bin_types(bin_types)
        if view == "bins" and bin_types is not None
        else None
    )

    arch_info = fb.get_arch_info()
    ptrsize = int(arch_info["ptrsize"])
    endian = str(arch_info["endian"])
    glibc_ver = _detect_glibc_version()
    has_tcache = nosym.has_tcache_support(glibc_ver)
    detected_region = _find_heap_region()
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
        tcache = nosym.inspect_tcache(
            _read_mem_bytes,
            heap_region[0],
            heap_region[1],
            glibc_version=glibc_ver,
            ptrsize=ptrsize,
            endian=endian,
            include_empty=include_empty,
            vma_starts=heap_region[2],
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
                tcache = nosym.inspect_tcache(
                    _read_mem_bytes,
                    heap_region[0],
                    heap_region[1],
                    glibc_version=glibc_ver,
                    ptrsize=ptrsize,
                    endian=endian,
                    vma_starts=heap_region[2],
                )
            walked = nosym.walk_heap_chunks(
                _read_mem_bytes,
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
            _read_mem_bytes,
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
    if HAS_PWNDBG:
        try:
            allocator = getattr(pwndbg.aglib.heap, "current", None)
            if allocator is not None:
                if main_arena_addr is not None:
                    try:
                        gdb.execute(f"set main-arena {hex(main_arena_addr)}", to_string=True)
                    except Exception:
                        pass
                if allocator.is_initialized() and allocator.main_arena is not None:
                    pwndbg_ready = True
        except Exception as exc:
            pwndbg_err = _sanitize_symbolic_fallback_reason(exc)

    # Prepare tcache metadata when heap exists and glibc supports tcache (>= 2.26)
    tcache_meta = (
        nosym.inspect_tcache(
            _read_mem_bytes,
            heap_region[0],
            heap_region[1],
            glibc_version=glibc_ver,
            ptrsize=ptrsize,
            endian=endian,
            vma_starts=heap_region[2],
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
                _read_mem_bytes,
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
            return _heap_chunk_at(allocator, address)
        return {"supported": True, "error": "No [heap] mapping and libc symbols unavailable"}

    if view == "chunks":
        if heap_region is not None:
            walked = nosym.walk_heap_chunks(
                _read_mem_bytes,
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
            return _heap_chunks(allocator, glibc_ver, start_addr=address, limit=limit, offset=offset)
        return {"supported": True, "initialized": False, "message": "No [heap] mapping found yet."}

    # Direct symbol-free main_arena parsing when caller passed `main_arena_addr` OR via automatic heuristic discovery
    walked_for_summary: dict[str, Any] | None = None
    arena_nosym: dict[str, Any] | None = None
    arena_mode = "main_arena_nosym"
    arena_method: str | None = "explicit" if main_arena_addr is not None else None
    resolved_arena_addr = main_arena_addr

    if not pwndbg_ready and resolved_arena_addr is None and heap_region is not None and view in ("summary", "bins"):
        walked_for_summary = nosym.walk_heap_chunks(
            _read_mem_bytes,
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
            rw_segs, malloc_hook_addr = _libc_rw_segments_and_malloc_hook()
            located = nosym.locate_main_arena_nosym(
                _read_mem_bytes,
                heap_region[0],
                heap_region[1],
                rw_segments=rw_segs,
                glibc_version=glibc_ver,
                malloc_hook_addr=malloc_hook_addr,
                top_chunk_addr=top_chunk_int,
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
                _read_mem_bytes,
                resolved_arena_addr,
                glibc_version=glibc_ver,
                ptrsize=ptrsize,
                endian=endian,
                bin_types=norm_bin_types if view == "bins" else None,
            )
        except Exception as exc:
            pwndbg_err = _sanitize_symbolic_fallback_reason(exc)

    if view == "summary":
        if pwndbg_ready:
            try:
                res = _heap_summary(allocator, glibc_ver)
                res["mode"] = "symbolic"
                res["has_tcache"] = has_tcache
                if tcache_meta and tcache_meta.get("anomalies"):
                    res["tcache_anomalies"] = tcache_meta["anomalies"]
                return res
            except Exception as exc:
                pwndbg_err = _sanitize_symbolic_fallback_reason(exc)
        if heap_region is None and arena_nosym is None:
            return {
                "supported": True,
                "has_tcache": has_tcache,
                "initialized": False,
                "message": "Heap allocator is not yet initialized (no [heap] mapping observed).",
            }
        walked = walked_for_summary or (
            nosym.walk_heap_chunks(
                _read_mem_bytes,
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
                res = _heap_bins(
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
                pwndbg_err = _sanitize_symbolic_fallback_reason(exc)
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
    if bin_kind not in ("unsortedbin", "smallbins", "largebins") or arena is None:
        return None
    try:
        ptrsize = int(fb.get_arch_info()["ptrsize"])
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
    items = list(chain[:24])
    if is_corrupted:
        return [hex(int(x)) if isinstance(x, int) else str(x) for x in items]
    while items and _parse_chain_int(items[-1]) == 0:
        items.pop()
    if sentinel_addr is not None:
        while items and _parse_chain_int(items[-1]) == sentinel_addr:
            items.pop()
        while items and _parse_chain_int(items[0]) == sentinel_addr:
            items.pop(0)
        while items and _parse_chain_int(items[-1]) == 0:
            items.pop()
    return [hex(int(x)) if isinstance(x, int) else str(x) for x in items]


def _serialize_bins_collection(
    bins_obj: Any,
    *,
    include_empty: bool = False,
    limit: int | None = None,
    sentinel_resolver: Any = None,
) -> tuple[dict[str, Any], bool]:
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
        fd_clean = _clean_bin_chain(
            fd_chain,
            sentinel_addr=expected_sentinel,
            is_corrupted=is_corrupted,
        )
        bk_clean = _clean_bin_chain(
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
    arena = allocator.main_arena
    arena_addr = int(arena.address) if arena is not None else None
    top_addr = None
    top_size = None
    try:
        top_addr = int(arena.top)
        top_chunk = _chunk_from_addr(allocator, top_addr)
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
            serialized, _ = _serialize_bins_collection(
                col,
                include_empty=False,
                sentinel_resolver=_circular_bin_sentinel_resolver(allocator, arena, name),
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
            serialized, was_trunc = _serialize_bins_collection(
                col,
                include_empty=include_empty,
                limit=limit,
                sentinel_resolver=_circular_bin_sentinel_resolver(allocator, arena, name),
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
            info["in_use"] = bool(not c.is_top_chunk and _is_chunk_in_use(c))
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
    info = _chunk_from_addr(allocator, addr)
    if info is None:
        return {"supported": True, "error": f"Failed to parse chunk at {hex(addr)}"}
    # Add short payload/fd-bk preview
    try:
        ptrsize = fb.get_arch_info()["ptrsize"]
        raw = pwndbg.aglib.memory.read(addr + 2 * ptrsize, min(32, max(16, 2 * ptrsize)))
        info["user_data_addr"] = hex(addr + 2 * ptrsize)
        info["user_data_hex"] = raw.hex()
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
        info["user_data_ascii"] = printable
    except Exception:
        pass
    return {"supported": True, "chunk": info}


def is_libc_path(path: str) -> bool:
    return os.path.basename(path).lower().startswith(("libc.so", "libc-"))


def is_loader_path(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name.startswith("ld-linux") or (name.startswith("ld-") and ".so" in name)


def is_deleted_mapping(path: str) -> bool:
    return path.endswith(" (deleted)")


class _IndexedElfFile(ElfFile):
    @cached_property
    def _symbol_index(self) -> dict[str, list[Symbol]]:
        return super().all_symbols()

    def all_symbols(self) -> dict[str, list[Symbol]]:
        return self._symbol_index


@lru_cache(maxsize=16)
def _read_elf(path: str, mtime_ns: int, size: int) -> ElfFile:
    return _IndexedElfFile.from_path(path)


def get_local_elf(path: str, *, local: bool) -> ElfFile | None:
    if not local or not path or is_deleted_mapping(path):
        return None
    path = os.path.realpath(path)
    try:
        if os.path.isfile(path):
            stat = os.stat(path)
            return _read_elf(path, stat.st_mtime_ns, stat.st_size)
    except (OSError, ValueError):
        pass
    return None


def get_libc_debuginfo(
    path: str,
    elf: ElfFile | None,
    *,
    local: bool,
    debug_path: str | None = None,
    build_id: str | None = None,
) -> ElfFile | None:
    if not local or is_deleted_mapping(path):
        return None
    if debug_path:
        mapped_id = elf.build_id if elf is not None else None
        if not build_id or build_id == mapped_id:
            debug = get_local_elf(debug_path, local=local)
            if debug is not None and (not mapped_id or debug.build_id == mapped_id):
                return debug

    # GDB can also load a host-installed separate debug file via a build ID or debuglink.
    mapped_path = os.path.realpath(path)
    for obj in gdb.objfiles():
        owner = getattr(obj, "owner", None)
        if owner and owner.filename and os.path.realpath(owner.filename) == mapped_path:
            debug = get_local_elf(obj.filename or "", local=local)
            if debug is not None:
                return debug
    return None


def module_load_bias(elf: ElfFile | None, mappings: list[dict[str, Any]]) -> int:
    base = min(m.get("base", m["start"]) for m in mappings)
    if elf is None:
        return base
    bias = elf.load_bias_from_mappings(mappings)
    return bias if bias is not None else (base if elf.is_pie else 0)


def module_address_range(
    mappings: list[dict[str, Any]],
    vmmap: list[dict[str, Any]],
    elf: ElfFile | None,
    load_bias: int,
) -> tuple[int, int]:
    start = min(m["start"] for m in mappings)
    end = max(m["end"] for m in mappings)
    if elf is not None:
        # The zero-filled tail of the last PT_LOAD can live in an adjacent anonymous VMA.
        for seg in elf.segments:
            seg_start = load_bias + seg.vaddr
            seg_end = seg_start + seg.memsz
            if seg.type == PT_LOAD and seg.memsz > seg.filesz and seg_start <= end < seg_end:
                for m in vmmap:
                    if m["start"] == end and not m.get("objfile"):
                        end = min(m["end"], seg_end)
                        break
    return start, end


def module_gdb_symbol(name: str, start: int, end: int) -> int | None:
    if not re.fullmatch(r"[A-Za-z_.$][\w.$@]*", name):
        return None
    try:
        val = gdb.parse_and_eval(f"&'{name}'")
        addr = int(val.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
    except (gdb.error, TypeError, ValueError):
        return None
    return addr if start <= addr < end else None


class ThreadLocalSymbolError(ValueError):
    """An ELF symbol requires GDB to compute a thread-specific address."""


def module_tls_symbol(name: str, path: str) -> int | None:
    if not fb.is_process_alive():
        return None
    mapped_path = os.path.realpath(path)
    for obj in gdb.objfiles():
        module = getattr(obj, "owner", None) or obj
        if not module.filename or os.path.realpath(module.filename) != mapped_path:
            continue
        try:
            # GDB evaluates the symbol in the selected thread and keeps the lookup objfile-scoped.
            symbol = obj.lookup_global_symbol(name) or obj.lookup_static_symbol(name)
            if symbol is not None:
                return int(symbol.value().address)
        except (AttributeError, gdb.error, RuntimeError, TypeError, ValueError):
            continue
    return None


def module_elf_symbol(
    name: str, elf: ElfFile | None, bias: int, start: int, end: int, *, module_key: str
) -> tuple[int, str] | None:
    if elf is not None and (symbol := elf.resolve_symbol(name)) is not None:
        if symbol.type == _STT_TLS:
            raise ThreadLocalSymbolError(
                f"Symbol '{module_key}!{name}' is thread-local (STT_TLS) and cannot be resolved "
                "from static ELF offset"
            )
        addr = bias + symbol.value
        if start <= addr < end:
            return addr, symbol.source
    return None


def get_libc_info(
    mappings: list[dict[str, Any]] | None = None,
    *,
    debug_path: str | None = None,
    build_id: str | None = None,
    local: bool | None = None,
) -> dict[str, Any]:
    """Return structured info about the loaded libc (path, version, base, key symbols).

    Symbol offsets are read from the loaded libc ELF's dynsym/symtab so resolution
    stays scoped to the session's libc instead of GDB's global (weak) symbol lookup.
    """
    mappings = mappings if mappings is not None else get_vmmap()
    if local is None:
        local = fb.is_local_native_target()
    bases = get_bases(mappings)
    libc_base = bases.get("libc")
    libc_path = next((m["objfile"] for m in mappings if is_libc_path(m.get("objfile") or "")), None)

    version = None
    if HAS_PWNDBG and pwndbg_libc is not None and not is_deleted_mapping(libc_path or ""):
        try:
            v = pwndbg_libc.version()
            if v:
                version = ".".join(str(x) for x in v)
        except Exception:
            pass

    elf = get_local_elf(libc_path or "", local=local)
    symbols: dict[str, Any] = {}
    resolution_parts: set[str] = set()
    if libc_path:
        libc_maps = [m for m in mappings if m.get("objfile") == libc_path]
        if libc_base is None:
            libc_base = min(m.get("base", m["start"]) for m in libc_maps)
        bias = module_load_bias(elf, libc_maps)
        start, end = module_address_range(libc_maps, mappings, elf, bias)
        debug = get_libc_debuginfo(libc_path, elf, local=local, debug_path=debug_path, build_id=build_id)
        key_symbols = ("puts", "printf", "system", "read", "write", "malloc", "free", "execve", "exit")
        allocator_symbols = (
            "main_arena", "_int_malloc", "_int_free", "__malloc_hook", "__free_hook",
            "__memalign_hook", "__realloc_hook", "environ",
        )
        for name in (*key_symbols, *allocator_symbols):
            try:
                match = module_elf_symbol(
                    name, elf, bias, start, end, module_key="libc",
                ) or module_elf_symbol(name, debug, bias, start, end, module_key="libc")
            except ThreadLocalSymbolError:
                continue
            if match is not None:
                addr, source = match
            else:
                addr = module_gdb_symbol(name, start, end)
                if addr is None:
                    continue
                source = "gdb_fallback"
            # Preserve the aggregate source for the original set of key symbols.
            if name in key_symbols:
                resolution_parts.add("elf" if match is not None else source)
            symbols[name] = {"addr": hex(addr), "offset": hex(addr - libc_base), "source": source}

        if fb.is_process_alive():
            try:
                sh_res = search_memory(b"/bin/sh\x00", mapping_filter=libc_path, limit=1)
                if sh_res.get("hits"):
                    hit_addr = int(sh_res["hits"][0]["addr"], 16)
                    if start <= hit_addr < end:
                        symbols["/bin/sh"] = {
                            "addr": hex(hit_addr),
                            "offset": hex(hit_addr - libc_base),
                        }
            except Exception:
                pass

    if not resolution_parts:
        symbol_resolution = "unavailable"
    elif resolution_parts == {"elf"}:
        symbol_resolution = "elf"
    elif resolution_parts == {"gdb_fallback"}:
        symbol_resolution = "gdb_fallback"
    else:
        symbol_resolution = "elf+gdb_fallback"

    ld_path: str | None = None
    ld_build_id: str | None = None
    for m in mappings:
        obj = m.get("objfile") or ""
        if is_loader_path(obj):
            ld_path = obj
            ld_elf = get_local_elf(obj, local=local)
            if ld_elf is not None:
                ld_build_id = ld_elf.build_id
            break

    out_libc: dict[str, Any] = {
        "loaded": libc_base is not None,
        "path": libc_path,
        "build_id": elf.build_id if elf is not None else None,
        "version": version,
        "base": hex(libc_base) if libc_base is not None else None,
        "symbol_resolution": symbol_resolution,
        "symbols": symbols,
    }
    if ld_path:
        out_libc["ld_path"] = ld_path
    if ld_build_id:
        out_libc["ld_build_id"] = ld_build_id
    return out_libc


_STDIN_FUNC_RE = re.compile(
    r"^(?:__gi_)?(?:__)?(?:libc_)?(?:read(?:_nocancel)?|fgets|getchar|getline|getdelim|gets|"
    r"(?:__isoc\d+_)?(?:v)?scanf|_io_(?:new_)?file_underflow|_io_default_uflow)(?:@.*)?$",
    re.IGNORECASE,
)


def _is_stdin_read_frame(func_name: str) -> bool:
    name = (func_name or "").strip()
    if not name or "thread" in name.lower():
        return False
    return bool(_STDIN_FUNC_RE.match(name))


def detect_stdin_block_hint() -> str | None:
    """Detect whether the stopped inferior is likely blocked waiting on stdin (fd 0)."""
    if not fb.is_process_alive():
        return None
    bt = fb.get_backtrace(limit=5)
    func_names = [f.get("func", "") for f in bt]
    if any(_is_stdin_read_frame(fn) for fn in func_names):
        regs = fb.get_registers()
        # On x86_64 Linux syscall read(fd=rdi, ...), fd == 0 means stdin;
        # On aarch64, x0 == 0.
        fd_reg = regs.get("rdi") if "rdi" in regs else regs.get("x0")
        if fd_reg in (0, None):
            return "inferior_likely_waiting_for_stdin"
    return None
