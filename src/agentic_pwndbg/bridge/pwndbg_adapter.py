"""Native pwndbg (`pwndbg.aglib.*` / `pwndbg.chain`) structured adapter.

Gracefully degrades to `gdb_fallback` when pwndbg is absent or when an individual
pwndbg subsystem (e.g. heap before libc initialization) is unavailable.
Strictly stdlib + `gdb` + optional `pwndbg` only.
"""

from __future__ import annotations

import importlib
import os
import re
from functools import cached_property as cached_property
from functools import lru_cache as lru_cache
from typing import Any

import gdb

from agentic_pwndbg.bridge import gdb_fallback as fb
from agentic_pwndbg.bridge.pwn_heap import _chunk_from_addr as _chunk_from_addr
from agentic_pwndbg.bridge.pwn_heap import (
    _circular_bin_sentinel_resolver as _circular_bin_sentinel_resolver,
)
from agentic_pwndbg.bridge.pwn_heap import _clean_bin_chain as _clean_bin_chain
from agentic_pwndbg.bridge.pwn_heap import _detect_glibc_version as _detect_glibc_version
from agentic_pwndbg.bridge.pwn_heap import _find_heap_region as _find_heap_region
from agentic_pwndbg.bridge.pwn_heap import _heap_bins as _heap_bins
from agentic_pwndbg.bridge.pwn_heap import _heap_chunk_at as _heap_chunk_at
from agentic_pwndbg.bridge.pwn_heap import _heap_chunks as _heap_chunks
from agentic_pwndbg.bridge.pwn_heap import _heap_summary as _heap_summary
from agentic_pwndbg.bridge.pwn_heap import _is_chunk_in_use as _is_chunk_in_use
from agentic_pwndbg.bridge.pwn_heap import (
    _libc_rw_segments_and_malloc_hook as _libc_rw_segments_and_malloc_hook,
)
from agentic_pwndbg.bridge.pwn_heap import _parse_chain_int as _parse_chain_int
from agentic_pwndbg.bridge.pwn_heap import _read_mem_bytes as _read_mem_bytes
from agentic_pwndbg.bridge.pwn_heap import (
    _resolve_tcache_chunk_addr as _resolve_tcache_chunk_addr,
)
from agentic_pwndbg.bridge.pwn_heap import (
    _sanitize_symbolic_fallback_reason as _sanitize_symbolic_fallback_reason,
)
from agentic_pwndbg.bridge.pwn_heap import _serialize_bins_collection as _serialize_bins_collection
from agentic_pwndbg.bridge.pwn_heap import inspect_heap as inspect_heap
from agentic_pwndbg.bridge.pwn_symbols import _STDIN_FUNC_RE as _STDIN_FUNC_RE
from agentic_pwndbg.bridge.pwn_symbols import _STT_TLS as _STT_TLS
from agentic_pwndbg.bridge.pwn_symbols import ThreadLocalSymbolError as ThreadLocalSymbolError
from agentic_pwndbg.bridge.pwn_symbols import _IndexedElfFile as _IndexedElfFile
from agentic_pwndbg.bridge.pwn_symbols import _is_stdin_read_frame as _is_stdin_read_frame
from agentic_pwndbg.bridge.pwn_symbols import _read_elf as _read_elf
from agentic_pwndbg.bridge.pwn_symbols import detect_stdin_block_hint as detect_stdin_block_hint
from agentic_pwndbg.bridge.pwn_symbols import find_module_mappings as find_module_mappings
from agentic_pwndbg.bridge.pwn_symbols import get_got_plt as get_got_plt
from agentic_pwndbg.bridge.pwn_symbols import get_libc_debuginfo as get_libc_debuginfo
from agentic_pwndbg.bridge.pwn_symbols import get_libc_info as get_libc_info
from agentic_pwndbg.bridge.pwn_symbols import get_local_elf as get_local_elf
from agentic_pwndbg.bridge.pwn_symbols import is_deleted_mapping as is_deleted_mapping
from agentic_pwndbg.bridge.pwn_symbols import is_libc_path as is_libc_path
from agentic_pwndbg.bridge.pwn_symbols import is_loader_path as is_loader_path
from agentic_pwndbg.bridge.pwn_symbols import module_address_range as module_address_range
from agentic_pwndbg.bridge.pwn_symbols import module_elf_symbol as module_elf_symbol
from agentic_pwndbg.bridge.pwn_symbols import module_gdb_symbol as module_gdb_symbol
from agentic_pwndbg.bridge.pwn_symbols import module_load_bias as module_load_bias
from agentic_pwndbg.bridge.pwn_symbols import module_tls_symbol as module_tls_symbol
from agentic_pwndbg.bridge.pwn_symbols import resolve_module_symbol as resolve_module_symbol
from agentic_pwndbg.bridge.pwn_symbols import search_memory as search_memory
from agentic_pwndbg.elf_reader import PT_LOAD as PT_LOAD
from agentic_pwndbg.elf_reader import ElfFile as ElfFile
from agentic_pwndbg.elf_reader import Symbol as Symbol


def _import_first(*module_names: str) -> Any | None:
    """Import and return the first available module from `module_names`."""
    for name in module_names:
        try:
            return importlib.import_module(name)
        except Exception:
            continue
    return None


PWNDBG_IMPORT_WARNINGS: list[str] = []
pwndbg: Any = None
pwndbg_libc: Any = None
pwndbg_memory: Any = None
pwndbg_search: Any = None
pwndbg_chain: Any = None
pwndbg_arguments: Any = None
HAS_PWNDBG = False

try:
    import pwndbg as _pwndbg_mod  # type: ignore[import-not-found]
    import pwndbg.aglib  # type: ignore[import-not-found]

    pwndbg = _pwndbg_mod
    HAS_PWNDBG = True
except Exception:
    pwndbg = None
    HAS_PWNDBG = False

if HAS_PWNDBG:
    for _submod in (
        "pwndbg.aglib.disasm",
        "pwndbg.aglib.elf",
        "pwndbg.aglib.heap",
        "pwndbg.aglib.memory",
        "pwndbg.aglib.regs",
        "pwndbg.aglib.symbol",
        "pwndbg.aglib.vmmap",
    ):
        _loaded = _import_first(_submod)
        if _loaded is None:
            PWNDBG_IMPORT_WARNINGS.append(f"Optional pwndbg submodule unavailable: {_submod}")
        elif _submod == "pwndbg.aglib.memory":
            pwndbg_memory = _loaded

    # pwndbg 2026.10+ (pwndbg#4203) moved `pwndbg.search` -> `pwndbg.aglib.search`;
    # probe modern `pwndbg.aglib.*` locations first and fall back to legacy top-level paths.
    pwndbg_search = _import_first("pwndbg.aglib.search", "pwndbg.search")
    if pwndbg_search is None:
        PWNDBG_IMPORT_WARNINGS.append(
            "pwndbg search module unavailable (tried pwndbg.aglib.search, pwndbg.search); using plain GDB search fallback."
        )
    pwndbg_chain = _import_first("pwndbg.aglib.chain", "pwndbg.chain")
    pwndbg_arguments = _import_first("pwndbg.aglib.arguments", "pwndbg.arguments")
    pwndbg_libc = _import_first("pwndbg.aglib.libc", "pwndbg.libc")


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
    if PWNDBG_IMPORT_WARNINGS:
        base["pwndbg_import_warnings"] = list(PWNDBG_IMPORT_WARNINGS)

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
    if not HAS_PWNDBG or pwndbg_chain is None or not fb.is_process_alive():
        return ""
    try:
        formatted = pwndbg_chain.format(value, limit=limit)
        cleaned = fb.strip_ansi(str(formatted)).strip()
        # Avoid redundant output when chain is just the raw hex value itself
        if cleaned.lower() in (hex(value).lower(), f"0x{value:x}", "0x0"):
            return ""
        return cleaned
    except Exception:
        return ""


def get_registers() -> dict[str, int]:
    return fb.get_registers()


def get_registers_and_chains() -> tuple[dict[str, int], dict[str, str]]:
    regs = get_registers()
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
        args_mod = pwndbg_arguments or _import_first("pwndbg.aglib.arguments", "pwndbg.arguments")
        if args_mod is None:
            return []
        args = args_mod.get(pwndbg.aglib.disasm.one(fb.get_pc()))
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
    if not HAS_PWNDBG or pwndbg_memory is None or not fb.is_process_alive():
        return fb.telescope_plain(addr, count=count)
    ptrsize = fb.get_arch_info()["ptrsize"]
    endian = fb.get_arch_info()["endian"]
    rows: list[dict[str, Any]] = []
    try:
        raw = pwndbg_memory.read(addr, ptrsize * count)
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
