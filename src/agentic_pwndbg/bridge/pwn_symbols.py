"""ELF, symbol, and memory queries for the debugger adapter."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from functools import cached_property, lru_cache
from typing import Any

from agentic_pwndbg.elf_reader import ElfFile, Symbol

_STT_TLS = 6


def search_memory(
    pattern: bytes,
    perms_filter: str | None = None,
    mapping_filter: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    search_mod = getattr(pwn, "pwndbg_search", None)
    if search_mod is None and pwn.pwndbg is not None:
        search_mod = getattr(getattr(pwn.pwndbg, "aglib", None), "search", None) or getattr(
            pwn.pwndbg, "search", None
        )
    search_fn = getattr(search_mod, "search", None)
    if not pwn.HAS_PWNDBG or search_fn is None or not pwn.fb.is_process_alive():
        return pwn.fb.search_memory_plain(
            pattern, perms_filter=perms_filter, mapping_filter=mapping_filter, limit=limit
        )
    try:
        mappings = pwn.get_vmmap()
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
                gen = search_fn(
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
        return pwn.fb.search_memory_plain(
            pattern, perms_filter=perms_filter, mapping_filter=mapping_filter, limit=limit
        )


def get_got_plt(limit: int = 60, name_filter: str | None = None) -> dict[str, Any]:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if not pwn.HAS_PWNDBG:
        return {"supported": False, "reason": "pwndbg not loaded", "entries": []}
    try:
        out = pwn.fb.strip_ansi(pwn.gdb.execute("got", to_string=True))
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


def is_libc_path(path: str) -> bool:
    name = os.path.basename(path).lower()
    return re.match(r"libc(?:\.so|6?[-_].+\.so)", name) is not None


def is_loader_path(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name.startswith("ld-linux") or (name.startswith("ld-") and ".so" in name)


def is_deleted_mapping(path: str) -> bool:
    return path.endswith(" (deleted)")


def find_module_mappings(path: str, mappings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the mappings for the exact objfile path reported by GDB."""
    return [m for m in mappings if m.get("objfile") == path]


class _IndexedElfFile(ElfFile):
    @cached_property
    def _symbol_index(self) -> dict[str, list[Symbol]]:
        return super().all_symbols()

    def all_symbols(self) -> dict[str, list[Symbol]]:
        return self._symbol_index


@lru_cache(maxsize=16)
def _read_elf(path: str, mtime_ns: int, size: int) -> ElfFile:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    return pwn._IndexedElfFile.from_path(path)


def get_local_elf(path: str, *, local: bool) -> ElfFile | None:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if not local or not path or pwn.is_deleted_mapping(path):
        return None
    path = os.path.realpath(path)
    try:
        if os.path.isfile(path):
            stat = os.stat(path)
            return pwn._read_elf(path, stat.st_mtime_ns, stat.st_size)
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
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if not local or pwn.is_deleted_mapping(path):
        return None
    if debug_path:
        mapped_id = elf.build_id if elf is not None else None
        if not build_id or build_id == mapped_id:
            debug = pwn.get_local_elf(debug_path, local=local)
            if debug is not None and (not mapped_id or debug.build_id == mapped_id):
                return debug

    # GDB can also load a host-installed separate debug file via a build ID or debuglink.
    mapped_path = os.path.realpath(path)
    for obj in pwn.gdb.objfiles():
        owner = getattr(obj, "owner", None)
        if owner and owner.filename and os.path.realpath(owner.filename) == mapped_path:
            debug = pwn.get_local_elf(obj.filename or "", local=local)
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
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    start = min(m["start"] for m in mappings)
    end = max(m["end"] for m in mappings)
    if elf is not None:
        # The zero-filled tail of the last PT_LOAD can live in an adjacent anonymous VMA.
        for seg in elf.segments:
            seg_start = load_bias + seg.vaddr
            seg_end = seg_start + seg.memsz
            if seg.type == pwn.PT_LOAD and seg.memsz > seg.filesz and seg_start <= end < seg_end:
                for m in vmmap:
                    if m["start"] == end and not m.get("objfile"):
                        end = min(m["end"], seg_end)
                        break
    return start, end


def module_gdb_symbol(name: str, start: int, end: int) -> int | None:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if not re.fullmatch(r"[A-Za-z_.$][\w.$@]*", name):
        return None
    try:
        val = pwn.gdb.parse_and_eval(f"&'{name}'")
        addr = int(val.cast(pwn.gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
    except (pwn.gdb.error, TypeError, ValueError):
        return None
    return addr if start <= addr < end else None


class ThreadLocalSymbolError(ValueError):
    """An ELF symbol requires GDB to compute a thread-specific address."""


def module_tls_symbol(name: str, path: str) -> int | None:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if not pwn.fb.is_process_alive():
        return None
    mapped_path = os.path.realpath(path)
    for obj in pwn.gdb.objfiles():
        module = getattr(obj, "owner", None) or obj
        if not module.filename or os.path.realpath(module.filename) != mapped_path:
            continue
        try:
            # GDB evaluates the symbol in the selected thread and keeps the lookup objfile-scoped.
            symbol = obj.lookup_global_symbol(name) or obj.lookup_static_symbol(name)
            if symbol is not None:
                return int(symbol.value().address)
        except (AttributeError, pwn.gdb.error, RuntimeError, TypeError, ValueError):
            continue
    return None


def module_elf_symbol(
    name: str, elf: ElfFile | None, bias: int, start: int, end: int, *, module_key: str
) -> tuple[int, str] | None:
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if elf is not None and (symbol := elf.resolve_symbol(name)) is not None:
        if symbol.type == pwn._STT_TLS:
            raise pwn.ThreadLocalSymbolError(
                f"Symbol '{module_key}!{name}' is thread-local (STT_TLS) and cannot be resolved "
                "from static ELF offset"
            )
        addr = bias + symbol.value
        if start <= addr < end:
            return addr, symbol.source
    return None


def resolve_module_symbol(
    module_key: str,
    symbol_name: str,
    path: str,
    mappings: list[dict[str, Any]],
    *,
    local: bool,
    debug_path: str | None = None,
    build_id: str | None = None,
    main_arena_fallback: Callable[[int, int], int | None] | None = None,
    tcache_fallback: Callable[[], int | None] | None = None,
) -> int | None:
    """Resolve a symbol within a mapped objfile and its associated debuginfo."""
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    mod_mappings = pwn.find_module_mappings(path, mappings)
    if not mod_mappings:
        return None
    elf = pwn.get_local_elf(path, local=local)
    bias = pwn.module_load_bias(elf, mod_mappings)
    start, end = pwn.module_address_range(mod_mappings, mappings, elf, bias)
    if pwn.is_deleted_mapping(path):
        return pwn.module_gdb_symbol(symbol_name, start, end)

    libc = pwn.is_libc_path(path)
    try:
        if (match := pwn.module_elf_symbol(symbol_name, elf, bias, start, end, module_key=module_key)) is not None:
            return match[0]
        if libc:
            debug = pwn.get_libc_debuginfo(
                path, elf, local=local, debug_path=debug_path, build_id=build_id,
            )
            if (match := pwn.module_elf_symbol(
                symbol_name, debug, bias, start, end, module_key=module_key,
            )) is not None:
                return match[0]
    except pwn.ThreadLocalSymbolError:
        addr = pwn.module_tls_symbol(symbol_name, path)
        if addr is not None:
            return addr
        if libc and symbol_name == "tcache" and tcache_fallback is not None:
            if (tc_addr := tcache_fallback()) is not None:
                return tc_addr
        raise

    if libc and symbol_name == "main_arena" and main_arena_fallback is not None:
        if (addr := main_arena_fallback(start, end)) is not None:
            return addr
    if libc and symbol_name == "tcache" and tcache_fallback is not None:
        if (tc_addr := tcache_fallback()) is not None:
            return tc_addr
    return pwn.module_gdb_symbol(symbol_name, start, end)


def get_libc_info(
    mappings: list[dict[str, Any]] | None = None,
    *,
    debug_path: str | None = None,
    build_id: str | None = None,
    local: bool | None = None,
    main_arena_fallback: Callable[[int, int], int | None] | None = None,
) -> dict[str, Any]:
    """Return structured info about the loaded libc (path, version, base, key symbols).

    Symbol offsets are read from the loaded libc ELF's dynsym/symtab so resolution
    stays scoped to the session's libc instead of GDB's global (weak) symbol lookup.
    """
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    mappings = mappings if mappings is not None else pwn.get_vmmap()
    if local is None:
        local = pwn.fb.is_local_native_target()
    bases = pwn.get_bases(mappings)
    libc_base = bases.get("libc")
    libc_path = next((m["objfile"] for m in mappings if pwn.is_libc_path(m.get("objfile") or "")), None)

    version = None
    if pwn.HAS_PWNDBG and pwn.pwndbg_libc is not None and not pwn.is_deleted_mapping(libc_path or ""):
        try:
            v = pwn.pwndbg_libc.version()
            if v:
                version = ".".join(str(x) for x in v)
        except Exception:
            pass

    elf = pwn.get_local_elf(libc_path or "", local=local)
    symbols: dict[str, Any] = {}
    resolution_parts: set[str] = set()
    if libc_path:
        libc_maps = pwn.find_module_mappings(libc_path, mappings)
        if libc_base is None:
            libc_base = min(m.get("base", m["start"]) for m in libc_maps)
        bias = pwn.module_load_bias(elf, libc_maps)
        start, end = pwn.module_address_range(libc_maps, mappings, elf, bias)
        debug = pwn.get_libc_debuginfo(libc_path, elf, local=local, debug_path=debug_path, build_id=build_id)
        key_symbols = ("puts", "printf", "system", "read", "write", "malloc", "free", "execve", "exit")
        allocator_symbols = (
            "main_arena", "_int_malloc", "_int_free", "__malloc_hook", "__free_hook",
            "__memalign_hook", "__realloc_hook", "environ",
        )
        for name in (*key_symbols, *allocator_symbols):
            try:
                match = pwn.module_elf_symbol(
                    name, elf, bias, start, end, module_key="libc",
                ) or pwn.module_elf_symbol(name, debug, bias, start, end, module_key="libc")
            except pwn.ThreadLocalSymbolError:
                continue
            if match is not None:
                addr, source = match
            else:
                addr = pwn.module_gdb_symbol(name, start, end)
                if addr is None:
                    continue
                source = "gdb_fallback"
            # Preserve the aggregate source for the original set of key symbols.
            if name in key_symbols:
                resolution_parts.add("elf" if match is not None else source)
            symbols[name] = {"addr": hex(addr), "offset": hex(addr - libc_base), "source": source}

        if "main_arena" not in symbols and main_arena_fallback is not None:
            try:
                ma_addr = main_arena_fallback(start, end)
            except Exception:
                ma_addr = None
            if ma_addr is not None and start <= ma_addr < end:
                symbols["main_arena"] = {
                    "addr": hex(ma_addr),
                    "offset": hex(ma_addr - libc_base),
                    "source": "heuristic_nosym",
                }

        if pwn.fb.is_process_alive():
            try:
                sh_res = pwn.search_memory(b"/bin/sh\x00", mapping_filter=libc_path, limit=1)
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
        if pwn.is_loader_path(obj):
            ld_path = obj
            ld_elf = pwn.get_local_elf(obj, local=local)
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
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    name = (func_name or "").strip()
    if not name or "thread" in name.lower():
        return False
    return bool(pwn._STDIN_FUNC_RE.match(name))


def detect_stdin_block_hint() -> str | None:
    """Detect whether the stopped inferior is likely blocked waiting on stdin (fd 0)."""
    from agentic_pwndbg.bridge import pwndbg_adapter as pwn

    if not pwn.fb.is_process_alive():
        return None
    bt = pwn.fb.get_backtrace(limit=5)
    func_names = [f.get("func", "") for f in bt]
    if any(pwn._is_stdin_read_frame(fn) for fn in func_names):
        regs = pwn.get_registers()
        # On x86_64 Linux syscall read(fd=rdi, ...), fd == 0 means stdin;
        # On aarch64, x0 == 0.
        fd_reg = regs.get("rdi") if "rdi" in regs else regs.get("x0")
        if fd_reg in (0, None):
            return "inferior_likely_waiting_for_stdin"
    return None
