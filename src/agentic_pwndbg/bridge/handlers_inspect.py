"""Context, memory, layout, and expression inspection."""

from __future__ import annotations

import base64
import re
from typing import Any

import gdb

from agentic_pwndbg.bridge import gdb_fallback as fb
from agentic_pwndbg.bridge import pwndbg_adapter as pwn
from agentic_pwndbg.bridge.addr import format_offset, parse_module_symbol


class InspectHandlersMixin:
    """Context, memory, layout, and expression inspection."""

    def handle_get_modules(self, params: dict[str, Any]) -> dict[str, Any]:
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)
        grouped: dict[str, dict[str, Any]] = {}
        for m in mappings:
            obj = m.get("objfile") or ""
            if not obj or obj.startswith("["):
                continue
            entry = grouped.get(obj)
            if entry is None:
                entry = {
                    "path": obj,
                    "base": int(m.get("base", m["start"])),
                    "mappings": [],
                }
                grouped[obj] = entry
            entry["mappings"].append(
                {
                    "start": int(m["start"]),
                    "end": int(m["end"]),
                    "size": int(m.get("size", int(m["end"]) - int(m["start"]))),
                    "offset": int(m.get("offset", 0)),
                    "perms": str(m.get("perms", "")),
                }
            )
        return {
            "target_binary": self.state.target_binary,
            "bases": {k: hex(v) for k, v in bases.items() if isinstance(v, int)},
            "modules": list(grouped.values()),
        }

    def handle_read_memory_batch(self, params: dict[str, Any]) -> dict[str, Any]:
        reads = params.get("reads")
        if not isinstance(reads, list):
            raise ValueError("'reads' must be a list of {addr, size} objects")
        if len(reads) > 256:
            raise ValueError("At most 256 reads are allowed per call")
        total = 0
        results: list[dict[str, Any]] = []
        for item in reads:
            if not isinstance(item, dict):
                results.append({"ok": False, "error": "invalid read item"})
                continue
            try:
                addr_raw = item.get("addr")
                if isinstance(addr_raw, int):
                    addr = addr_raw
                else:
                    addr = int(str(addr_raw), 0)
                size = int(item.get("size", 0))
            except Exception as exc:
                results.append({"ok": False, "error": f"invalid addr/size: {exc}"})
                continue
            if not 0 <= size <= 4096:
                results.append({"ok": False, "error": "size out of range (0..4096)"})
                continue
            if total + size > 16384:
                results.append({"ok": False, "error": "total read budget (16384 bytes) exceeded"})
                continue
            total += size
            try:
                raw = fb.read_memory(addr, size)
                results.append({"ok": True, "hex": bytes(raw).hex()})
            except Exception as exc:
                results.append({"ok": False, "error": str(exc)})
        return {"results": results}

    def handle_inspect_context(self, params: dict[str, Any]) -> dict[str, Any]:
        return self._build_snapshot(
            profile="standard",
            full_regs=bool(params.get("full_regs", False)),
            disasm_lines=int(params.get("disasm_lines") or 8),
            bt_limit=int(params.get("bt_limit") or 12),
            source_lines=int(params.get("source_lines") or 3),
            include_stack=bool(params.get("include_stack", False)),
            stack_count=int(params.get("stack_count") or 8),
            include=params.get("include"),
            verbose_on_wait=True,
        )

    def handle_inspect_memory(self, params: dict[str, Any]) -> dict[str, Any]:
        mode = str(params.get("mode") or "telescope")
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)

        if mode == "search":
            pattern_str = params.get("pattern")
            if pattern_str is None:
                raise ValueError("'pattern' is required for mode='search'")
            ptype = str(params.get("pattern_type") or "string")
            if ptype == "string":
                pattern_bytes = str(pattern_str).encode("utf-8")
            elif ptype == "hex":
                raw_hex = str(pattern_str).strip()
                if raw_hex.lower().startswith("0x"):
                    raw_hex = raw_hex[2:]
                cleaned = re.sub(r"\s+", "", raw_hex)
                pattern_bytes = bytes.fromhex(cleaned)
            elif ptype == "int":
                val = int(str(pattern_str), 0)
                ptrsize = fb.get_arch_info()["ptrsize"]
                endian = fb.get_arch_info()["endian"]
                pattern_bytes = val.to_bytes(ptrsize, endian)
            else:
                raise ValueError(f"Unsupported pattern_type: {ptype!r}")
            return pwn.search_memory(
                pattern_bytes,
                perms_filter=params.get("perms"),
                mapping_filter=params.get("mapping"),
                limit=max(1, min(int(params.get("limit") or 50), 200)),
            )

        addr_expr = params.get("address")
        if addr_expr is None:
            # Default to $rsp for telescope/hexdump, $pc for disasm
            regs = fb.get_registers()
            if mode == "disasm":
                addr = fb.get_pc()
            else:
                addr = regs.get("rsp") or regs.get("esp") or regs.get("sp") or fb.get_pc()
            if addr is None:
                raise ValueError("No active process to derive default address")
        else:
            addr = self._resolve_addr(addr_expr, mappings, bases)

        address_info = {"address": hex(addr), "symbolic": format_offset(addr, bases, mappings)}
        if (nearest := self._nearest_symbol(addr)) is not None:
            address_info["nearest_symbol"] = nearest

        if mode == "telescope":
            count = max(1, min(int(params.get("count") or 8), 64))
            return {
                "mode": "telescope",
                **address_info,
                "rows": pwn.telescope(addr, count=count),
            }
        if mode == "hexdump":
            size = max(1, min(int(params.get("size") or 64), 4096))
            raw = fb.read_memory(addr, size)
            lines: list[dict[str, Any]] = []
            for off in range(0, len(raw), 16):
                chunk = raw[off : off + 16]
                ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                lines.append(
                    {
                        "addr": hex(addr + off),
                        "hex": " ".join(f"{b:02x}" for b in chunk),
                        "ascii": ascii_s,
                    }
                )
            return {"mode": "hexdump", **address_info, "size": len(raw), "lines": lines}
        if mode == "raw":
            size = max(1, min(int(params.get("size") or 64), 4096))
            raw = fb.read_memory(addr, size)
            arch_info = fb.get_arch_info()
            word_size = int(arch_info.get("ptrsize") or 8)
            endian = str(arch_info.get("endian") or "little")
            words_hex = [
                hex(int.from_bytes(raw[off : off + word_size], endian))
                for off in range(0, len(raw) - (len(raw) % word_size), word_size)
            ]
            return {
                "mode": "raw",
                **address_info,
                "size": len(raw),
                "word_size": word_size,
                "endian": endian,
                "bytes_hex": raw.hex(),
                "bytes_b64": base64.b64encode(raw).decode("ascii"),
                "words_hex": words_hex,
            }
        if mode == "disasm":
            count = max(1, min(int(params.get("count") or 12), 100))
            return {
                "mode": "disasm",
                **address_info,
                "instructions": pwn.get_disasm(address=addr, after=count),
            }
        raise ValueError(f"Unsupported inspect_memory mode: {mode!r}")

    def handle_inspect_layout(self, params: dict[str, Any]) -> dict[str, Any]:
        view = str(params.get("view") or "vmmap")
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)

        if view == "bases":
            return {
                "view": "bases",
                "launched_via_loader": self.state.launched_via_loader,
                "target_binary": self.state.target_binary,
                "bases": {k: hex(v) for k, v in bases.items()},
            }

        if view == "vmmap":
            filt = params.get("filter")
            perms = params.get("perms")
            limit = max(1, min(int(params.get("limit") or 60), 200))
            filt_lower = str(filt).strip().lower() if filt else None
            exact_bracket_specials = {"heap": "[heap]", "stack": "[stack]", "vdso": "[vdso]", "vvar": "[vvar]"}
            out: list[dict[str, Any]] = []
            for m in mappings:
                obj_lower = (m["objfile"] or "").lower()
                if filt_lower:
                    if filt_lower in exact_bracket_specials:
                        if obj_lower != exact_bracket_specials[filt_lower]:
                            continue
                    elif filt_lower not in obj_lower:
                        continue
                if perms and any(c not in m["perms"] for c in str(perms) if c != "-"):
                    continue
                out.append(
                    {
                        "start": hex(m["start"]),
                        "end": hex(m["end"]),
                        "size": hex(m["size"]),
                        "perms": m["perms"],
                        "offset": hex(m["offset"]),
                        "objfile": m["objfile"],
                    }
                )
                if len(out) >= limit:
                    break
            return {"view": "vmmap", "total": len(mappings), "returned": len(out), "mappings": out}

        if view == "addr_info":
            addresses = params.get("addresses") or []
            results: list[dict[str, Any]] = []
            for expr in addresses:
                try:
                    addr = self._resolve_addr(expr, mappings, bases)
                    match = None
                    for m in mappings:
                        if m["start"] <= addr < m["end"]:
                            match = m
                            break
                    entry: dict[str, Any] = {
                        "query": str(expr),
                        "addr": hex(addr),
                        "symbolic": format_offset(addr, bases, mappings),
                    }
                    if match:
                        entry["perms"] = match["perms"]
                        entry["objfile"] = match["objfile"]
                        entry["offset_from_base"] = hex(addr - match["base"])
                    else:
                        entry["mapped"] = False
                    results.append(entry)
                except Exception as exc:
                    results.append({"query": str(expr), "error": str(exc)})
            return {"view": "addr_info", "results": results}

        if view == "got_plt":
            limit = max(1, min(int(params.get("limit") or 60), 200))
            return {"view": "got_plt", **pwn.get_got_plt(limit=limit, name_filter=params.get("filter"))}

        if view == "libc":
            return {
                "view": "libc",
                **pwn.get_libc_info(
                    mappings,
                    debug_path=self.state.libc_debuginfo_path,
                    build_id=self.state.libc_debuginfo_build_id,
                    local=self._has_local_module_files(),
                    main_arena_fallback=lambda start, end: self._discover_main_arena_live(
                        mappings, bases, bounds=(start, end)
                    ),
                ),
            }

        raise ValueError(f"Unsupported inspect_layout view: {view!r}")

    def _resolve_bare_stripped_symbol(
        self,
        sym_name: str,
        mappings: list[dict[str, Any]],
        bases: dict[str, int],
        *,
        allow_elf: bool = True,
    ) -> tuple[int, str] | None:
        """Resolve `main_arena`, `tcache`, or an exported ELF symbol when GDB debuginfo is missing."""
        if sym_name == "main_arena":
            addr = self._discover_main_arena_live(mappings, bases)
            if addr is not None:
                src = "explicit" if self.state.main_arena_addr_expr is not None else "heuristic_nosym"
                return addr, src
            return None
        if sym_name == "tcache":
            addr = self._discover_tcache_struct_live(mappings)
            if addr is not None:
                return addr, "heuristic_nosym"
            return None
        if allow_elf:
            for mod in ("pie", "libc", "ld"):
                try:
                    addr = self._resolve_module_symbol(mod, sym_name, mappings, bases)
                except (pwn.ThreadLocalSymbolError, ValueError, gdb.error):
                    addr = None
                if addr is not None:
                    return addr, f"elf:{mod}"
        return None

    def _resolve_stripped_eval_expr(
        self,
        expr_s: str,
        mappings: list[dict[str, Any]],
        bases: dict[str, int],
    ) -> dict[str, Any] | None:
        """Fallback for `eval_batch` expressions like `&main_arena`, `&tcache`, or `&__malloc_hook`."""
        m = re.fullmatch(
            r"\s*(&)?\s*([A-Za-z_][A-Za-z0-9_]*)((?:\s*[+-]\s*(?:0[xX][0-9a-fA-F]+|[0-9]+))*)\s*",
            expr_s,
        )
        if m is None:
            return None
        has_amp, sym_name, offsets_str = m.groups()
        offset = sum(
            (1 if sign == "+" else -1) * int(val, 16 if val.lower().startswith("0x") else 10)
            for sign, val in re.findall(r"([+-])\s*(0[xX][0-9a-fA-F]+|[0-9]+)", offsets_str)
        )
        if sym_name in ("main_arena", "tcache"):
            resolved = self._resolve_bare_stripped_symbol(
                sym_name, mappings, bases, allow_elf=False
            )
            if resolved is None:
                return None
            base_addr, source = resolved
            final_addr = base_addr + offset
            out: dict[str, Any] = {
                "ok": True,
                "type": "tcache_perthread_struct *" if sym_name == "tcache" else "void *",
                "value": hex(final_addr),
                "int": final_addr,
                "hex": hex(final_addr),
                "source": source,
            }
            if sym_name == "tcache":
                out["note"] = "Resolved heap tcache_perthread_struct address via symbol-free heap scan."
            return out
        if has_amp:
            resolved = self._resolve_bare_stripped_symbol(
                sym_name, mappings, bases, allow_elf=True
            )
            if resolved is None:
                return None
            base_addr, source = resolved
            final_addr = base_addr + offset
            return {
                "ok": True,
                "type": "void *",
                "value": hex(final_addr),
                "int": final_addr,
                "hex": hex(final_addr),
                "source": source,
            }
        return None

    def _eval_helper_expr(
        self, expr: str, mappings: list[dict[str, Any]], bases: dict[str, int]
    ) -> dict[str, Any] | None:
        """Evaluate composable Python/memory expressions containing u64/u32/i64/ptr_at/cstr/bytes_at/sym.

        Supports arbitrary nesting and arithmetic such as:
        - `u64(notebook[0])`
        - `u64(ptr_at('notebook', 0))`
        - `ptr_at('notebook', 0) + 0x18`
        - `bytes_at(ptr_at('notebook', 0), 8)`
        - `cstr(u64($rsp + 8))`
        """
        from agentic_pwndbg.bridge import handlers

        helper_token_re = re.compile(r"\b(u64|u32|i64|ptr_at|cstr|bytes_at|sym)\s*\(")
        if not helper_token_re.search(expr):
            return None

        arch_info = fb.get_arch_info()
        ptrsize = int(arch_info["ptrsize"])
        endian = str(arch_info["endian"])
        regs = fb.get_registers() if fb.is_process_alive() else {}

        def _to_addr(val: Any) -> int:
            if isinstance(val, int):
                return val
            if isinstance(val, str):
                s = val.strip()
                try:
                    return self._resolve_addr(s, mappings, bases)
                except (gdb.error, TypeError):
                    return handlers._gdb_eval_int(f"&{s}")
            raise TypeError(f"Expected integer address or symbol name, got {type(val).__name__}")

        def sym(name: str) -> int:
            if parse_module_symbol(name):
                return self._resolve_addr(name, mappings, bases)
            try:
                return handlers._gdb_eval_int(f"&{name}")
            except Exception:
                resolved = self._resolve_bare_stripped_symbol(name, mappings, bases, allow_elf=True)
                if resolved is not None:
                    return resolved[0]
                raise

        def u64(addr: Any) -> int:
            a = _to_addr(addr)
            return int.from_bytes(pwn._read_mem_bytes(a, 8), endian, signed=False)

        def u32(addr: Any) -> int:
            a = _to_addr(addr)
            return int.from_bytes(pwn._read_mem_bytes(a, 4), endian, signed=False)

        def i64(addr: Any) -> int:
            a = _to_addr(addr)
            return int.from_bytes(pwn._read_mem_bytes(a, 8), endian, signed=True)

        def ptr_at(base_or_sym: Any, index: int = 0, byte_offset: int | None = None) -> int:
            base_addr = _to_addr(base_or_sym)
            off = byte_offset if byte_offset is not None else int(index) * ptrsize
            return int.from_bytes(pwn._read_mem_bytes(base_addr + off, ptrsize), endian, signed=False)

        def cstr(addr: Any, max_len: int = 128) -> str:
            a = _to_addr(addr)
            raw = pwn._read_mem_bytes(a, min(int(max_len), 1024))
            nul = raw.find(b"\x00")
            if nul != -1:
                raw = raw[:nul]
            return raw.decode("utf-8", errors="replace")

        def bytes_at(addr: Any, size: int = 16) -> bytes:
            a = _to_addr(addr)
            return bytes(pwn._read_mem_bytes(a, min(int(size), 512)))

        class _SymArrayProxy:
            """Lazy proxy for untyped global symbols used inside helper expressions (e.g. `notebook[0]`)."""

            def __init__(self, name: str, base_addr: int) -> None:
                self._name = name
                self._addr = base_addr

            def __getitem__(self, idx: int) -> int:
                return ptr_at(self._addr, int(idx))

            def __int__(self) -> int:
                return self._addr

            def __add__(self, other: int) -> int:
                return self._addr + int(other)

            def __sub__(self, other: int) -> int:
                return self._addr - int(other)

        # Rewrite GDB-style syntax (`$rax`, `&sym`, `*(void**)&sym`) into valid Python expressions
        py_expr = self._expand_addr_expr(expr, mappings, bases)
        # Handle simple `*(type*)&sym` or `*(type*)addr` -> `u64(&sym)` / `u64(addr)`
        py_expr = re.sub(r"\*\s*\([^)]*\*+\s*\)\s*(&?[A-Za-z0-9_$]+)", r"u64(\1)", py_expr)
        # Replace `$reg` tokens with register integer values
        def _repl_reg(m: re.Match[str]) -> str:
            rname = m.group(1)
            if rname in regs:
                return hex(regs[rname])
            return str(handlers._gdb_eval_int(f"${rname}"))

        py_expr = re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)", _repl_reg, py_expr)
        # Replace `&symbol` with `sym('symbol')` (only unary `&`, not bitwise `a & b`)
        py_expr = re.sub(r"(?<![A-Za-z0-9_)\]])&([A-Za-z_][A-Za-z0-9_]*)", r"sym('\1')", py_expr)

        # Build dynamic namespace that resolves bare ELF/GDB symbols on lookup
        builtin_ns: dict[str, Any] = {
            "__builtins__": {
                "int": int,
                "hex": hex,
                "len": len,
                "bytes": bytes,
                "str": str,
                "min": min,
                "max": max,
            },
            "u64": u64,
            "u32": u32,
            "i64": i64,
            "ptr_at": ptr_at,
            "cstr": cstr,
            "bytes_at": bytes_at,
            "sym": sym,
        }
        class _DynamicSymNamespace(dict):
            def __missing__(self, key: str) -> Any:
                # Try resolving as a GDB variable or symbol
                try:
                    val = gdb.parse_and_eval(key)
                    t = val.type.strip_typedefs()
                    if t.code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_ENUM):
                        return int(val.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
                    if t.code == gdb.TYPE_CODE_ARRAY:
                        addr = int(val.address.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
                        return _SymArrayProxy(key, addr)
                except Exception:
                    pass
                # Untyped ELF global symbol (e.g. `notebook` in stripped/non-DWARF target)
                try:
                    addr = handlers._gdb_eval_int(f"&{key}")
                    return _SymArrayProxy(key, addr)
                except Exception as exc:
                    resolved = self._resolve_bare_stripped_symbol(
                        key, mappings, bases, allow_elf=True
                    )
                    if resolved is not None:
                        return _SymArrayProxy(key, resolved[0])
                    if key in ("pie", "target_pie", "libc", "ld", "loader", "heap", "stack") and key in bases:
                        return bases[key]
                    raise NameError(f"Unknown symbol or variable: {key!r}") from exc

        ns = _DynamicSymNamespace(builtin_ns)
        result = eval(py_expr, builtin_ns, ns)  # noqa: S307

        if isinstance(result, _SymArrayProxy):
            result = int(result)

        if isinstance(result, (bytes, bytearray)):
            raw = bytes(result)
            return {
                "ok": True,
                "type": "bytes",
                "size": len(raw),
                "hex": raw.hex(),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in raw),
            }
        if isinstance(result, str):
            return {
                "ok": True,
                "type": "cstr",
                "value": result,
            }
        if isinstance(result, int):
            is_ptr_like = result > 0x1000
            out_dict: dict[str, Any] = {
                "ok": True,
                "type": "int",
                "value": hex(result) if expr.strip().startswith("ptr_at(") else result,
                "int": result,
                "hex": hex(result & ((1 << 64) - 1)),
            }
            if is_ptr_like and pwn.HAS_PWNDBG:
                ch = pwn.format_chain(result, limit=3)
                if ch:
                    out_dict["chain"] = ch
            return out_dict
        return {"ok": True, "type": type(result).__name__, "value": result}

    def handle_eval_batch(self, params: dict[str, Any]) -> dict[str, Any]:
        from agentic_pwndbg.bridge import handlers

        expressions = params.get("expressions") or []
        frame_idx = int(params.get("frame") or 0)
        max_depth = max(1, min(int(params.get("max_depth") or 2), 6))
        max_elements = max(1, min(int(params.get("max_elements") or 16), 128))
        auto_cast_unknown = bool(params.get("auto_cast_unknown_symbols", True))

        orig_frame = None
        if fb.is_process_alive():
            if frame_idx < 0:
                raise ValueError(f"frame index must be >= 0, got {frame_idx}")
            orig_frame = gdb.selected_frame()
            target_frame = gdb.newest_frame()
            for step in range(frame_idx):
                older = target_frame.older()
                if older is None:
                    raise ValueError(f"frame index {frame_idx} out of range (max available: {step})")
                target_frame = older
            target_frame.select()

        cli_cmd_re = re.compile(
            r"^\s*(x/\S*|p/\S*|info\s+|telescope\b|hexdump\b|vmmap\b|heap(?:$|\s+(?=[\w$]))|bins\b|disass\w*\b|bt\b|context\b)",
            re.IGNORECASE,
        )
        index_sym_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]\s*$")
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)
        ptrsize = int(fb.get_arch_info()["ptrsize"])
        endian = str(fb.get_arch_info()["endian"])

        results: dict[str, Any] = {}
        try:
            for expr in expressions:
                expr_s = str(expr).strip()
                if cli_cmd_re.match(expr_s) and not (expr_s == "heap" and "heap" in bases):
                    results[expr_s] = {
                        "ok": False,
                        "error": f"'{expr_s}' looks like a GDB/pwndbg CLI command, not a C/GDB expression.",
                        "hint": "Use `inspect_memory` or `exec_raw`. In `eval_batch`, use `cstr($rax)`, `u64($rsp)`, or `ptr_at('sym', 0)`.",
                    }
                    continue
                # Check compact memory helper expressions first
                try:
                    helper_res = self._eval_helper_expr(expr_s, mappings, bases)
                    if helper_res is not None:
                        results[expr_s] = helper_res
                        continue
                except Exception as exc:
                    results[expr_s] = {"ok": False, "error": str(exc)}
                    continue

                try:
                    val = gdb.parse_and_eval(self._expand_addr_expr(expr_s, mappings, bases))
                    results[expr_s] = {
                        "ok": True,
                        "type": str(val.type),
                        "value": handlers._format_gdb_value(val, max_depth=max_depth, max_elements=max_elements),
                    }
                except Exception as exc:
                    try:
                        fallback_res = self._resolve_stripped_eval_expr(expr_s, mappings, bases)
                    except Exception:
                        fallback_res = None
                    if fallback_res is not None:
                        results[expr_s] = fallback_res
                        continue
                    err_msg = str(exc)
                    if "has unknown type" in err_msg:
                        # Auto-resolve `sym[idx]` as pointer array when enabled, or emit direct cast hint
                        m_idx = index_sym_re.match(expr_s)
                        if m_idx and auto_cast_unknown:
                            sym_name = m_idx.group(1)
                            idx_val = int(m_idx.group(2), 0)
                            try:
                                sym_addr = handlers._gdb_eval_int(f"&{sym_name}")
                                slot_addr = sym_addr + idx_val * ptrsize
                                raw = pwn._read_mem_bytes(slot_addr, ptrsize)
                                ptr_val = int.from_bytes(raw, endian)
                                entry: dict[str, Any] = {
                                    "ok": True,
                                    "type": "inferred_ptr_array_elem",
                                    "inferred_cast": True,
                                    "slot_addr": hex(slot_addr),
                                    "value": hex(ptr_val),
                                    "int": ptr_val,
                                }
                                if ptr_val > 0x1000 and pwn.HAS_PWNDBG:
                                    ch = pwn.format_chain(ptr_val, limit=3)
                                    if ch:
                                        entry["chain"] = ch
                                results[expr_s] = entry
                                continue
                            except Exception:
                                pass
                        m_sym = re.search(r"'([^']+)'\s+has unknown type", err_msg)
                        sym = m_sym.group(1) if m_sym else expr_s
                        results[expr_s] = {
                            "ok": False,
                            "error": err_msg,
                            "hint": (
                                f"Symbol '{sym}' lacks DWARF type info. Use `u64(&{sym})`, `ptr_at('{sym}', 0)`, "
                                f"or `*(unsigned long*)((char*)&{sym} + 8)`."
                            ),
                        }
                    else:
                        results[expr_s] = {"ok": False, "error": err_msg}
        finally:
            if orig_frame is not None:
                try:
                    orig_frame.select()
                except Exception:
                    pass

        return {"frame": frame_idx, "results": results}

    def handle_exec_raw(self, params: dict[str, Any]) -> dict[str, Any]:
        command = params.get("command")
        python_code = params.get("python_code")
        if command:
            out = gdb.execute(str(command), to_string=True)
            return {"kind": "gdb_command", "command": str(command), "output": fb.strip_ansi(out)}
        if python_code:
            import contextlib
            import io

            buf = io.StringIO()
            ns: dict[str, Any] = {"gdb": gdb, "pwndbg": pwn.pwndbg}
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                exec(str(python_code), ns, ns)  # noqa: S102
            return {"kind": "python", "output": fb.strip_ansi(buf.getvalue())}
        raise ValueError("Either 'command' or 'python_code' must be provided")
