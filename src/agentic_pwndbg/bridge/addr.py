"""Resolve module symbols and relative address expressions for GDB."""

from __future__ import annotations

import re
from collections.abc import Callable

_BASE_KEYS = ("pie", "libc", "ld", "heap", "stack")
_ALIASES = {"exe": "pie", "binary": "pie", "loader": "ld"}
_BASE = r"(?i:pie|exe|binary|libc|ld|loader|heap|stack)"
_MODULE_SYMBOL = r"([A-Za-z0-9_][\w.-]*)!([A-Za-z_.$][\w.$@]*)"
_NUMBER = r"0[xX][0-9a-fA-F]+|[0-9]+"
_OFFSET_RE = re.compile(rf"([+-])\s*({_NUMBER})")
_OFFSETS = rf"((?:\s*[+-]\s*(?:{_NUMBER}))*)"
_BASE_EXPR_RE = re.compile(rf"\s*({_BASE}){_OFFSETS}\s*")
_MODULE_EXPR_RE = re.compile(rf"\s*{_MODULE_SYMBOL}{_OFFSETS}\s*")
_TOKEN_RE = re.compile(
    rf"""(?P<literal>"(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$))"""
    rf"|(?<![\w.$:@])(?<!->)"
    rf"(?:{_MODULE_SYMBOL}|({_BASE})(?=\s*[+-]\s*(?:{_NUMBER})(?![\w.])))(?![\w.$:@!])"
)
SymbolResolver = Callable[[str, str], int | None]


def _canonical_key(key: str) -> str:
    key = key.lower()
    return _ALIASES.get(key, key)


def _total_offset(offsets: str) -> int:
    return sum(
        (1 if sign == "+" else -1) * int(value, 16 if value.lower().startswith("0x") else 10)
        for sign, value in _OFFSET_RE.findall(offsets)
    )


def parse_symbolic_base(expr: str) -> tuple[str, int] | None:
    """Return a canonical base key and total offset for a symbolic-base expression."""
    match = _BASE_EXPR_RE.fullmatch(expr)
    if match is None:
        return None
    key, offsets = match.groups()
    return _canonical_key(key), _total_offset(offsets)


def parse_module_symbol(expr: str) -> tuple[str, str, int] | None:
    """Return a canonical module key, case-sensitive ELF symbol, and total offset."""
    match = _MODULE_EXPR_RE.fullmatch(expr)
    if match is None:
        return None
    module, symbol, offsets = match.groups()
    return _canonical_key(module), symbol, _total_offset(offsets)


def _resolve_symbol(module: str, symbol: str, resolver: SymbolResolver) -> int:
    addr = resolver(module, symbol)
    if addr is None:
        raise ValueError(
            f"Cannot resolve symbol '{symbol}' in module '{module}': "
            "module is not mapped or symbol is unavailable"
        )
    return addr


def expand_symbolic_tokens(
    expr: str, bases: dict[str, int], symbol_resolver: SymbolResolver | None = None
) -> str:
    """Expand module symbols and explicitly offset base aliases in expressions."""

    def replace(match: re.Match[str]) -> str:
        literal, module, symbol, key = match.groups()
        if literal is not None:
            return literal
        if module is not None and symbol_resolver is not None:
            return hex(_resolve_symbol(_canonical_key(module), symbol, symbol_resolver))
        if key is not None and (base := bases.get(_canonical_key(key))) is not None:
            return hex(base)
        return match[0]

    return _TOKEN_RE.sub(replace, expr)


def resolve_address(
    expr: str | int,
    bases: dict[str, int],
    gdb_eval: Callable[[str], int] | None = None,
    *,
    symbol_resolver: SymbolResolver | None = None,
) -> int:
    """Resolve a literal, module symbol, symbolic base, or GDB expression."""
    if isinstance(expr, int):
        return expr
    text = str(expr).strip()
    if not text:
        raise ValueError("Empty address expression")

    try:
        return int(text, 0)
    except ValueError:
        pass

    parsed = parse_symbolic_base(text)
    if parsed is not None:
        key, offset = parsed
        base = bases.get(key)
        if base is None:
            raise ValueError(f"Base address for '{key}' is not available in current process")
        return base + offset

    if symbol_resolver is not None and (symbol := parse_module_symbol(text)) is not None:
        module, name, offset = symbol
        return _resolve_symbol(module, name, symbol_resolver) + offset

    if gdb_eval is not None:
        return int(gdb_eval(expand_symbolic_tokens(text, bases, symbol_resolver)))

    raise ValueError(f"Cannot resolve address expression: {expr!r}")


def format_offset(addr: int, bases: dict[str, int], mappings: list[dict] | None = None) -> str:
    """Format an address using its mapping's canonical alias or basename."""
    if mappings:
        for mapping in mappings:
            start = mapping.get("start")
            end = mapping.get("end")
            if not (isinstance(start, int) and isinstance(end, int) and start <= addr < end):
                continue
            obj = mapping.get("objfile") or ""
            base = mapping.get("base", start)
            for key in _BASE_KEYS:
                if bases.get(key) == base:
                    return f"{key}+{hex(addr - base)}"
            if obj:
                return f"{obj.rsplit('/', 1)[-1]}+{hex(addr - base)}"
            break
        return hex(addr)

    candidates = [
        (bases[key], key)
        for key in _BASE_KEYS
        if bases.get(key) is not None and bases[key] <= addr < bases[key] + 0x20000000
    ]
    if candidates:
        base, key = max(candidates, key=lambda candidate: candidate[0])
        return f"{key}+{hex(addr - base)}"
    return hex(addr)
