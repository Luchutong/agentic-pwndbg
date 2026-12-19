"""Symbolic and relative address expression resolver for GDB/pwndbg.

Allows agents to write `pie+0x1234`, `libc+0x21a000`, `heap+0x290`, `stack-0x18`,
or standard GDB expressions (`$rsp+0x10`, `main+0x8`) without manual 64-bit hex math.
"""

from __future__ import annotations

import re
from collections.abc import Callable

_BASE_EXPR_RE = re.compile(
    r"^\s*(pie|exe|binary|libc|ld|heap|stack)\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*$",
    re.IGNORECASE,
)


def parse_symbolic_base(expr: str) -> tuple[str, int] | None:
    """Parse expressions like `pie+0x1234`, `libc-16`, or `heap`.

    Returns `(base_key, signed_offset)` or None if `expr` is not a symbolic-base form.
    """
    m = _BASE_EXPR_RE.match(expr)
    if not m:
        return None
    key = m.group(1).lower()
    if key in ("exe", "binary"):
        key = "pie"
    sign = m.group(2)
    raw_offset = m.group(3)
    if not raw_offset:
        return key, 0
    offset = int(raw_offset, 0)
    if sign == "-":
        offset = -offset
    return key, offset


def resolve_address(
    expr: str | int,
    bases: dict[str, int],
    gdb_eval: Callable[[str], int] | None = None,
) -> int:
    """Resolve an integer, symbolic-base expression, hex literal, or GDB expression."""
    if isinstance(expr, int):
        return expr
    text = str(expr).strip()
    if not text:
        raise ValueError("Empty address expression")

    # Direct integer / hex literal
    try:
        return int(text, 0)
    except ValueError:
        pass

    # Symbolic base (pie+0x..., libc+0x..., heap+0x..., stack-0x..., ld+0x...)
    parsed = parse_symbolic_base(text)
    if parsed is not None:
        key, offset = parsed
        if key not in bases or bases[key] is None:
            raise ValueError(f"Base address for '{key}' is not available in current process")
        return bases[key] + offset

    # Fallback to GDB expression evaluator
    if gdb_eval is not None:
        return int(gdb_eval(text))

    raise ValueError(f"Cannot resolve address expression: {expr!r}")


def format_offset(addr: int, bases: dict[str, int], mappings: list[dict] | None = None) -> str:
    """Format an address with its nearest symbolic base or mapping offset when possible."""
    if mappings:
        for m in mappings:
            start = m.get("start")
            end = m.get("end")
            if isinstance(start, int) and isinstance(end, int) and start <= addr < end:
                obj = m.get("objfile") or ""
                short = obj.rsplit("/", 1)[-1] if obj else "anon"
                base = m.get("base", start)
                return f"{short}+{hex(addr - base)}"

    for key in ("pie", "heap", "stack", "libc", "ld"):
        base = bases.get(key)
        if base is not None and base <= addr < base + 0x20000000:
            return f"{key}+{hex(addr - base)}"
    return hex(addr)
