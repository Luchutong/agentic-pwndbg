"""Bound response previews and optionally save the full output."""

from __future__ import annotations

import json
import re
from collections.abc import Collection
from itertools import count
from pathlib import Path
from typing import Any

_ANSI = re.compile(
    r"(?:\x1b\[|\x9b)[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]"
    r"|(?:\x1b\]|\x9d).*?(?:\x07|\x1b\\|\x9c)",
    re.DOTALL,
)
_SPILL_SEQUENCE = count(1)


def strip_ansi(text: str) -> str:
    """Remove ANSI CSI and OSC sequences from text."""
    return _ANSI.sub("", text)


def _spill(contents: str, directory: Path | None, prefix: str, suffix: str) -> str | None:
    if directory is None:
        return None
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for sequence in _SPILL_SEQUENCE:
        path = directory / f"{prefix}_{sequence}{suffix}"
        try:
            stream = path.open("x", encoding="utf-8")
        except FileExistsError:
            continue
        with stream:
            stream.write(contents)
        return str(path)


def apply_text_budget(
    text: str,
    max_chars: int = 4096,
    spill_dir: Path | None = None,
    prefix: str = "output",
) -> dict[str, Any]:
    """Return cleaned text or a head and tail preview when it exceeds the limit."""
    if max_chars < 0:
        raise ValueError("max_chars must be nonnegative")

    cleaned = strip_ansi(text)
    if len(cleaned) <= max_chars:
        return {"text": cleaned, "truncated": False, "total_chars": len(cleaned)}

    head_len = int(max_chars * 0.7)
    tail_len = max_chars - head_len
    return {
        "text": cleaned[:head_len],
        "tail": cleaned[len(cleaned) - tail_len :],
        "truncated": True,
        "total_chars": len(cleaned),
        "spill_path": _spill(cleaned, spill_dir, prefix, ".txt"),
    }


def _json_size(value: Any) -> int:
    return len(json.dumps(value, default=str))


def _trim_value(value: str | list[Any] | dict[str, Any], max_chars: int) -> Any:
    if isinstance(value, str):
        lo, hi = 0, min(len(value), max_chars - 2) + 1
        while hi - lo > 1:
            midpoint = (lo + hi) // 2
            if _json_size(value[:midpoint]) <= max_chars:
                lo = midpoint
            else:
                hi = midpoint
        return value[:lo]

    if isinstance(value, list):
        size = 2  # Square brackets.
        for index, item in enumerate(value):
            size += _json_size(item) + (2 if index else 0)
            if size > max_chars:
                return value[:index]
        return value

    trimmed = _trim_fields(value, max_chars)
    return trimmed if _json_size(trimmed) <= max_chars else {}


def _trim_fields(
    fields: dict[str, Any], max_chars: int, fixed: Collection[str] = ()
) -> dict[str, Any]:
    overage = _json_size(fields) - max_chars
    if overage <= 0:
        return fields

    preview = fields.copy()
    sizes = {
        key: _json_size(value)
        for key, value in fields.items()
        if key not in fixed and isinstance(value, (str, list, dict))
    }
    for key in sorted(sizes, key=sizes.__getitem__, reverse=True):
        old_size = sizes[key]
        value = _trim_value(fields[key], max(2, old_size - overage))
        preview[key] = value
        overage -= old_size - _json_size(value)
        if overage <= 0:
            break
    return preview


def apply_response_budget(
    payload: dict[str, Any],
    max_chars: int = 12000,
    spill_dir: Path | None = None,
    prefix: str = "resp",
) -> dict[str, Any]:
    """Trim oversized JSON fields while retaining the top-level response keys.

    If the keys, fixed metadata, and scalar values alone exceed the limit,
    return the smallest preview that preserves them.
    """
    if max_chars < 0:
        raise ValueError("max_chars must be nonnegative")

    serialized = json.dumps(payload, default=str)
    if len(serialized) <= max_chars:
        return payload

    metadata = {"truncated": True, "spill_path": _spill(serialized, spill_dir, prefix, ".json")}
    return _trim_fields(payload | metadata, max_chars, fixed=metadata.keys())
