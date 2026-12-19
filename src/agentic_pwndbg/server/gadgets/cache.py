"""Disk + in-process cache for gadget indexes (offsets only, never absolute addresses)."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

import capstone

from agentic_pwndbg.elf_reader import ElfFile
from agentic_pwndbg.server.gadgets import scanner

CACHE_FORMAT_VERSION = 3
_DEPTH_TIERS = (4, 6, 8, 10)

_MEMORY_CACHE: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
_MEMORY_LOCK = threading.Lock()
_BUILD_LOCK = threading.Lock()
_MEMORY_MAX_ENTRIES = 4


def cache_dir() -> Path:
    env = os.environ.get("AGENTIC_PWNDBG_CACHE_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    root = Path(xdg).expanduser() if xdg else Path.home() / ".cache"
    return root / "agentic-pwndbg" / "gadgets"


def build_depth_for(depth: int) -> int:
    for tier in _DEPTH_TIERS:
        if depth <= tier:
            return tier
    return _DEPTH_TIERS[-1]


def _capstone_version() -> str:
    return str(getattr(capstone, "__version__", "unknown"))


def cache_key(elf: ElfFile, build_depth: int, policy: tuple[str, ...]) -> str:
    h = hashlib.sha256()
    h.update(elf.raw)
    meta = (
        f"|fmt={CACHE_FORMAT_VERSION}"
        f"|engine=capstone"
        f"|cs={_capstone_version()}"
        f"|arch={elf.arch}"
        f"|bits={elf.bits}"
        f"|endian={elf.endian}"
        f"|depth={build_depth}"
        f"|policy={scanner.policy_key(policy)}"
    )
    h.update(meta.encode("utf-8"))
    return h.hexdigest()


def _cache_path(key: str) -> Path:
    return cache_dir() / f"{key[:40]}.json.gz"


def _validate_payload(
    payload: Any,
    *,
    file_sha: str,
    build_depth: int,
    policy: tuple[str, ...],
) -> list[dict[str, Any]] | None:
    if not isinstance(payload, dict):
        return None
    if payload.get("format_version") != CACHE_FORMAT_VERSION:
        return None
    if payload.get("engine") != "capstone":
        return None
    if payload.get("capstone_version") != _capstone_version():
        return None
    if payload.get("file_sha256") != file_sha:
        return None
    if payload.get("build_depth") != build_depth:
        return None
    if payload.get("policy") != list(policy):
        return None
    gadgets = payload.get("gadgets")
    if not isinstance(gadgets, list):
        return None
    required = {
        "offsets",
        "bytes",
        "asm",
        "length",
        "depth",
        "terminator",
        "stack_delta",
        "reads_memory",
        "writes_memory",
        "regs_read",
        "regs_write",
        "has_branch",
        "has_endbr64",
        "tags",
        "unknown_effects",
        "has_privileged",
        "uses_32bit",
    }
    for entry in gadgets:
        if not isinstance(entry, dict):
            return None
        if not required.issubset(entry.keys()):
            return None
        if not isinstance(entry.get("offsets"), list) or not entry["offsets"]:
            return None
    return gadgets


def _read_disk(
    path: Path,
    *,
    file_sha: str,
    build_depth: int,
    policy: tuple[str, ...],
) -> list[dict[str, Any]] | None:
    if not path.is_file():
        return None
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            payload = json.load(fh)
    except Exception:
        return None
    return _validate_payload(payload, file_sha=file_sha, build_depth=build_depth, policy=policy)


def _write_disk(
    path: Path,
    *,
    elf: ElfFile,
    file_sha: str,
    build_depth: int,
    policy: tuple[str, ...],
    gadgets: list[dict[str, Any]],
) -> None:
    payload = {
        "format_version": CACHE_FORMAT_VERSION,
        "engine": "capstone",
        "capstone_version": _capstone_version(),
        "file_sha256": file_sha,
        "arch": elf.arch,
        "bits": elf.bits,
        "endian": elf.endian,
        "build_depth": build_depth,
        "policy": list(policy),
        "gadget_count": len(gadgets),
        "gadgets": gadgets,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-gadgets-", suffix=".json.gz", dir=str(path.parent))
    os.close(fd)
    try:
        with gzip.open(tmp_name, "wt", encoding="utf-8") as fh:
            json.dump(payload, fh, separators=(",", ":"))
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


def _memory_get(key: str) -> list[dict[str, Any]] | None:
    with _MEMORY_LOCK:
        value = _MEMORY_CACHE.get(key)
        if value is not None:
            _MEMORY_CACHE.move_to_end(key)
        return value


def _memory_put(key: str, gadgets: list[dict[str, Any]]) -> None:
    with _MEMORY_LOCK:
        _MEMORY_CACHE[key] = gadgets
        _MEMORY_CACHE.move_to_end(key)
        while len(_MEMORY_CACHE) > _MEMORY_MAX_ENTRIES:
            _MEMORY_CACHE.popitem(last=False)


def clear_memory_cache() -> None:
    with _MEMORY_LOCK:
        _MEMORY_CACHE.clear()


def load_or_build(
    elf: ElfFile,
    *,
    depth: int = 6,
    policy: tuple[str, ...] = scanner.DEFAULT_POLICY,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return `(gadgets, meta)` for the ELF at the requested depth/policy.

    The index is built at a depth tier (4/6/8/10) and filtered by the query's
    requested depth later. Cached entries store only module-relative offsets.
    """
    policy = scanner.normalize_policy(policy)
    build_depth = build_depth_for(max(1, min(int(depth), 10)))
    key = cache_key(elf, build_depth, policy)
    file_sha = hashlib.sha256(elf.raw).hexdigest()
    path = _cache_path(key)
    meta: dict[str, Any] = {
        "hit": False,
        "built": False,
        "build_depth": build_depth,
        "cache_path": str(path),
    }

    cached = _memory_get(key)
    if cached is not None:
        meta["hit"] = True
        return cached, meta

    with _BUILD_LOCK:
        cached = _memory_get(key)
        if cached is not None:
            meta["hit"] = True
            return cached, meta
        disk = _read_disk(path, file_sha=file_sha, build_depth=build_depth, policy=policy)
        if disk is not None:
            _memory_put(key, disk)
            meta["hit"] = True
            return disk, meta
        gadgets = scanner.scan_elf(elf, depth=build_depth, policy=policy)
        meta["built"] = True
        try:
            _write_disk(
                path,
                elf=elf,
                file_sha=file_sha,
                build_depth=build_depth,
                policy=policy,
                gadgets=gadgets,
            )
        except OSError as exc:
            meta["warning"] = f"cache_write_failed: {exc}"
        _memory_put(key, gadgets)
        return gadgets, meta
