"""Service entry point for the `find_gadgets` MCP tool."""

from __future__ import annotations

from typing import Any

from agentic_pwndbg import protocol
from agentic_pwndbg.server.gadgets import cache, query, resolver

_VERIFY_MAX_ERRORS = 4


def find_gadgets(
    manager: Any,
    *,
    session_id: str | None = None,
    module: str | None = None,
    path: str | None = None,
    preset: str | None = None,
    asm: str | None = None,
    regex: str | None = None,
    depth: int = 6,
    terminator: str = "ret",
    constraints: dict[str, Any] | None = None,
    unique: bool = True,
    limit: int = 10,
    offset: int = 0,
    detailed: bool = False,
    verify: bool = True,
    semantic_timeout_ms: int = 250,
) -> dict[str, Any]:
    session = manager.get_session(session_id) if session_id else None
    spec = query.build_spec(
        preset=preset,
        asm=asm,
        regex=regex,
        depth=depth,
        terminator=terminator,
        constraints=constraints,
        unique=unique,
        limit=limit,
        offset=offset,
        detailed=detailed,
        verify=verify,
        semantic_timeout_ms=semantic_timeout_ms,
    )
    warnings: list[str] = []
    module_info = resolver.resolve_module(
        session=session,
        module=module,
        path=path,
        warnings=warnings,
    )
    for warning in module_info.warnings:
        if warning not in warnings:
            warnings.append(warning)

    gadgets, cache_meta = cache.load_or_build(
        module_info.elf,
        depth=int(spec["depth"]),
        policy=tuple(spec["policy"]),
    )
    if cache_meta.get("warning"):
        warnings.append(str(cache_meta["warning"]))

    result = query.execute(gadgets, spec, module_info)
    rows: list[dict[str, Any]] = result["rows"]
    stats: dict[str, int] = result["stats"]

    address_available = resolver.module_address(module_info, 0) is not None
    if verify and session is not None and address_available and rows:
        _verify_rows(session, module_info, rows, stats, warnings)
    elif verify and session is not None and not address_available:
        warnings.append("verify_skipped: module base address unavailable in the current session")

    out: dict[str, Any] = {
        "ok": True,
        "module": module_info.to_dict(),
        "query": result["query"],
        "total_matched": result["total_matched"],
        "returned": len(rows),
        "offset": spec["offset"],
        "limit": spec["limit"],
        "has_more": result["has_more"],
        "cache": {
            "hit": bool(cache_meta.get("hit")),
            "built": bool(cache_meta.get("built")),
            "build_depth": cache_meta.get("build_depth"),
        },
        "stats": stats,
        "gadgets": rows,
    }
    if result.get("hint"):
        out["hint"] = result["hint"]
    if warnings:
        out["warnings"] = warnings
    return out


def _verify_rows(
    session: Any,
    module_info: resolver.ModuleResolution,
    rows: list[dict[str, Any]],
    stats: dict[str, int],
    warnings: list[str],
) -> None:
    reads: list[dict[str, Any]] = []
    for row in rows:
        try:
            off = int(str(row["offset"]), 16)
            size = len(bytes.fromhex(str(row["bytes"])))
            addr = resolver.module_address(module_info, off)
        except (KeyError, ValueError):
            addr = None
        if addr is None:
            reads.append({"addr": "0x0", "size": 0})
            continue
        reads.append({"addr": hex(addr), "size": size})
    try:
        resp = session.call(
            protocol.METHOD_READ_MEMORY_BATCH,
            {"reads": reads},
            timeout_ms=4000,
            apply_budget=False,
        )
    except Exception as exc:
        warnings.append(f"verify_unavailable: {exc}")
        return
    results = resp.get("results") if isinstance(resp, dict) and resp.get("ok", True) else None
    if not isinstance(results, list) or len(results) != len(rows):
        detail = ""
        if isinstance(resp, dict) and isinstance(resp.get("error"), dict):
            detail = f": {resp['error'].get('message', '')}"
        warnings.append(f"verify_unavailable: unexpected read_memory_batch response{detail}")
        return

    kept: list[dict[str, Any]] = []
    mismatches = 0
    read_errors = 0
    for row, res in zip(rows, results, strict=True):
        if not isinstance(res, dict) or not res.get("ok"):
            row["verified"] = False
            read_errors += 1
            kept.append(row)
            continue
        data_hex = str(res.get("hex", "")).lower()
        if data_hex == str(row.get("bytes", "")).lower():
            row["verified"] = True
            kept.append(row)
        else:
            mismatches += 1
    rows[:] = kept
    stats["excluded_verify"] = stats.get("excluded_verify", 0) + mismatches
    if mismatches:
        warnings.append(
            f"verify_mismatch: {mismatches} gadget(s) did not match process memory at module base "
            f"({module_info.path}); filtered out. The loaded module may differ from the scanned file "
            "(e.g. LD_PRELOAD, wrong libc, or stale file)."
        )
    if read_errors:
        warnings.append(
            f"verify_read_failed: {read_errors} gadget(s) could not be read from the inferior "
            "(target may be running or addresses unmapped); marked verified=false."
        )
