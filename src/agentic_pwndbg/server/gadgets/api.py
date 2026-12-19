"""Stable programmatic gadget-search API for internal consumers (e.g. ROP builders).

Consumes the exact same gadget index and schema as the `find_gadgets` MCP tool,
but returns typed dataclasses with numeric offsets/addresses instead of
MCP-formatted JSON.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from agentic_pwndbg.server.gadgets import cache, query, resolver, scanner

GADGET_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class Gadget:
    """One gadget in the stable consumer schema (offsets are module-relative vaddrs)."""

    offset: int
    asm: str
    bytes_hex: str
    length: int
    depth: int
    terminator: str
    stack_delta: int | None
    reads_memory: bool
    writes_memory: bool
    regs_read: tuple[str, ...]
    regs_write: tuple[str, ...]
    has_branch: bool
    has_endbr64: bool
    tags: tuple[str, ...]
    unknown_effects: bool
    has_privileged: bool = False
    uses_32bit: bool = False
    addr: int | None = None
    module: str = ""
    verified: bool | None = None

    @property
    def id(self) -> str:
        label = self.module or "module"
        return f"{label}+0x{self.offset:x}"

    @property
    def bytes(self) -> bytes:
        return bytes.fromhex(self.bytes_hex)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "module": self.module,
            "offset": hex(self.offset),
            "asm": self.asm,
            "bytes": self.bytes_hex,
            "length": self.length,
            "depth": self.depth,
            "terminator": self.terminator,
            "stack_delta": self.stack_delta,
            "reads_memory": self.reads_memory,
            "writes_memory": self.writes_memory,
            "regs_read": list(self.regs_read),
            "regs_write": list(self.regs_write),
            "has_branch": self.has_branch,
            "has_endbr64": self.has_endbr64,
            "tags": list(self.tags),
            "unknown_effects": self.unknown_effects,
            "has_privileged": self.has_privileged,
            "uses_32bit": self.uses_32bit,
        }
        if self.addr is not None:
            out["addr"] = hex(self.addr)
        if self.verified is not None:
            out["verified"] = self.verified
        return out


@dataclass
class GadgetSearchResult:
    module: resolver.ModuleResolution
    gadgets: list[Gadget]
    total_matched: int
    has_more: bool
    stats: dict[str, int]
    query: dict[str, Any]
    hint: str | None = None
    cache_meta: dict[str, Any] = field(default_factory=dict)
    schema_version: int = GADGET_SCHEMA_VERSION

    def to_dict(self, *, detailed: bool = True) -> dict[str, Any]:
        if detailed:
            gadgets = [g.to_dict() for g in self.gadgets]
        else:
            gadgets = [
                {
                    "id": g.id,
                    "module": g.module,
                    "offset": hex(g.offset),
                    **({"addr": hex(g.addr)} if g.addr is not None else {}),
                    "asm": g.asm,
                    "bytes": g.bytes_hex,
                    "stack_delta": g.stack_delta,
                    "tags": list(g.tags),
                }
                for g in self.gadgets
            ]
        out: dict[str, Any] = {
            "ok": True,
            "schema_version": self.schema_version,
            "module": self.module.to_dict(),
            "query": self.query,
            "total_matched": self.total_matched,
            "returned": len(gadgets),
            "has_more": self.has_more,
            "stats": self.stats,
            "gadgets": gadgets,
        }
        if self.hint:
            out["hint"] = self.hint
        if self.module.warnings:
            out["warnings"] = list(self.module.warnings)
        return out


def _row_to_gadget(row: dict[str, Any], module: resolver.ModuleResolution) -> Gadget:
    offset = int(str(row["offset"]), 16)
    addr = int(str(row["addr"]), 16) if row.get("addr") is not None else None
    return Gadget(
        offset=offset,
        addr=addr,
        module=str(row.get("module") or module.name),
        asm=str(row.get("asm", "")),
        bytes_hex=str(row.get("bytes", "")),
        length=int(row.get("length") or 0),
        depth=int(row.get("depth") or 0),
        terminator=str(row.get("terminator") or ""),
        stack_delta=row.get("stack_delta"),
        reads_memory=bool(row.get("reads_memory")),
        writes_memory=bool(row.get("writes_memory")),
        regs_read=tuple(row.get("regs_read") or ()),
        regs_write=tuple(row.get("regs_write") or ()),
        has_branch=bool(row.get("has_branch")),
        has_endbr64=bool(row.get("has_endbr64")),
        tags=tuple(row.get("tags") or ()),
        unknown_effects=bool(row.get("unknown_effects")),
        has_privileged=bool(row.get("has_privileged")),
        uses_32bit=bool(row.get("uses_32bit")),
        verified=row.get("verified"),
    )


class GadgetIndex:
    """Indexed ELF module usable by programmatic consumers such as a ROP builder."""

    def __init__(
        self,
        module: resolver.ModuleResolution,
        *,
        default_depth: int = 6,
        default_policy: tuple[str, ...] = scanner.DEFAULT_POLICY,
    ) -> None:
        self.module = module
        self.elf = module.elf
        self.default_depth = default_depth
        self.default_policy = scanner.normalize_policy(default_policy)

    @classmethod
    def from_file(
        cls,
        path: str,
        *,
        session: Any | None = None,
        module: str | None = None,
        depth: int = 6,
        policy: tuple[str, ...] | None = None,
    ) -> GadgetIndex:
        warnings: list[str] = []
        info = resolver.resolve_module(
            session=session,
            module=module,
            path=path,
            warnings=warnings,
        )
        return cls(info, default_depth=depth, default_policy=policy or scanner.DEFAULT_POLICY)

    @classmethod
    def from_session(
        cls,
        session: Any,
        *,
        module: str = "libc",
        path: str | None = None,
        depth: int = 6,
        policy: tuple[str, ...] | None = None,
    ) -> GadgetIndex:
        warnings: list[str] = []
        info = resolver.resolve_module(
            session=session,
            module=module,
            path=path,
            warnings=warnings,
        )
        return cls(info, default_depth=depth, default_policy=policy or scanner.DEFAULT_POLICY)

    def search(
        self,
        *,
        preset: str | None = None,
        asm: str | None = None,
        regex: str | None = None,
        depth: int | None = None,
        terminator: str = "ret",
        constraints: dict[str, Any] | None = None,
        unique: bool = True,
        limit: int = 10,
        offset: int = 0,
        semantic_timeout_ms: int = 250,
    ) -> GadgetSearchResult:
        spec = query.build_spec(
            preset=preset,
            asm=asm,
            regex=regex,
            depth=depth if depth is not None else self.default_depth,
            terminator=terminator,
            constraints=constraints,
            unique=unique,
            limit=limit,
            offset=offset,
            detailed=True,
            verify=False,
            semantic_timeout_ms=semantic_timeout_ms,
        )
        gadgets, cache_meta = cache.load_or_build(
            self.elf,
            depth=int(spec["depth"]),
            policy=tuple(spec["policy"]),
        )
        result = query.execute(gadgets, spec, self.module)
        hits = [_row_to_gadget(row, self.module) for row in result["rows"]]
        return GadgetSearchResult(
            module=self.module,
            gadgets=hits,
            total_matched=int(result["total_matched"]),
            has_more=bool(result["has_more"]),
            stats=dict(result["stats"]),
            query=dict(result["query"]),
            hint=result.get("hint"),
            cache_meta=dict(cache_meta),
        )

    def iter_gadgets(
        self,
        *,
        limit_per_page: int = 100,
        max_results: int | None = None,
        **kwargs: Any,
    ) -> Iterator[Gadget]:
        """Iterate every matching gadget across pages (builder-friendly generator)."""
        page_size = max(1, min(int(limit_per_page), 100))
        offset = int(kwargs.pop("offset", 0))
        unique = bool(kwargs.pop("unique", False))
        yielded = 0
        while True:
            result = self.search(
                limit=page_size,
                offset=offset,
                unique=unique,
                **kwargs,
            )
            if not result.gadgets:
                return
            for gadget in result.gadgets:
                yield gadget
                yielded += 1
                if max_results is not None and yielded >= max_results:
                    return
            if not result.has_more:
                return
            offset += len(result.gadgets)


def open_gadget_index(
    *,
    path: str | None = None,
    session: Any | None = None,
    module: str | None = None,
    depth: int = 6,
    policy: tuple[str, ...] | None = None,
) -> GadgetIndex:
    """Open a gadget index from a session module or a static ELF `path`."""
    if session is not None and (module is not None or path is None):
        return GadgetIndex.from_session(
            session,
            module=module or "libc",
            path=path,
            depth=depth,
            policy=policy,
        )
    if not path:
        raise ValueError("open_gadget_index requires `path` or `session` + `module`")
    return GadgetIndex.from_file(path, session=session, module=module, depth=depth, policy=policy)
