"""Module resolver: session mappings / address reverse-lookup / static ELF path -> ELF image."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentic_pwndbg import protocol
from agentic_pwndbg.elf_reader import ElfError, ElfFile

_LD_PREFIXES = ("ld-linux", "ld-")
_LIBC_PREFIXES = ("libc.so", "libc-")


def _strip_deleted(path: str) -> str:
    suffix = " (deleted)"
    if path.endswith(suffix):
        return path[: -len(suffix)]
    return path


def _basename(path: str) -> str:
    return _strip_deleted(path).rsplit("/", 1)[-1]


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            try:
                return int(value, 16)
            except ValueError:
                return None
    return None


def _is_libc(name: str) -> bool:
    low = name.lower()
    return low.startswith(_LIBC_PREFIXES)


def _is_loader(name: str) -> bool:
    low = name.lower()
    return low.startswith(_LD_PREFIXES)


def _canonical_alias(name: str, target_binary: str | None, module_base: int | None, pie_base: int | None) -> str:
    base_name = _basename(name)
    if _is_libc(base_name):
        return "libc"
    if _is_loader(base_name):
        return "ld"
    if target_binary:
        try:
            if Path(_strip_deleted(name)).resolve() == Path(target_binary).resolve():
                return "pie"
        except OSError:
            pass
        if base_name == _basename(target_binary):
            return "pie"
    if pie_base is not None and module_base is not None and pie_base == module_base:
        return "pie"
    return base_name


@dataclass
class ModuleResolution:
    name: str
    path: str
    base: int | None
    arch: str
    endian: str
    bits: int
    exec_ranges: list[tuple[int, int]]
    source: str  # "session" | "file"
    elf: ElfFile
    warnings: list[str] = field(default_factory=list)
    # Address computation uses `addr = bias + offset`. For PIE/DYN modules bias
    # equals `base`; for non-PIE ET_EXEC offsets are absolute ELF vaddrs (bias 0)
    # while `base` still reports the module's runtime image base (e.g. 0x400000).
    bias: int | None = None

    def addr_for(self, offset: int) -> int | None:
        return module_address(self, offset)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "module": self.name,
            "path": self.path,
            "base": hex(self.base) if self.base is not None else None,
            "arch": self.arch,
            "endian": self.endian,
            "bits": self.bits,
            "exec_ranges": [[hex(a), hex(b)] for a, b in self.exec_ranges],
            "source": self.source,
        }
        if self.base is not None and self.bias is not None and self.bias != self.base:
            out["load_bias"] = hex(self.bias)
        return out


def module_address(module: Any, offset: int) -> int | None:
    """Runtime address for an ELF-vaddr `offset` (supports lightweight test doubles)."""
    bias = getattr(module, "bias", None)
    if bias is not None:
        return int(bias) + offset
    base = getattr(module, "base", None)
    if base is not None:
        return int(base) + offset
    return None


def _compute_runtime_bases(
    elf: ElfFile,
    mappings: list[dict[str, Any]],
    record_base: int | None,
    warnings: list[str],
) -> tuple[int | None, int | None]:
    """Return `(module_base, load_bias)` for a mapped ELF.

    - PIE/DYN: module_base == load_bias (mapping base).
    - ET_EXEC: offsets are absolute vaddrs, so load_bias is 0 and module_base
      reports the ELF image base (e.g. 0x400000), matching session `bases["pie"]`.
    """
    load_bias = elf.load_bias_from_mappings(mappings)
    if elf.is_pie:
        bias = load_bias if load_bias is not None else record_base
        if (
            load_bias is not None
            and record_base is not None
            and abs(load_bias - record_base) > 0x1000
        ):
            warnings.append(
                f"ELF-derived load bias {hex(load_bias)} differs from session module base "
                f"{hex(record_base)}; using ELF load bias."
            )
        return bias, bias
    image_base = elf.image_base()
    bias = load_bias if load_bias is not None else 0
    base = image_base if image_base is not None and image_base > 0 else record_base
    if base is None:
        base = bias
    if (
        image_base is not None
        and image_base > 0
        and record_base is not None
        and abs(image_base - record_base) > 0x1000
    ):
        warnings.append(
            f"ELF image base {hex(image_base)} differs from session module base "
            f"{hex(record_base)}; using ELF image base."
        )
    return base, bias


def _fetch_modules(session: Any) -> dict[str, Any]:
    resp = session.call(protocol.METHOD_GET_MODULES, {}, timeout_ms=5000, apply_budget=False)
    if not isinstance(resp, dict):
        raise ValueError("Bridge returned an invalid response for get_modules")
    modules = resp.get("modules")
    if not isinstance(modules, list):
        raise ValueError("Bridge did not return a module list")
    return resp


def _session_candidates(
    resp: dict[str, Any],
    *,
    module: str,
    warnings: list[str],
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Return `(matched_module, canonical_name, mode)` for a requested `module` token."""
    modules = [m for m in resp.get("modules", []) if isinstance(m, dict) and m.get("path")]
    target_binary = resp.get("target_binary") or None
    bases = resp.get("bases") if isinstance(resp.get("bases"), dict) else {}
    pie_base = _as_int(bases.get("pie") if bases.get("pie") is not None else bases.get("target_pie"))

    token = module.strip()
    low = token.lower()

    # Address reverse lookup: module="0x7ffff7dd0000"
    if low.startswith("0x"):
        try:
            addr = int(low, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid module address: {module!r}") from exc
        for m in modules:
            for mapping in m.get("mappings") or []:
                start = _as_int(mapping.get("start"))
                end = _as_int(mapping.get("end"))
                if start is not None and end is not None and start <= addr < end:
                    base = _as_int(m.get("base"))
                    return m, _canonical_alias(str(m["path"]), target_binary, base, pie_base), "address"
        raise ValueError(
            f"No mapped module contains address {module!r}; available modules: "
            f"{sorted({str(m.get('path')) for m in modules})}"
        )

    if low in ("libc",):
        matched = [m for m in modules if _is_libc(_basename(str(m["path"])))]
    elif low in ("ld", "loader"):
        matched = [m for m in modules if _is_loader(_basename(str(m["path"])))]
    elif low in ("pie", "binary", "exe", "target"):
        matched = []
        if target_binary:
            try:
                target_real = Path(target_binary).resolve()
            except OSError:
                target_real = Path(target_binary)
            for m in modules:
                path = _strip_deleted(str(m["path"]))
                try:
                    if Path(path).resolve() == target_real or _basename(path) == target_real.name:
                        matched.append(m)
                        continue
                except OSError:
                    if _basename(path) == target_real.name:
                        matched.append(m)
                        continue
                base = _as_int(m.get("base"))
                if pie_base is not None and base == pie_base:
                    matched.append(m)
        elif pie_base is not None:
            for m in modules:
                if _as_int(m.get("base")) == pie_base:
                    matched.append(m)
        if not matched:
            raise ValueError(
                "Could not resolve the target executable module in the current session "
                f"(target_binary={target_binary!r}); run/start the target or pass path= explicitly."
            )
    else:
        needle = _strip_deleted(token).lower()
        matched = [
            m
            for m in modules
            if needle in _strip_deleted(str(m["path"])).lower()
            or needle == _basename(str(m["path"])).lower()
        ]
        if not matched and Path(token).expanduser().is_file():
            return None, None, "file"

    # Deduplicate by distinct module path.
    by_path: dict[str, dict[str, Any]] = {}
    for m in matched:
        by_path.setdefault(_strip_deleted(str(m["path"])), m)
    if not by_path:
        # Non-alias path-like token may not be loaded; allow explicit file path fallback.
        if Path(token).expanduser().is_file():
            return None, None, "file"
        raise ValueError(
            f"Module {module!r} is not mapped in the current session; available modules: "
            f"{sorted({str(m.get('path')) for m in modules})}"
        )
    if len(by_path) > 1:
        raise ValueError(
            f"Module {module!r} is ambiguous; matched multiple mapped files: {sorted(by_path)}. "
            "Use a more specific substring or pass path= explicitly."
        )
    path, chosen = next(iter(by_path.items()))
    base = _as_int(chosen.get("base"))
    canonical = _canonical_alias(path, target_binary, base, pie_base)
    return chosen, canonical, "alias"


def _module_from_session_record(
    record: dict[str, Any],
    *,
    name: str,
    warnings: list[str],
) -> ModuleResolution:
    raw_path = str(record.get("path") or "")
    clean_path = _strip_deleted(raw_path)
    if raw_path != clean_path:
        warnings.append(
            f"module path had ' (deleted)' suffix; scanning on-disk file {clean_path!r}"
        )
    path_obj = Path(clean_path)
    if not path_obj.is_file():
        raise ValueError(
            f"Mapped module file does not exist on disk: {clean_path!r}. "
            "Pass path= with an explicit ELF file to scan statically."
        )
    try:
        elf = ElfFile.from_path(path_obj)
    except ElfError as exc:
        raise ValueError(f"Cannot parse mapped module ELF {clean_path!r}: {exc}") from exc

    mappings = record.get("mappings") if isinstance(record.get("mappings"), list) else []
    record_base = _as_int(record.get("base"))
    base, bias = _compute_runtime_bases(elf, mappings, record_base, warnings)
    if bias is None:
        warnings.append("module load base unavailable; returning file offsets only")

    return ModuleResolution(
        name=name,
        path=str(path_obj.resolve()),
        base=base,
        bias=bias,
        arch=elf.arch,
        endian=elf.endian,
        bits=elf.bits,
        exec_ranges=elf.exec_ranges(),
        source="session",
        elf=elf,
        warnings=warnings,
    )


def _module_from_file(path: str, *, warnings: list[str], session: Any | None, module_token: str | None) -> ModuleResolution:
    path_obj = Path(path).expanduser()
    if not path_obj.is_file():
        raise ValueError(f"ELF file not found: {path!r}")
    try:
        resolved = path_obj.resolve()
        elf = ElfFile.from_path(resolved)
    except ElfError as exc:
        raise ValueError(f"Cannot parse ELF file {path!r}: {exc}") from exc

    name = resolved.name
    base: int | None = None
    bias: int | None = None
    source = "file"
    if session is not None:
        # Attach session base if the same file is mapped.
        try:
            resp = _fetch_modules(session)
        except Exception as exc:
            warnings.append(f"session_module_lookup_failed: {exc}")
            resp = None
        if resp:
            for m in resp.get("modules", []):
                if not isinstance(m, dict) or not m.get("path"):
                    continue
                mapped = Path(_strip_deleted(str(m["path"])))
                try:
                    same = mapped.resolve() == resolved
                except OSError:
                    same = False
                if same:
                    mappings = m.get("mappings") if isinstance(m.get("mappings"), list) else []
                    record_base = _as_int(m.get("base"))
                    attached_base, attached_bias = _compute_runtime_bases(
                        elf, mappings, record_base, warnings
                    )
                    if attached_bias is not None:
                        base = attached_base
                        bias = attached_bias
                        source = "session"
                        target_binary = resp.get("target_binary")
                        bases = resp.get("bases") if isinstance(resp.get("bases"), dict) else {}
                        pie_base = _as_int(bases.get("pie") or bases.get("target_pie"))
                        name = _canonical_alias(str(m["path"]), target_binary, record_base, pie_base)
                    break
    if module_token and module_token.lower() == "libc" and name != "libc":
        name = "libc" if _is_libc(name) else name

    return ModuleResolution(
        name=name,
        path=str(resolved),
        base=base,
        bias=bias,
        arch=elf.arch,
        endian=elf.endian,
        bits=elf.bits,
        exec_ranges=elf.exec_ranges(),
        source=source,
        elf=elf,
        warnings=warnings,
    )


def resolve_module(
    *,
    session: Any | None,
    module: str | None,
    path: str | None,
    warnings: list[str],
) -> ModuleResolution:
    """Resolve `(session, module, path)` into a concrete ELF-backed module description."""
    module_token = module.strip() if isinstance(module, str) and module.strip() else None
    path_token = path.strip() if isinstance(path, str) and path.strip() else None

    if session is None:
        if path_token:
            if module_token and module_token != path_token:
                warnings.append(
                    f"both module={module_token!r} and path={path_token!r} provided without "
                    "session_id; scanning path and using module only as a label hint."
                )
            return _module_from_file(path_token, warnings=warnings, session=None, module_token=module_token)
        if module_token and Path(module_token).expanduser().is_file():
            return _module_from_file(module_token, warnings=warnings, session=None, module_token=module_token)
        raise ValueError(
            "find_gadgets requires either session_id + module (e.g. 'libc', 'pie', 'ld', '0x...') "
            "or path='/path/to/elf'."
        )

    # Session mode: `module` takes precedence; an explicit `path` is only used when
    # `module` is omitted (scan that file, attaching the session base if mapped).
    if module_token and path_token:
        warnings.append(
            f"both module={module_token!r} and path={path_token!r} provided with session_id; "
            "module takes precedence and path is ignored."
        )
    if path_token and not module_token:
        return _module_from_file(path_token, warnings=warnings, session=session, module_token=None)

    module_arg = module_token or (path_token if path_token and Path(path_token).expanduser().is_file() else None)
    if not module_arg:
        raise ValueError(
            "find_gadgets requires `module` (e.g. 'libc', 'pie', 'ld', address '0x...', or path substring) "
            "when session_id is provided; alternatively pass path='/path/to/elf'."
        )

    resp = _fetch_modules(session)
    if not resp.get("modules"):
        raise ValueError(
            "No mapped modules are available in the current session (start/run the target first), "
            "or pass path='/path/to/elf' to scan statically."
        )
    matched, canonical, mode = _session_candidates(resp, module=module_arg, warnings=warnings)
    if mode == "file":
        return _module_from_file(path_token or module_arg, warnings=warnings, session=session, module_token=module_token)
    assert matched is not None and canonical is not None
    return _module_from_session_record(matched, name=canonical, warnings=warnings)
