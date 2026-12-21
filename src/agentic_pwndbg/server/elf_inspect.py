"""Inspect ELF and glibc metadata without executing the inspected files."""

from __future__ import annotations

import os
import re
import subprocess
from collections import deque
from collections.abc import Iterator
from fnmatch import fnmatchcase
from functools import cache
from pathlib import Path
from typing import Any

from agentic_pwndbg.elf_reader import SHT_NOBITS, ElfFile, extract_build_id

_SYSTEM_LIBRARY_DIRS = (Path("/lib/x86_64-linux-gnu"), Path("/usr/lib/x86_64-linux-gnu"))
_BUILD_ID_DEBUG_DIR = Path("/usr/lib/debug/.build-id")
_LOADER_VALUE_OPTIONS = {
    "--argv0",
    "--audit",
    "--glibc-hwcaps-mask",
    "--glibc-hwcaps-prepend",
    "--inhibit-rpath",
    "--library-path",
    "--preload",
}
_LOADER_SWITCHES = {
    "--help",
    "--inhibit-cache",
    "--list",
    "--list-diagnostics",
    "--list-tunables",
    "--verify",
    "--version",
}
_NEEDED = re.compile(r"(?m)^\s*0x[0-9a-f]+\s+\(NEEDED\)\s+Shared library: \[([^\n]+)\]")
_SONAME = re.compile(r"\(SONAME\)\s+Library soname: \[([^\n]+)\]")
_LOADER_MISMATCH_WARNING = "Selected libc and dynamic loader are incompatible (loader_match='mismatch')."
_VERSION_NAME = re.compile(r"\bName: (GLIBC_\d+(?:\.\d+)+)(?=\s|$)")
_RELEASE_NUMBER = r"\d+\.\d+(?:\.\d+)?"
_RELEASE_LABEL = rf"{_RELEASE_NUMBER}(?:-[a-zA-Z0-9.+~:-]+)?"
_RELEASE_DIR = re.compile(rf"(?:glibc[-_]?)?({_RELEASE_LABEL})(?:_.*)?", re.ASCII)
_RELEASE_BANNER = re.compile(
    rf"(?m)^(?:GNU C Library|(?:GNU )?ld\.so)\s+\([^\n)]*\bGLIBC\s+({_RELEASE_LABEL})\)"
)
_SYMBOL_LINE = re.compile(
    r"^\s*\d+:\s+([\da-fA-F]+)\s+(0x[\da-fA-F]+|\d+)"
    r"\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)"
)


def is_dynamic_loader(path: str | Path) -> bool:
    name = Path(path).name
    return fnmatchcase(name, "ld-linux*.so*") or fnmatchcase(name, "ld-*.so*")


def extract_loader_target(
    binary: str | None, args: list[str] | None
) -> tuple[str | None, list[str]]:
    """Return the loader's first positional argument and the remaining program arguments."""
    arguments = list(args or [])
    if binary is not None and is_dynamic_loader(binary):
        index = 0
        while index < len(arguments):
            arg = arguments[index]
            if arg == "--":
                if index + 1 < len(arguments):
                    return arguments[index + 1], arguments[index + 2 :]
                break
            if not arg.startswith("-") or arg == "-":
                return arg, arguments[index + 1 :]
            option, equals, _ = arg.partition("=")
            if option in _LOADER_VALUE_OPTIONS:
                index += 1 if equals else 2
            elif arg in _LOADER_SWITCHES:
                index += 1
            else:
                break
    return None, arguments


def _run_tool(*args: str | Path) -> str | None:
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, "LC_ALL": "C"},
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def _header_fields(output: str) -> dict[str, str]:
    header = output.split("ELF Header:\n", 1)[-1].split("\n\n", 1)[0]
    return dict(re.findall(r"(?m)^[ \t]+([^:\n]+):[ \t]+([^\n]+)$", header))


def _read_soname(path: Path) -> str | None:
    match = _SONAME.search(_run_tool("readelf", "-d", "-W", path) or "")
    return match[1] if match else None


def _elf_identity(output: str) -> tuple[str, ...]:
    header = _header_fields(output)
    return tuple(header.get(key, "") for key in ("Class", "Data", "Machine"))


def inspect_elf_file(path: str | Path) -> dict[str, Any]:
    """Return ELF headers, dependencies and hardening metadata from readelf."""
    resolved = Path(path).expanduser().resolve()
    build_id = extract_build_id(resolved)
    output = _run_tool("readelf", "-h", "-l", "-d", "-s", "-W", resolved)
    if output is None:
        return {
            "path": str(resolved),
            "build_id": build_id,
            "arch": None,
            "elf_type": None,
            "entry_point": None,
            "interpreter": None,
            "needed": [],
            "checksec": dict.fromkeys(("pie", "nx", "relro", "canary", "stripped")),
            "error": "Unable to inspect ELF file with readelf",
        }

    header = _header_fields(output)
    type_field = header.get("Type", "").split()
    elf_type = type_field[0] if type_field else None
    machine = header.get("Machine")
    arch = {"Advanced Micro Devices X86-64": "x86-64", "Intel 80386": "i386"}.get(machine, machine)
    entry = header.get("Entry point address")
    interp_match = re.search(r"\[Requesting program interpreter: ([^\n]+)\]", output)
    interpreter = interp_match[1] if interp_match else None

    segments = dict(
        re.findall(r"(?m)^[ \t]+(GNU_STACK|GNU_RELRO)\s+(?:0x[0-9a-f]+\s+){5}([RWE ]*)0x", output)
    )
    stack_flags = segments.get("GNU_STACK", "")
    tags = dict(
        re.findall(r"(?m)^\s*0x[0-9a-f]+\s+\((FLAGS(?:_1)?|BIND_NOW|SONAME)\)[ \t]*(.*)$", output)
    )
    flag_words = set(tags.get("FLAGS", "").split() + tags.get("FLAGS_1", "").split())
    has_relro = "GNU_RELRO" in segments
    bind_now = "BIND_NOW" in tags or bool({"NOW", "BIND_NOW"} & flag_words)
    pie = elf_type == "DYN" and (
        "PIE" in flag_words
        or ("SONAME" not in tags and bool(interpreter or (entry and int(entry, 16))))
    )

    return {
        "path": str(resolved),
        "build_id": build_id,
        "arch": arch,
        "elf_type": elf_type,
        "entry_point": entry,
        "interpreter": interpreter,
        "needed": _NEEDED.findall(output),
        "checksec": {
            "pie": pie,
            "nx": "R" in stack_flags and "W" in stack_flags and "E" not in stack_flags,
            "relro": ("Full RELRO" if bind_now else "Partial RELRO") if has_relro else "No RELRO",
            "canary": bool(
                re.search(r"(?m)^\s*\d+:\s+(?:\S+\s+){6}__stack_chk_fail(?:@|\s|$)", output)
            ),
            "stripped": "Symbol table '.symtab'" not in output,
        },
    }


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(map(int, version.removeprefix("GLIBC_").split(".")))


def _max_glibc_version(output: str, section: str) -> str | None:
    heading = f"Version {section} section"
    versions = []
    in_section = False
    for line in output.splitlines():
        if line.startswith("Version "):
            in_section = line.startswith(heading)
        if in_section:
            versions.extend(_VERSION_NAME.findall(line))
    return max(versions, key=_version_key, default=None)


def _library_cache() -> dict[str, list[Path]]:
    paths: dict[str, list[Path]] = {}
    output = _run_tool("ldconfig", "-p") or ""
    for name, path in re.findall(r"(?m)^[ \t]+(\S+) \([^\n]*\) => ([^\n]+)$", output):
        paths.setdefault(name, []).append(Path(path))
    return paths


def check_glibc_compatibility(
    target_binary: str | Path, library_path: str | None = None, *, ld_path: str | Path | None = None
) -> dict[str, Any]:
    """Compare numeric GLIBC version requirements against the selected libc's definitions."""
    target = Path(target_binary).expanduser().resolve()
    warnings: list[str] = []
    result: dict[str, Any] = {
        "compatible": False,
        "selected_libc": None,
        "libc_max_glibc": None,
        "max_required_glibc": None,
        "warnings": warnings,
    }
    target_output = _run_tool("readelf", "-h", "-d", "-W", target)
    if target_output is None:
        warnings.append(f"Unable to inspect ELF file with readelf: {target}")
        if ld_path is not None:
            result.update(_loader_report(None, ld_path))
        return result

    target_identity = _elf_identity(target_output)
    path_entries = re.split(r"[:;]", library_path) if library_path else []
    custom_dirs = [Path(part or ".").expanduser() for part in path_entries]
    system_cache = _library_cache()

    @cache
    def find_library(name: str) -> tuple[Path, str] | None:
        if "/" in name:
            candidates = [Path(name)]
        else:
            candidates = [directory / name for directory in custom_dirs]
            candidates.extend(system_cache.get(name, []))
            candidates.extend(directory / name for directory in _SYSTEM_LIBRARY_DIRS)
        for candidate in candidates:
            if candidate.is_file():
                path = candidate.absolute()
                output = _run_tool("readelf", "-h", "-d", "-W", path)
                if output is not None and _elf_identity(output) == target_identity:
                    return path, output
        return None

    libc = find_library("libc.so.6")
    libc_path = libc[0] if libc else None
    provided = None
    if libc_path is not None:
        result["selected_libc"] = str(libc_path)
        output = _run_tool("readelf", "-V", "-W", libc_path)
        if output is not None:
            provided = _max_glibc_version(output, "definition")
    result["libc_max_glibc"] = provided
    loader_report = _loader_report(libc_path, ld_path)
    result.update(loader_report)
    if loader_report.get("loader_match") == "mismatch":
        warning = loader_report.get("loader_note") or _LOADER_MISMATCH_WARNING
        if warning not in warnings:
            warnings.append(warning)

    requirements = []
    pending = deque([(target, target_output)])
    seen = set()
    if libc_path is not None:
        seen.add(libc_path.resolve())
        seen.discard(target)
    while pending:
        path, metadata = pending.popleft()
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        output = _run_tool("readelf", "-V", "-W", path)
        if output is None:
            warnings.append(f"Unable to read GLIBC requirements from {path}")
        elif required := _max_glibc_version(output, "needs"):
            requirements.append(required)

        for needed in dict.fromkeys(_NEEDED.findall(metadata)):
            dependency = find_library(needed)
            if dependency is None:
                warning = f"Unable to resolve dependency {needed}"
                if warning not in warnings:
                    warnings.append(warning)
            else:
                pending.append(dependency)

    required = max(requirements, key=_version_key, default=None)
    result["max_required_glibc"] = required
    if required is not None:
        if provided is None:
            warnings.append(f"Unable to determine whether libc.so.6 provides required {required}")
        elif _version_key(required) > _version_key(provided):
            warnings.append(
                f"{required} is required, but {libc_path} only provides up to {provided}"
            )
    result["compatible"] = not warnings
    return result


def _walk_library_dirs(root: Path, max_depth: int) -> Iterator[tuple[Path, list[str]]]:
    for directory, subdirs, files in os.walk(root, followlinks=False):
        path = Path(directory)
        if len(path.relative_to(root).parts) >= max_depth:
            subdirs.clear()
        else:
            subdirs.sort()
        yield path, sorted(files)


def _library_directories(
    extra_dirs: list[str] | None, *, nearby: Path | None = None
) -> Iterator[tuple[Path, Path, list[str]]]:
    home = Path.home()
    roots = [(Path(path).expanduser(), 3) for path in extra_dirs or []]
    if nearby is not None:
        roots.insert(0, (nearby, 4))
    roots.extend(
        (root, 3) for root in (home / "how2heap/glibc_versions", home / "glibc-all-in-one/libs")
    )
    roots.extend(
        (root, 4)
        for root in (
            home / "how2heap",
            home / "glibc-all-in-one",
            home / ".cache/glibc",
            Path("/opt"),
        )
    )
    roots.extend((root, 3) for root in _SYSTEM_LIBRARY_DIRS)
    resolved_roots: dict[Path, int] = {}
    for path, depth in roots:
        try:
            root = path.resolve()
        except (OSError, RuntimeError):
            continue
        resolved_roots[root] = max(depth, resolved_roots.get(root, 0))
    seen_dirs: set[Path] = set()
    for root, depth in resolved_roots.items():
        for directory, files in _walk_library_dirs(root, depth):
            if directory not in seen_dirs:
                seen_dirs.add(directory)
                yield root, directory, files


def _debug_files(directory: Path) -> list[Path]:
    try:
        return sorted(directory.iterdir())
    except OSError:
        return []


def _debug_sections(elf: ElfFile) -> dict[str, int]:
    return {
        sec.name: sec.size
        for sec in elf.sections
        if sec.type != SHT_NOBITS
        and 0 < sec.size <= len(elf.raw) - sec.offset
        and (sec.name == ".symtab" or sec.name.startswith((".debug_", ".zdebug_")))
    }


def find_matching_debuginfo(
    binary_path: str | Path, extra_dirs: list[str] | None = None
) -> dict[str, Any] | None:
    """Find a separate local ELF containing debug information for a binary."""
    try:
        binary = Path(binary_path).expanduser().absolute()
        binary_resolved = binary.resolve()
    except (OSError, ValueError, RuntimeError):
        return None
    target_bid = extract_build_id(binary)
    try:
        binary_stat = binary.stat()
    except OSError:
        binary_stat = None

    @cache
    def target_debug_sections() -> dict[str, int]:
        try:
            return _debug_sections(ElfFile.from_path(binary))
        except (OSError, ValueError):
            return {}

    def match(candidate: Path, method: str = "exact_build_id") -> dict[str, Any] | None:
        try:
            resolved = candidate.resolve()
            if resolved == binary_resolved or (
                binary_stat is not None and os.path.samestat(resolved.stat(), binary_stat)
            ):
                return None
            elf = ElfFile.from_path(resolved)
        except (OSError, ValueError, RuntimeError):
            return None
        if method == "exact_build_id" and elf.build_id != target_bid:
            return None
        sections = _debug_sections(elf)
        if not sections:
            return None
        if candidate.parent.name == "debug":
            target_sections = target_debug_sections()
            if not any(size > target_sections.get(name, 0) for name, size in sections.items()):
                return None
        return {"path": str(resolved), "build_id": target_bid, "match": method}

    parent = binary.parent
    if target_bid is None:
        return match(parent / ".debug" / binary.name, "colocated_filename")

    for directory in (parent / ".debug", parent / "debug", parent.parent / ".debug"):
        for candidate in _debug_files(directory):
            name = candidate.name
            if name == binary.name or fnmatchcase(name, "libc-*.so*") or name.endswith(".debug"):
                if result := match(candidate):
                    return result

    if len(target_bid) >= 4:
        candidate = _BUILD_ID_DEBUG_DIR / target_bid[:2] / f"{target_bid[2:]}.debug"
        if result := match(candidate):
            return result

    for _, directory, _ in _library_directories(extra_dirs, nearby=parent):
        for subdir in (".debug", "debug"):
            for candidate in _debug_files(directory / subdir):
                if result := match(candidate):
                    return result
    return None


def list_available_libcs(extra_dirs: list[str] | None = None) -> list[dict[str, Any]]:
    """Discover local libc installations within four directory levels of the search roots."""
    found: dict[tuple[Path, Path | None], dict[str, Any]] = {}
    for root, directory, files in _library_directories(extra_dirs):
        if ".debug" in directory.relative_to(root).parts:
            continue
        libc, loaders = _local_libc_and_loaders(directory, files=files)
        if libc is None:
            continue
        loader = loaders[0] if loaders else None
        resolved_pair = (libc.resolve(), loader.resolve() if loader else None)
        if resolved_pair in found:
            continue

        version = None
        for parent in (directory, *directory.parents):
            match = re.match(rf"(?:glibc[-_]?)?({_RELEASE_NUMBER})(?:$|[-_])", parent.name)
            if match:
                version = match[1]
                break
            if parent == root:
                break
        if version is None:
            release = re.search(
                rf"\bstable release version ({_RELEASE_NUMBER})",
                _run_tool("strings", libc) or "",
            )
            if release:
                version = release[1]
            else:
                definition = _max_glibc_version(
                    _run_tool("readelf", "-V", "-W", libc) or "", "definition"
                )
                if definition is not None:
                    version = definition.removeprefix("GLIBC_")
        build_id = extract_build_id(libc)
        debug_dir = directory / ".debug"
        debug_file: Path | None = None
        if debug_dir.is_dir():
            candidates = list(
                dict.fromkeys(
                    [
                        *(
                            candidate
                            for name in dict.fromkeys((libc.name, resolved_pair[0].name))
                            for candidate in (debug_dir / name, debug_dir / f"{name}.debug")
                        ),
                        *_debug_files(debug_dir),
                    ]
                )
            )
            for candidate in candidates:
                try:
                    resolved_cand = candidate.resolve()
                    if resolved_cand == resolved_pair[0]:
                        continue
                    elf_cand = ElfFile.from_path(resolved_cand)
                except (OSError, ValueError, RuntimeError):
                    continue
                if not _debug_sections(elf_cand):
                    continue
                if build_id is not None:
                    if elf_cand.build_id == build_id:
                        debug_file = resolved_cand
                        break
                elif candidate.name in (
                    libc.name,
                    f"{libc.name}.debug",
                    resolved_pair[0].name,
                    f"{resolved_pair[0].name}.debug",
                ):
                    debug_file = resolved_cand
                    break
        found[resolved_pair] = {
            "dir": str(directory),
            "libc": str(libc),
            "ld": str(loader) if loader else None,
            "version": version,
            "build_id": build_id,
            "debug_symbols": str(debug_file) if debug_file is not None else None,
        }
    return list(found.values())


def extract_libc_version_str(path: str | Path) -> str | None:
    """Read a glibc release label from the path or embedded ELF metadata."""
    path = Path(path).expanduser().absolute()
    parent = path if path.is_dir() else path.parent
    for directory in (parent, *parent.parents):
        match = _RELEASE_DIR.fullmatch(directory.name)
        if match:
            return match[1]

    banner = _run_tool("strings", path) or ""
    match = _RELEASE_BANNER.search(banner)
    if match:
        return match[1]
    match = re.search(rf"\bstable release version ({_RELEASE_NUMBER})\b", banner)
    if match:
        return match[1]
    match = re.fullmatch(rf"(?:libc|ld)-({_RELEASE_LABEL})\.so", path.name)
    if match:
        return match[1]
    if is_dynamic_loader(path):
        # Loader symbol definitions can lag the release number used by libc.
        return None
    definition = _max_glibc_version(_run_tool("readelf", "-V", "-W", path) or "", "definition")
    return definition.removeprefix("GLIBC_") if definition else None


def _glibc_minor(label: str | None) -> tuple[int, int] | None:
    match = re.match(r"(\d+)\.(\d+)", label or "")
    return (int(match[1]), int(match[2])) if match else None


def _local_libc_and_loaders(
    directory: Path, *, files: list[str] | None = None
) -> tuple[Path | None, list[Path]]:
    if files is None:
        try:
            files = sorted(path.name for path in directory.iterdir())
        except OSError:
            return None, []
    paths = [directory / name for name in files]
    libc = directory / "libc.so.6"
    if not libc.is_file():
        libc = next(
            (
                path
                for path in paths
                if re.fullmatch(rf"libc-{_RELEASE_LABEL}\.so", path.name) and path.is_file()
            ),
            None,
        )
    loaders = [path for path in paths if is_dynamic_loader(path) and path.is_file()]
    loaders.sort(key=lambda path: not path.name.startswith("ld-linux"))
    return libc, loaders


def _path_elf_identity(path: Path) -> tuple[str, ...]:
    return _elf_identity(_run_tool("readelf", "-h", "-W", path) or "")


def _classify_loader(
    libc: Path,
    loader: Path,
    libc_version: str | None,
    libc_identity: tuple[str, ...],
    fallback_version: str | None = None,
) -> tuple[str, str]:
    loader_identity = _path_elf_identity(loader)
    if all(libc_identity) and all(loader_identity) and libc_identity != loader_identity:
        return "mismatch", "The libc and loader have different ELF architectures."

    resolved_loader = loader.resolve()
    same_directory = resolved_loader.parent in (libc.parent.resolve(), libc.resolve().parent)
    loader_version = extract_libc_version_str(resolved_loader)
    if loader_version is None and resolved_loader.parent == loader.parent.resolve():
        loader_version = fallback_version
    libc_minor, loader_minor = _glibc_minor(libc_version), _glibc_minor(loader_version)
    if libc_minor is not None and loader_minor is not None and libc_minor != loader_minor:
        return (
            "mismatch",
            f"libc release {libc_version} and loader release {loader_version} differ.",
        )
    if same_directory:
        return "exact", "The loader and libc are installed in the same directory."
    if libc_version is not None and libc_version == loader_version:
        return "exact", f"The loader and libc share release {libc_version}."
    if libc_minor is not None and libc_minor == loader_minor:
        return (
            "abi_compatible_patch_diff",
            f"libc {libc_version} and loader {loader_version} share the GLIBC "
            f"{libc_minor[0]}.{libc_minor[1]} ABI release with different patch labels. "
            "Private loader interfaces can differ between builds.",
        )
    return "unknown", "Unable to identify both the libc and loader release versions."


def find_matching_loader(
    libc_path_or_dir: str | Path, extra_dirs: list[str] | None = None
) -> dict[str, Any]:
    """Find a local loader by co-installation, full release label, then minor release."""
    path = Path(libc_path_or_dir).expanduser().absolute()
    if path.is_dir():
        libc, local_loaders = _local_libc_and_loaders(path)
    else:
        libc = path if path.is_file() else None
        _, local_loaders = _local_libc_and_loaders(path.parent)

    version = extract_libc_version_str(libc) if libc is not None else None
    result: dict[str, Any] = {
        "libc_path": str(libc) if libc is not None else None,
        "libc_version": version,
        "glibc_version": _glibc_minor(version),
        "ld_path": None,
        "loader_match": "not_found",
        "note": "No loader matched the libc installation or GLIBC release.",
    }
    if libc is None:
        result["note"] = "Unable to locate a libc file at the supplied path."
        return result

    libc_identity = _path_elf_identity(libc)
    seen: set[Path] = set()

    def consider(loader: Path, colocated_libc: Path | None = None) -> bool:
        resolved = loader.resolve()
        if resolved in seen:
            return False
        seen.add(resolved)
        if resolved.parent != loader.parent.resolve():
            colocated_libc, _ = _local_libc_and_loaders(resolved.parent)
        fallback_version = extract_libc_version_str(colocated_libc) if colocated_libc else None
        match, note = _classify_loader(libc, resolved, version, libc_identity, fallback_version)
        if match == "exact" or (match == "abi_compatible_patch_diff" and result["ld_path"] is None):
            result.update(ld_path=str(loader), loader_match=match, note=note)
        return match == "exact"

    for loader in local_loaders:
        if consider(loader):
            return result
    for _, directory, files in _library_directories(extra_dirs, nearby=libc.parent.parent):
        if not any(is_dynamic_loader(name) for name in files):
            continue
        candidate_libc, loaders = _local_libc_and_loaders(directory, files=files)
        for loader in loaders:
            if consider(loader, candidate_libc):
                return result
    return result


def _loader_report(libc: Path | None, ld_path: str | Path | None) -> dict[str, str]:
    if ld_path is not None:
        loaders = [Path(ld_path).expanduser().absolute()]
    elif libc is not None:
        _, loaders = _local_libc_and_loaders(libc.parent)
    else:
        return {}
    if not loaders:
        return {}
    version = extract_libc_version_str(libc) if libc is not None else None
    identity = _path_elf_identity(libc) if libc is not None else ()
    report: dict[str, str] = {}
    for loader in loaders:
        if libc is None or not loader.is_file():
            match, note = "unknown", "Unable to inspect both the selected libc and loader."
        else:
            match, note = _classify_loader(libc, loader, version, identity)
        current = {"loader_path": str(loader), "loader_match": match, "loader_note": note}
        if match == "exact":
            return current
        if not report or match == "abi_compatible_patch_diff":
            report = current
    return report


def get_elf_symbol_info(elf_path: str | Path, symbol_name: str) -> dict[str, Any] | None:
    """Return a symbol's value, size, type and binding from the ELF symbol tables."""
    path = Path(elf_path).expanduser().resolve()
    output = _run_tool("readelf", "-s", "-W", path) or ""
    best = None
    best_rank = (False, False)
    for line in output.splitlines():
        match = _SYMBOL_LINE.match(line)
        if match is None:
            continue
        value, size, symbol_type, bind, index, name = match.groups()
        if name != symbol_name and ("@" in symbol_name or name.partition("@")[0] != symbol_name):
            continue
        rank = (index != "UND", "@@" in name)
        if best is not None and rank <= best_rank:
            continue
        best_rank = rank
        best = {
            "name": symbol_name,
            "value": hex(int(value, 16)),
            "size": int(size, 16 if size.startswith("0x") else 10),
            "type": symbol_type,
            "bind": bind,
        }
    return best
