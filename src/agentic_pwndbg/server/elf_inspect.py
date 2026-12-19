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

_SYSTEM_LIBRARY_DIRS = (Path("/lib/x86_64-linux-gnu"), Path("/usr/lib/x86_64-linux-gnu"))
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
_VERSION_NAME = re.compile(r"\bName: (GLIBC_\d+(?:\.\d+)+)(?=\s|$)")
_RELEASE_NUMBER = r"\d+\.\d+(?:\.\d+)?"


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


def _elf_identity(output: str) -> tuple[str, ...]:
    header = _header_fields(output)
    return tuple(header.get(key, "") for key in ("Class", "Data", "Machine"))


def inspect_elf_file(path: str | Path) -> dict[str, Any]:
    """Return ELF headers, dependencies and hardening metadata from readelf."""
    resolved = Path(path).expanduser().resolve()
    output = _run_tool("readelf", "-h", "-l", "-d", "-s", "-W", resolved)
    if output is None:
        return {
            "path": str(resolved),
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
    target_binary: str | Path, library_path: str | None = None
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


def _walk_library_dirs(root: Path) -> Iterator[tuple[Path, list[str]]]:
    for directory, subdirs, files in os.walk(root, followlinks=False):
        path = Path(directory)
        if len(path.relative_to(root).parts) >= 3:
            subdirs.clear()
        else:
            subdirs.sort()
        yield path, sorted(files)


def list_available_libcs(extra_dirs: list[str] | None = None) -> list[dict[str, Any]]:
    """Discover local libc installations within three directory levels of each root."""
    roots = [Path(path).expanduser() for path in extra_dirs or []]
    roots.extend((Path.home() / "how2heap/glibc_versions", Path.home() / "glibc-all-in-one/libs"))
    roots.extend(_SYSTEM_LIBRARY_DIRS)
    found: dict[Path, dict[str, Any]] = {}
    visited_roots = set()
    for path in roots:
        try:
            root = path.resolve()
        except (OSError, RuntimeError):
            continue
        if root in visited_roots:
            continue
        visited_roots.add(root)
        for directory, files in _walk_library_dirs(root):
            if directory in found:
                continue
            libc_names = [
                name for name in files if re.fullmatch(rf"libc-{_RELEASE_NUMBER}\.so", name)
            ]
            libc = next(
                (
                    directory / name
                    for name in ["libc.so.6", *libc_names]
                    if (directory / name).is_file()
                ),
                None,
            )
            if libc is None:
                continue
            loaders = (
                directory / name
                for name in sorted(files, key=lambda name: not name.startswith("ld-linux"))
                if is_dynamic_loader(name)
            )
            loader = next((path for path in loaders if path.is_file()), None)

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
            found[directory] = {
                "dir": str(directory),
                "libc": str(libc),
                "ld": str(loader) if loader else None,
                "version": version,
            }
    return list(found.values())
