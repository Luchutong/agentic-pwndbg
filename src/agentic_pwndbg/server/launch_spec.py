"""Launch argument resolution, startup breakpoints, and loader metadata."""

from __future__ import annotations

import os
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agentic_pwndbg import protocol
from agentic_pwndbg.bridge.addr import expand_symbolic_tokens, parse_module_symbol
from agentic_pwndbg.server import elf_inspect

if TYPE_CHECKING:
    from agentic_pwndbg.server.attach_sync import ManagedDriver
    from agentic_pwndbg.server.session import GdbSession


_MAPPED_BASES = dict.fromkeys(("pie", "libc", "ld", "heap", "stack"), 0)


def _split_startup_breakpoints(
    specs: list[dict[str, Any]], *, executable_loaded: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Prepare breakpoints using the loaded executable and defer live mapping references."""
    before_run = []
    after_run = []
    for spec in specs:
        location = spec.get("location")
        kind = spec.get("kind") or "breakpoint"
        if not isinstance(location, str) or kind not in ("breakpoint", "watch", "rwatch", "awatch"):
            before_run.append(spec)
            continue

        expr = location.strip().removeprefix("*").strip()
        symbol = parse_module_symbol(expr)
        if executable_loaded and symbol is not None and symbol[0] == "pie":
            # GDB can relocate executable symbols when the inferior starts.
            _, name, offset = symbol
            address = f"((char *)&'{name}' + ({offset}))"
            location = f"*{address}" if kind == "breakpoint" else f"*(void **){address}"
            before_run.append({**spec, "location": location})
        elif expand_symbolic_tokens(expr, _MAPPED_BASES, lambda _module, _name: 0) != expr:
            after_run.append(spec)
        else:
            before_run.append(spec)
    return before_run, after_run


def _resolve_library_path_for_cwd(library_path: str | None, cwd: str | None) -> str | None:
    """Resolve relative entries in `library_path` against the inferior's `cwd`."""
    if not library_path or not cwd:
        return library_path
    base = Path(cwd).expanduser()
    resolved_parts: list[str] = []
    for part in library_path.replace(";", ":").split(":"):
        p = Path(part or ".").expanduser()
        resolved_parts.append(str(p if p.is_absolute() else (base / p)))
    return ":".join(resolved_parts)


def _stage_libc(
    libc: Path, library_path: str | None, staging_dir: Path, *, cwd: str | None = None
) -> str:
    eff_library_path = _resolve_library_path_for_cwd(library_path, cwd)
    if eff_library_path:
        first_dir = eff_library_path.replace(";", ":").split(":", 1)[0]
        with suppress(OSError):
            if os.path.samefile(Path(first_dir or ".").expanduser() / "libc.so.6", libc):
                return eff_library_path

    staging_dir.mkdir(parents=True, exist_ok=True)
    names = ["libc.so.6"]
    soname = elf_inspect._read_soname(libc)
    if soname and soname not in ("libc.so.6", ".", "..") and "/" not in soname:
        names.append(soname)
    for name in names:
        link = staging_dir / name
        if link.is_symlink():
            link.unlink()
        link.symlink_to(libc)
    return f"{staging_dir}:{eff_library_path or libc.parent}"


def _resolve_launch_spec(
    *,
    binary: str | None,
    target_binary: str | None,
    ld_path: str | None,
    library_path: str | None,
    libc_path: str | None,
    args: list[str] | None,
    cwd: str | None = None,
    staging_dir: Path | None = None,
) -> tuple[str | None, str | None, list[str], str | None, str | None, dict[str, Any] | None]:
    """Normalize direct launch vs dynamic-loader launch parameters (with auto loader matching).

    Returns `(launch_binary, resolved_target_binary, effective_args, effective_library_path, effective_ld_path, loader_match_info)`.
    """
    raw_args = list(args or [])
    eff_lib_path = _resolve_library_path_for_cwd(library_path, cwd)
    eff_ld_path = ld_path
    binary_is_loader = binary is not None and elf_inspect.is_dynamic_loader(binary)
    loader_match_info: dict[str, Any] | None = None

    resolved_libc = None
    if libc_path and (staging_dir is not None or not eff_lib_path):
        resolved_libc = Path(libc_path).expanduser().resolve()
    if resolved_libc is not None and not eff_lib_path:
        eff_lib_path = str(resolved_libc.parent)

    # Auto-match a compatible loader when user supplied `libc_path` or `library_path` without `ld_path`
    if not eff_ld_path and not binary_is_loader:
        match_source = libc_path or eff_lib_path
        if match_source:
            loader_match_info = elf_inspect.find_matching_loader(match_source)
            if loader_match_info.get("ld_path"):
                eff_ld_path = str(loader_match_info["ld_path"])

    # A loader passed as `binary` receives its options and target in `args`.
    if binary_is_loader and not eff_ld_path:
        extracted_target, target_args = elf_inspect.extract_loader_target(binary, raw_args)
        real_target = target_binary or extracted_target
        if staging_dir is not None and resolved_libc is not None and resolved_libc.is_file():
            options_end = len(raw_args) - len(target_args) - 1 if extracted_target else len(raw_args)
            path_option = slice(0, 0)
            loader_lib_path = None
            idx = 0
            while idx < options_end:
                option, equals, value = raw_args[idx].partition("=")
                width = 2 if option in elf_inspect._LOADER_VALUE_OPTIONS and not equals else 1
                if option == "--library-path" and idx + width <= options_end:
                    path_option = slice(idx, idx + width)
                    loader_lib_path = value if equals else raw_args[idx + 1]
                idx += width
            eff_lib_path = _stage_libc(
                resolved_libc, library_path or loader_lib_path or eff_lib_path, staging_dir, cwd=cwd
            )
            raw_args[path_option] = ["--library-path", eff_lib_path]
        elif not eff_lib_path:
            for idx, arg in enumerate(raw_args):
                if arg == "--library-path" and idx + 1 < len(raw_args):
                    eff_lib_path = raw_args[idx + 1]
                    break
                if arg.startswith("--library-path="):
                    eff_lib_path = arg.split("=", 1)[1]
                    break
        return binary, real_target, raw_args, eff_lib_path, binary, None

    if staging_dir is not None and resolved_libc is not None and resolved_libc.is_file():
        eff_lib_path = _stage_libc(resolved_libc, eff_lib_path, staging_dir, cwd=cwd)

    if eff_ld_path:
        real_target = target_binary or binary
        if not real_target:
            raise ValueError("'target_binary' or 'binary' is required when 'ld_path' is specified")
        loader_args: list[str] = []
        if eff_lib_path:
            loader_args.extend(["--library-path", eff_lib_path])
        loader_args.append(real_target)
        loader_args.extend(raw_args)
        return eff_ld_path, real_target, loader_args, eff_lib_path, eff_ld_path, loader_match_info

    effective_binary = binary or target_binary
    return effective_binary, effective_binary, raw_args, eff_lib_path, None, loader_match_info


@dataclass
class _LaunchMetadata:
    target_binary: str | None
    target_elf_info: dict[str, Any] | None
    glibc_compat: dict[str, Any] | None
    libc_file: str | None
    launched_via_loader: bool
    libc_override_applied: bool | None
    auto_matched_debuginfo: dict[str, Any] | None
    libc_build_id: str | None
    ld_build_id: str | None


def _resolve_run_mode(
    mode: str, *, launch_binary: str | None, auto_run: bool | str
) -> str | None:
    run_mode = None
    if mode == "launch":
        if not launch_binary:
            raise ValueError("'binary' (or 'target_binary') is required for mode='launch'")
        if isinstance(auto_run, str):
            auto_run = auto_run.strip().lower()
            if auto_run in ("false", "0", "no", "none", "off", ""):
                auto_run = False
            elif auto_run in ("true", "1", "yes"):
                auto_run = True
        if auto_run:
            run_mode = "until_stdin" if auto_run is True else str(auto_run)
            if run_mode not in ("until_stdin", "run", "start", "starti"):
                raise ValueError(
                    f"Unsupported auto_run: {auto_run!r} (expected bool or 'until_stdin'|'run'|'start'|'starti')"
                )
    return run_mode


def _inspect_launch_metadata(
    *,
    launch_binary: str | None,
    real_target: str | None,
    cwd: str | None,
    libc_path: str | None,
    library_path: str | None,
    eff_lib_path: str | None,
    eff_ld_path: str | None,
) -> _LaunchMetadata:
    """Resolve and inspect the target, libc, and loader files used for startup."""
    # Resolve relative target_binary against cwd when provided
    resolved_target = real_target
    if resolved_target and cwd and not os.path.isabs(resolved_target):
        candidate = Path(cwd) / resolved_target
        if candidate.exists():
            resolved_target = str(candidate.resolve())

    target_elf_info: dict[str, Any] | None = None
    glibc_compat: dict[str, Any] | None = None
    if resolved_target and os.path.isfile(resolved_target):
        target_elf_info = elf_inspect.inspect_elf_file(resolved_target)
        if eff_lib_path or eff_ld_path:
            glibc_compat = elf_inspect.check_glibc_compatibility(
                resolved_target,
                eff_lib_path,
                ld_path=eff_ld_path,
            )

    # Resolve effective libc file path for build-id reporting and automatic `.debug` matching
    resolved_libc_file: str | None = None
    if libc_path and os.path.isfile(str(Path(libc_path).expanduser())):
        resolved_libc_file = str(Path(libc_path).expanduser().resolve())
    elif eff_lib_path:
        for d in str(eff_lib_path).split(":"):
            if not d:
                continue
            cand = Path(d).expanduser() / "libc.so.6"
            if cand.is_file():
                resolved_libc_file = str(cand.resolve())
                break

    launched_via_loader = bool(launch_binary and elf_inspect.is_dynamic_loader(launch_binary))
    requested_custom_libc = bool(libc_path or library_path)
    libc_override_applied = bool(launched_via_loader) if requested_custom_libc else None

    auto_matched_debuginfo: dict[str, Any] | None = None
    libc_build_id: str | None = None
    ld_build_id: str | None = None
    try:
        from agentic_pwndbg.elf_reader import extract_build_id

        # Only auto-pair custom libc `.debug` when the custom libc will actually be loaded!
        if resolved_libc_file and libc_override_applied is not False:
            libc_build_id = extract_build_id(resolved_libc_file)
            extra_dbg_dirs = [d for d in (str(eff_lib_path).split(":") if eff_lib_path else []) if d]
            find_dbg = getattr(elf_inspect, "find_matching_debuginfo", None)
            if callable(find_dbg):
                auto_matched_debuginfo = find_dbg(
                    resolved_libc_file, extra_dirs=extra_dbg_dirs or None
                )
        if eff_ld_path and os.path.isfile(eff_ld_path):
            ld_build_id = extract_build_id(eff_ld_path)
    except Exception:
        pass
    return _LaunchMetadata(
        target_binary=resolved_target,
        target_elf_info=target_elf_info,
        glibc_compat=glibc_compat,
        libc_file=resolved_libc_file,
        launched_via_loader=launched_via_loader,
        libc_override_applied=libc_override_applied,
        auto_matched_debuginfo=auto_matched_debuginfo,
        libc_build_id=libc_build_id,
        ld_build_id=ld_build_id,
    )


def _build_startup_result(
    session: GdbSession,
    init_res: dict[str, Any],
    metadata: _LaunchMetadata,
    *,
    gdbinit_mode: str,
    effective_follow_fork: str,
    driver: ManagedDriver | None,
    requested_libc: str | None,
    eff_ld_path: str | None,
    loader_match_info: dict[str, Any] | None,
) -> dict[str, Any]:
    """Combine the bridge startup response with host-side launch metadata."""
    target_elf_info = metadata.target_elf_info
    glibc_compat = metadata.glibc_compat
    launched_via_loader = metadata.launched_via_loader
    profile = dict(init_res.get("profile") or {})
    if target_elf_info and not target_elf_info.get("error"):
        if launched_via_loader:
            profile["loader_binary"] = profile.get("binary")
            profile["loader_checksec"] = profile.get("checksec", {})
            profile["binary"] = target_elf_info.get("path") or metadata.target_binary
            if target_elf_info.get("checksec"):
                profile["checksec"] = target_elf_info["checksec"]
            if target_elf_info.get("entry_point"):
                profile["entry_point"] = target_elf_info["entry_point"]
        elif not profile.get("checksec") and target_elf_info.get("checksec"):
            profile["checksec"] = target_elf_info["checksec"]
        profile["target_elf"] = target_elf_info

    warnings: list[str] = []
    libc_override_applied = metadata.libc_override_applied
    if requested_libc and not launched_via_loader:
        warnings.append(
            f"Custom libc/library_path ({requested_libc!r}) was NOT applied because no compatible "
            "ld-linux loader was found; the target will run with the host system libc instead. "
            "Pass `ld_path` explicitly or place a matching loader alongside libc.so.6."
        )
        if glibc_compat is not None:
            glibc_compat = dict(glibc_compat)
            glibc_compat["applied"] = False
            glibc_compat["warnings"] = list(glibc_compat.get("warnings") or []) + [warnings[-1]]
    elif requested_libc and glibc_compat is not None:
        glibc_compat = dict(glibc_compat)
        if glibc_compat.get("loader_match") == "mismatch":
            warnings.append(glibc_compat.get("loader_note") or elf_inspect._LOADER_MISMATCH_WARNING)
        selected_libc = glibc_compat.get("selected_libc")
        if metadata.libc_file and selected_libc:
            with suppress(OSError):
                if not os.path.samefile(metadata.libc_file, selected_libc):
                    warnings.append(
                        f"Requested libc_path {metadata.libc_file!r} was not resolved as "
                        f"libc.so.6. The library search selected {selected_libc!r}."
                    )
        glibc_compat["applied"] = not warnings
        if warnings:
            libc_override_applied = False

    out: dict[str, Any] = {
        "ok": True,
        "session_id": session.session_id,
        "gdbinit_mode": gdbinit_mode,
        "pwndbg_loaded": session.pwndbg_loaded,
        "pwndbg_version": session.pwndbg_version,
        "launched_via_loader": launched_via_loader,
        "target_binary": metadata.target_binary,
        "inferior_tty": session.io.slave_path,
        "inferior_tty_raw": session.io.is_raw(),
        "inferior_pid": init_res.get("inferior_pid"),
        "follow_fork_mode": init_res.get("follow_fork_mode", effective_follow_fork),
        "profile": profile,
    }
    for field in ("bases", "pc", "location", "inferior_state"):
        if field in init_res:
            out[field] = init_res[field]
    if driver is not None:
        out.update(
            driver_pid=driver.pid,
            driver_alive=driver.is_alive(),
            driver_stdout_preview=driver.output_preview()["stdout_text_preview"],
        )
    if init_res.get("detach_on_fork") is not None:
        out["detach_on_fork"] = init_res["detach_on_fork"]
    if libc_override_applied is not None:
        out["libc_override_applied"] = libc_override_applied
    if metadata.libc_file:
        out["libc_path"] = metadata.libc_file
    if metadata.libc_build_id:
        out["libc_build_id"] = metadata.libc_build_id
    if eff_ld_path:
        out["ld_path"] = eff_ld_path
    if metadata.ld_build_id:
        out["ld_build_id"] = metadata.ld_build_id
    if loader_match_info is not None:
        out["auto_matched_loader"] = loader_match_info
    if metadata.auto_matched_debuginfo is not None:
        out["auto_matched_debuginfo"] = metadata.auto_matched_debuginfo
    if glibc_compat is not None:
        out["glibc_compatibility"] = glibc_compat
    if warnings:
        out["warnings"] = warnings
    return out


def _run_initial_launch(
    session: GdbSession,
    out: dict[str, Any],
    *,
    run_mode: str,
    auto_run_timeout_ms: int,
) -> dict[str, Any]:
    """Run the inferior and copy its initial state and I/O into the startup response."""
    run_params: dict[str, Any] = {
        "action": "run" if run_mode == "until_stdin" else run_mode,
        "until_stdin": run_mode == "until_stdin",
        "profile": "minimal",
    }
    initial_run = session.call(
        protocol.METHOD_RUN,
        run_params,
        timeout_ms=max(500, int(auto_run_timeout_ms)),
        interrupt_on_timeout=True,
    )
    if initial_run.get("ok") is False:
        out["ok"] = False
        if "error" in initial_run:
            out["error"] = initial_run["error"]
    if initial_run.get("inferior_pid"):
        out["inferior_pid"] = initial_run["inferior_pid"]
    for field in (
        "alive",
        "stop_reason",
        "pc",
        "location",
        "inferior_state",
        "paused_reason",
        "needs_continue",
        "waiting",
        "waiting_mechanism",
        "timed_out",
        "stdout_b64",
        "stdout_hex",
        "stdout_offset",
        "stdout_len",
        "stdout_truncated",
        "stdout_text_preview",
    ):
        if field in initial_run:
            out[field] = initial_run[field]
    if initial_run.get("warnings"):
        out["warnings"] = list(out.get("warnings") or []) + list(initial_run["warnings"])
    return initial_run
