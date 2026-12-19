"""Thread-safe multi-session registry with loader auto-matching, self-healing restart, and scripted scenarios."""

from __future__ import annotations

import atexit
import base64
import os
import re
import struct
import threading
import time
from pathlib import Path
from typing import Any

from agentic_pwndbg import protocol
from agentic_pwndbg.bridge.addr import expand_symbolic_tokens, parse_module_symbol
from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.attach_sync import (
    ManagedDriver,
    fire_driver_release,
    validate_release_driver,
    wait_for_target_pid,
)
from agentic_pwndbg.server.inferior_io import format_escaped_preview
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


def _resolve_launch_spec(
    *,
    binary: str | None,
    target_binary: str | None,
    ld_path: str | None,
    library_path: str | None,
    libc_path: str | None,
    args: list[str] | None,
) -> tuple[str | None, str | None, list[str], str | None, str | None, dict[str, Any] | None]:
    """Normalize direct launch vs dynamic-loader launch parameters (with auto loader matching).

    Returns `(launch_binary, resolved_target_binary, effective_args, effective_library_path, effective_ld_path, loader_match_info)`.
    """
    raw_args = list(args or [])
    eff_lib_path = library_path
    eff_ld_path = ld_path
    loader_match_info: dict[str, Any] | None = None

    if libc_path and not eff_lib_path:
        eff_lib_path = str(Path(libc_path).expanduser().resolve().parent)

    # Auto-match a compatible loader when user supplied `libc_path` or `library_path` without `ld_path`
    if not eff_ld_path and (libc_path or eff_lib_path) and not (binary and elf_inspect.is_dynamic_loader(binary)):
        match_source = libc_path or eff_lib_path
        if match_source:
            loader_match_info = elf_inspect.find_matching_loader(match_source)
            if loader_match_info.get("ld_path"):
                eff_ld_path = str(loader_match_info["ld_path"])

    # Case 1: Explicit or auto-matched `ld_path` + (`target_binary` or `binary`)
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

    # Case 2: User passed loader directly as `binary` with target inside `args`
    if binary and elf_inspect.is_dynamic_loader(binary):
        extracted_target, _ = elf_inspect.extract_loader_target(binary, raw_args)
        real_target = target_binary or extracted_target
        if not eff_lib_path:
            for idx, arg in enumerate(raw_args):
                if arg == "--library-path" and idx + 1 < len(raw_args):
                    eff_lib_path = raw_args[idx + 1]
                    break
                if arg.startswith("--library-path="):
                    eff_lib_path = arg.split("=", 1)[1]
                    break
        return binary, real_target, raw_args, eff_lib_path, binary, None

    # Case 3: Normal direct binary launch (`target_binary` alone also works cleanly)
    effective_binary = binary or target_binary
    return effective_binary, effective_binary, raw_args, eff_lib_path, None, loader_match_info


def _eval_data_expr(expr: str, scenario_vars: dict[str, Any]) -> bytes:
    """Evaluate a concise Python data expression for scenario `send` steps (supports p64/p32/u64/u32/vars)."""

    def p64(val: int) -> bytes:
        return struct.pack("<Q", int(val) & 0xFFFFFFFFFFFFFFFF)

    def p32(val: int) -> bytes:
        return struct.pack("<I", int(val) & 0xFFFFFFFF)

    def u64(data: bytes) -> int:
        return struct.unpack("<Q", bytes(data).ljust(8, b"\x00")[:8])[0]

    def u32(data: bytes) -> int:
        return struct.unpack("<I", bytes(data).ljust(4, b"\x00")[:4])[0]

    env: dict[str, Any] = {
        "__builtins__": {
            "bytes": bytes,
            "bytearray": bytearray,
            "int": int,
            "str": str,
            "len": len,
            "hex": hex,
            "range": range,
        },
        "p64": p64,
        "p32": p32,
        "pack64": p64,
        "pack32": p32,
        "u64": u64,
        "u32": u32,
        "b64": base64.b64encode,
        "unb64": base64.b64decode,
        "vars": scenario_vars,
    }
    env.update(scenario_vars)
    result = eval(expr, env, env)  # noqa: S307
    if isinstance(result, (bytes, bytearray)):
        return bytes(result)
    if isinstance(result, str):
        return result.encode("utf-8")
    raise TypeError(f"data_expr must evaluate to bytes or str, got {type(result).__name__}")


def _normalize_extract_rules(spec: Any) -> list[tuple[str, dict[str, Any]]]:
    """Accept dict-of-rules, single `{name, ...}` dict, or list of `{name, ...}` dicts."""
    if isinstance(spec, list):
        rules: list[tuple[str, dict[str, Any]]] = []
        for idx, item in enumerate(spec):
            if not isinstance(item, dict) or not item.get("name"):
                raise ValueError(
                    f"extract list item #{idx} must be an object with a 'name' field, e.g. {{'name': 'leak', 'regex': '...'}}"
                )
            rules.append((str(item["name"]), item))
        return rules
    if isinstance(spec, dict):
        if "name" in spec and isinstance(spec["name"], str):
            return [(spec["name"], spec)]
        rules = []
        for k, v in spec.items():
            if not isinstance(v, dict):
                raise ValueError(
                    f"extract entry {k!r} must be a rule object (e.g. {{'{k}': {{'regex': '...', 'group': 1, 'type': 'str'}}}}) "
                    "or use single-rule form {{'name': 'var', 'regex': '...'}}"
                )
            rules.append((str(k), v))
        return rules
    raise ValueError(
        "Invalid 'extract' spec: expected {'var_name': {rule}}, {'name': 'var_name', ...}, or [{'name': 'var_name', ...}]"
    )


def _extract_scenario_vars(
    spec: Any,
    step_result: dict[str, Any],
    scenario_vars: dict[str, Any],
) -> dict[str, Any]:
    """Extract variables from a step's lossless stdout (`stdout_b64`) or eval results into `scenario_vars`."""
    extracted: dict[str, Any] = {}
    raw_bytes = b""
    if step_result.get("stdout_b64"):
        try:
            raw_bytes = base64.b64decode(step_result["stdout_b64"])
        except Exception:
            raw_bytes = b""

    for var_name, rule in _normalize_extract_rules(spec):
        dtype = str(rule.get("type") or "str")
        raw_val: bytes | str | None = None

        if "regex" in rule:
            pat = re.compile(str(rule["regex"]).encode("utf-8"), re.DOTALL)
            m = pat.search(raw_bytes)
            if not m:
                raise ValueError(f"extract '{var_name}': regex {rule['regex']!r} did not match stdout")
            grp = int(rule.get("group", 1))
            raw_val = m.group(grp)
        elif "slice" in rule:
            sl = rule["slice"]
            if not isinstance(sl, list) or len(sl) != 2:
                raise ValueError(f"extract '{var_name}': slice must be [start, end]")
            raw_val = raw_bytes[int(sl[0]) : int(sl[1])]
        elif "eval_expr" in rule:
            ev_map = step_result.get("results") or {}
            ev_entry = ev_map.get(str(rule["eval_expr"])) or {}
            if not ev_entry.get("ok"):
                raise ValueError(f"extract '{var_name}': eval_expr {rule['eval_expr']!r} failed")
            val_out = ev_entry.get("int", ev_entry.get("value"))
            scenario_vars[var_name] = val_out
            extracted[var_name] = val_out
            continue
        else:
            raw_val = raw_bytes

        if isinstance(raw_val, bytes):
            if dtype == "u64_le":
                val_out = struct.unpack("<Q", raw_val.ljust(8, b"\x00")[:8])[0]
            elif dtype == "u32_le":
                val_out = struct.unpack("<I", raw_val.ljust(4, b"\x00")[:4])[0]
            elif dtype == "hex_int":
                val_out = int(raw_val.decode("utf-8", errors="ignore").strip(), 16)
            elif dtype == "int":
                val_out = int(raw_val.decode("utf-8", errors="ignore").strip(), 0)
            elif dtype == "bytes":
                val_out = raw_val
            else:
                val_out = raw_val.decode("utf-8", errors="replace")
        else:
            val_out = raw_val

        scenario_vars[var_name] = val_out
        extracted[var_name] = hex(val_out) if isinstance(val_out, int) and dtype in ("u64_le", "u32_le", "hex_int") else val_out
    return extracted


class SessionManager:
    """Manages active `GdbSession` instances keyed by `session_id`."""

    def __init__(self, *, gdb_binary: str = "gdb") -> None:
        self._gdb_binary = gdb_binary
        self._sessions: dict[str, GdbSession] = {}
        self._lock = threading.Lock()
        self._gadget_prebuild: dict[str, dict[str, Any]] = {}
        self._prebuild_lock = threading.Lock()
        atexit.register(self.close_all)

    def create_session(
        self,
        *,
        mode: str = "launch",
        binary: str | None = None,
        target_binary: str | None = None,
        ld_path: str | None = None,
        library_path: str | None = None,
        libc_path: str | None = None,
        symbol_files: list[str] | None = None,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        pid: int | None = None,
        pid_file: str | None = None,
        process_name: str | None = None,
        attach_timeout_ms: int = 5000,
        driver_cmd: list[str] | None = None,
        driver_cwd: str | None = None,
        driver_env: dict[str, str] | None = None,
        driver_ready_regex: str | None = None,
        driver_timeout_ms: int = 10000,
        breakpoints: list[dict[str, Any]] | None = None,
        core: str | None = None,
        remote: str | None = None,
        gdbinit_mode: str = "pwndbg_only",
        pwndbg_path: str | None = None,
        follow_fork_mode: str | None = "parent",
        detach_on_fork: bool | None = None,
        ignore_signals: list[str] | None = None,
        main_arena_addr: str | None = None,
        auto_run: bool | str = False,
        auto_run_timeout_ms: int = 10000,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        (
            launch_binary,
            real_target,
            eff_args,
            eff_lib_path,
            eff_ld_path,
            loader_match_info,
        ) = _resolve_launch_spec(
            binary=binary,
            target_binary=target_binary,
            ld_path=ld_path,
            library_path=library_path,
            libc_path=libc_path,
            args=args,
        )

        if mode == "launch" and not launch_binary:
            raise ValueError(
                "'binary' (or 'target_binary') is required for mode='launch'"
            )

        run_mode = None
        if mode == "launch":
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

        effective_follow_fork = follow_fork_mode or "parent"
        if effective_follow_fork not in ("parent", "child"):
            raise ValueError(
                f"Unsupported follow_fork_mode: {effective_follow_fork!r} (expected 'parent' or 'child')"
            )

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

        session = GdbSession(
            session_id=session_id,
            gdb_binary=self._gdb_binary,
            gdbinit_mode=gdbinit_mode,
            pwndbg_path=pwndbg_path,
        )
        registered = False
        try:
            init_payload: dict[str, Any] = {
                "mode": mode,
                "binary": launch_binary,
                "target_binary": resolved_target,
                "symbol_files": list(symbol_files or []),
                "libc_debuginfo_path": auto_matched_debuginfo["path"] if auto_matched_debuginfo else None,
                "libc_debuginfo_build_id": auto_matched_debuginfo.get("build_id") if auto_matched_debuginfo else libc_build_id,
                "main_arena_addr": main_arena_addr,
                "args": eff_args,
                "env": dict(env or {}),
                "cwd": cwd,
                "pid": pid,
                "core": core,
                "remote": remote,
                "inferior_tty": session.io.slave_path,
                "follow_fork_mode": effective_follow_fork,
                "detach_on_fork": detach_on_fork,
                "ignore_signals": list(ignore_signals) if ignore_signals else None,
            }
            session.init_params = {
                "mode": mode,
                "binary": binary,
                "target_binary": target_binary,
                "ld_path": ld_path,
                "library_path": library_path,
                "libc_path": libc_path,
                "symbol_files": list(symbol_files or []),
                "main_arena_addr": main_arena_addr,
                "args": list(args or []),
                "env": dict(env or {}),
                "cwd": cwd,
                "pid": pid,
                "pid_file": pid_file,
                "process_name": process_name,
                "attach_timeout_ms": attach_timeout_ms,
                "driver_cmd": list(driver_cmd) if driver_cmd is not None else None,
                "driver_cwd": driver_cwd,
                "driver_env": dict(driver_env) if driver_env is not None else None,
                "driver_ready_regex": driver_ready_regex,
                "driver_timeout_ms": driver_timeout_ms,
                "breakpoints": [dict(spec) for spec in breakpoints] if breakpoints is not None else None,
                "core": core,
                "remote": remote,
                "gdbinit_mode": gdbinit_mode,
                "pwndbg_path": pwndbg_path,
                "follow_fork_mode": effective_follow_fork,
                "detach_on_fork": detach_on_fork,
                "ignore_signals": list(ignore_signals) if ignore_signals else None,
            }

            driver = None
            if mode == "attach":
                if driver_cmd is not None:
                    driver = ManagedDriver(driver_cmd, cwd=driver_cwd or cwd, env=driver_env)
                    session.driver = driver
                    if pid is None:
                        ready = driver.wait_ready(
                            ready_regex=driver_ready_regex,
                            target_name=process_name or (os.path.basename(resolved_target) if resolved_target else None),
                            pid_file=pid_file,
                            timeout_ms=driver_timeout_ms,
                        )
                        init_payload["pid"] = ready["pid"]
                    elif driver_ready_regex is not None:
                        driver.wait_ready(
                            ready_regex=driver_ready_regex,
                            timeout_ms=driver_timeout_ms,
                            require_pid=False,
                        )
                elif pid is None and (pid_file or process_name):
                    init_payload["pid"] = wait_for_target_pid(
                        pid_file=pid_file, process_name=process_name, timeout_ms=attach_timeout_ms
                    )

            session.start()
            init_res = session.call(
                protocol.METHOD_INIT_TARGET,
                init_payload,
                timeout_ms=15000,
                apply_budget=False,
            )
            if not init_res.get("ok", True):
                if isinstance(init_res.get("error"), dict):
                    init_res["error"].setdefault("gdb_log_tail", session.recent_gdb_logs())
                return init_res

            added_breakpoints = []
            early_breakpoints, deferred_breakpoints = breakpoints, []
            if run_mode is not None and breakpoints:
                early_breakpoints, deferred_breakpoints = _split_startup_breakpoints(
                    breakpoints, executable_loaded=not launched_via_loader
                )
            if early_breakpoints is not None and (early_breakpoints or not deferred_breakpoints):
                bp_res = session.call(
                    protocol.METHOD_BREAKPOINTS,
                    {"action": "add", "specs": early_breakpoints},
                    apply_budget=False,
                )
                if not bp_res.get("ok", True):
                    return bp_res
                added_breakpoints.extend(bp_res.get("added", []))

            profile = dict(init_res.get("profile") or {})
            if target_elf_info and not target_elf_info.get("error"):
                if launched_via_loader:
                    profile["loader_binary"] = profile.get("binary")
                    profile["loader_checksec"] = profile.get("checksec", {})
                    profile["binary"] = target_elf_info.get("path") or resolved_target
                    if target_elf_info.get("checksec"):
                        profile["checksec"] = target_elf_info["checksec"]
                    if target_elf_info.get("entry_point"):
                        profile["entry_point"] = target_elf_info["entry_point"]
                elif not profile.get("checksec") and target_elf_info.get("checksec"):
                    profile["checksec"] = target_elf_info["checksec"]
                profile["target_elf"] = target_elf_info

            warnings: list[str] = []
            if requested_custom_libc and not launched_via_loader:
                requested_src = libc_path or library_path
                warnings.append(
                    f"Custom libc/library_path ({requested_src!r}) was NOT applied because no compatible "
                    "ld-linux loader was found; the target will run with the host system libc instead. "
                    "Pass `ld_path` explicitly or place a matching loader alongside libc.so.6."
                )
                if glibc_compat is not None:
                    glibc_compat = dict(glibc_compat)
                    glibc_compat["applied"] = False
                    glibc_compat["warnings"] = list(glibc_compat.get("warnings") or []) + [warnings[-1]]
            elif requested_custom_libc and glibc_compat is not None:
                glibc_compat = dict(glibc_compat)
                glibc_compat["applied"] = True

            out: dict[str, Any] = {
                "ok": True,
                "session_id": session.session_id,
                "gdbinit_mode": gdbinit_mode,
                "pwndbg_loaded": session.pwndbg_loaded,
                "pwndbg_version": session.pwndbg_version,
                "launched_via_loader": launched_via_loader,
                "target_binary": resolved_target,
                "inferior_tty": session.io.slave_path,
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
            if resolved_libc_file:
                out["libc_path"] = resolved_libc_file
            if libc_build_id:
                out["libc_build_id"] = libc_build_id
            if eff_ld_path:
                out["ld_path"] = eff_ld_path
            if ld_build_id:
                out["ld_build_id"] = ld_build_id
            if loader_match_info is not None:
                out["auto_matched_loader"] = loader_match_info
            if auto_matched_debuginfo is not None:
                out["auto_matched_debuginfo"] = auto_matched_debuginfo
            if glibc_compat is not None:
                out["glibc_compatibility"] = glibc_compat
            if warnings:
                out["warnings"] = warnings

            # Optional auto_run on launch so caller gets a live inferior_pid & initial prompt in 1 call
            if run_mode is not None:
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
                if deferred_breakpoints and initial_run.get("ok", True):
                    bp_res = session.call(
                        protocol.METHOD_BREAKPOINTS,
                        {"action": "add", "specs": deferred_breakpoints},
                        apply_budget=False,
                    )
                    if not bp_res.get("ok", True):
                        return bp_res
                    added_breakpoints.extend(bp_res.get("added", []))
            if breakpoints is not None:
                out["breakpoints"] = added_breakpoints
            with self._lock:
                self._sessions[session.session_id] = session
                registered = True
            return out
        finally:
            if not registered:
                session.close()

    @staticmethod
    def _validate_expect_patterns(
        *,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
    ) -> None:
        if expect_text is not None and expect_text == "":
            raise ValueError("'expect_text' must be a non-empty string")
        if expect_regex is not None:
            if expect_regex == "":
                raise ValueError("'expect_regex' must be a non-empty regular expression")
            try:
                compiled = re.compile(expect_regex.encode("utf-8"), re.DOTALL)
            except re.error as exc:
                raise ValueError(f"Invalid 'expect_regex': {exc}") from exc
            if compiled.search(b"") is not None:
                raise ValueError("'expect_regex' must not match an empty string")
        if expect_b64 is not None:
            try:
                decoded = base64.b64decode(expect_b64, validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 in 'expect_b64': {exc}") from exc
            if not decoded:
                raise ValueError("'expect_b64' must decode to at least 1 byte")

    @staticmethod
    def _output_matches_expect(
        raw_bytes: bytes,
        *,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
    ) -> bool:
        if not raw_bytes:
            return False
        if expect_text and expect_text.encode("utf-8") in raw_bytes:
            return True
        if expect_b64 is not None:
            try:
                decoded = base64.b64decode(expect_b64, validate=True)
                if decoded and decoded in raw_bytes:
                    return True
            except Exception:
                pass
        if expect_regex:
            m = re.search(expect_regex.encode("utf-8"), raw_bytes, re.DOTALL)
            if m is not None and m.end() > m.start():
                return True
        return False

    def io_interact(
        self,
        session_id: str,
        *,
        data: str | None = None,
        encoding: str = "utf-8",
        append_newline: bool = False,
        expect_text: str | None = None,
        expect_regex: str | None = None,
        expect_b64: str | None = None,
        expect_timeout_ms: int = 3000,
        read_timeout_ms: int = 100,
        max_bytes: int = 8192,
        auto_continue: bool | str = "auto",
        until_idle_ms: int | None = None,
        continue_timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """Unified PTY interaction with `auto_continue='auto'|True|False` and structured pause diagnostics."""
        session = self.get_session(session_id)
        has_expect = any(x is not None for x in (expect_text, expect_regex, expect_b64))
        if has_expect:
            self._validate_expect_patterns(
                expect_text=expect_text,
                expect_regex=expect_regex,
                expect_b64=expect_b64,
            )

        if isinstance(auto_continue, str):
            norm_ac = auto_continue.strip().lower()
            if norm_ac == "auto":
                ac_mode: str = "auto"
            elif norm_ac in ("true", "1", "yes"):
                ac_mode = "true"
            elif norm_ac in ("false", "0", "no"):
                ac_mode = "false"
            else:
                raise ValueError(
                    f"Unsupported auto_continue value: {auto_continue!r} (expected 'auto', true, or false)"
                )
        else:
            ac_mode = "true" if auto_continue else "false"

        should_continue = False
        if ac_mode == "true":
            should_continue = True
        elif ac_mode == "auto" and session.inferior_state == "paused":
            if session.last_paused_reason == "waiting_stdin" and (data is not None or has_expect):
                should_continue = True
            elif session.last_paused_reason not in (None, "waiting_stdin") and (
                data is not None or has_expect
            ):
                # Do not silently blow past a user breakpoint or crash signal; return structured error
                return {
                    "ok": False,
                    "bytes_written": 0,
                    "inferior_state": session.inferior_state,
                    "paused_reason": session.last_paused_reason,
                    "needs_continue": True,
                    "error": {
                        "code": protocol.ERR_NEEDS_CONTINUE,
                        "stage": "debug_io",
                        "message": (
                            f"Inferior is paused ({session.last_paused_reason}); refusing to silently "
                            "continue under auto_continue='auto'. Pass auto_continue=true or call "
                            "`debug_run(action='continue')`."
                        ),
                        "recoverable": True,
                    },
                }

        # Auto-continue workflow: write -> continue with zero-SIGINT syscall_entry preference
        if should_continue:
            written = 0
            if data is not None:
                written = session.io.write(
                    data, encoding=encoding, append_newline=append_newline  # type: ignore[arg-type]
                )
            start_t = time.monotonic()
            total_timeout_ms = (
                expect_timeout_ms if has_expect else max(expect_timeout_ms, continue_timeout_ms)
            )
            run_res = session.call(
                protocol.METHOD_RUN,
                {
                    "action": "continue",
                    "until_stdin": True,
                    "profile": "minimal",
                },
                timeout_ms=total_timeout_ms,
                interrupt_on_timeout=True,
                until_output=expect_text,
                until_output_regex=expect_regex,
                until_output_b64=expect_b64,
                until_idle_ms=until_idle_ms or (150 if not has_expect else None),
                io_drain_max_bytes=max(8192, max_bytes),
                prefer_syscall_stop_grace_ms=80,
            )
            run_res["bytes_written"] = written
            run_res["auto_continued"] = True
            matched_raw = bool(run_res.pop("_expect_matched_raw", False))
            if has_expect:
                raw_out = b""
                if run_res.get("stdout_b64"):
                    try:
                        raw_out = base64.b64decode(run_res["stdout_b64"])
                    except Exception:
                        raw_out = b""
                matched = (
                    matched_raw
                    or run_res.get("until_matched")
                    in ("until_output", "until_output_regex", "until_output_b64")
                    or self._output_matches_expect(
                        raw_out,
                        expect_text=expect_text,
                        expect_regex=expect_regex,
                        expect_b64=expect_b64,
                    )
                )
                # Safeguard: if inferior hit read(0) BEFORE expected output arrived (e.g. worker thread
                # or wrong prompt), finish waiting the remaining expect_timeout_ms without until_stdin.
                if (
                    not matched
                    and run_res.get("paused_reason") == "waiting_stdin"
                    and run_res.get("waiting_mechanism") == "syscall_entry"
                ):
                    remaining_ms = int(expect_timeout_ms - (time.monotonic() - start_t) * 1000)
                    if remaining_ms > 50:
                        first_offset = run_res.get("stdout_offset")
                        first_truncated = bool(run_res.get("stdout_truncated", False))
                        cont_res = session.call(
                            protocol.METHOD_RUN,
                            {"action": "continue", "until_stdin": False, "profile": "minimal"},
                            timeout_ms=remaining_ms,
                            interrupt_on_timeout=True,
                            until_output=expect_text,
                            until_output_regex=expect_regex,
                            until_output_b64=expect_b64,
                            until_idle_ms=until_idle_ms,
                            io_drain_max_bytes=max(8192, max_bytes),
                            prior_stdout=raw_out,
                            apply_budget=False,
                        )
                        cont_matched_raw = bool(cont_res.pop("_expect_matched_raw", False))
                        cont_out = b""
                        if cont_res.get("stdout_b64"):
                            try:
                                cont_out = base64.b64decode(cont_res["stdout_b64"])
                            except Exception:
                                cont_out = b""
                        combined = raw_out + cont_out
                        matched = (
                            cont_matched_raw
                            or cont_res.get("until_matched")
                            in ("until_output", "until_output_regex", "until_output_b64")
                            or self._output_matches_expect(
                                combined,
                                expect_text=expect_text,
                                expect_regex=expect_regex,
                                expect_b64=expect_b64,
                            )
                        )
                        run_res = cont_res
                        run_res["bytes_written"] = written
                        run_res["auto_continued"] = True
                        if combined:
                            run_res["stdout_b64"] = base64.b64encode(combined).decode("ascii")
                            run_res["stdout_hex"] = combined.hex()
                            run_res["stdout_len"] = len(combined)
                            run_res["stdout_truncated"] = first_truncated or bool(
                                cont_res.get("stdout_truncated", False)
                            )
                            if first_offset is not None and raw_out:
                                run_res["stdout_offset"] = first_offset
                            preview = format_escaped_preview(combined)
                            run_res["stdout_text_preview"] = preview
                            run_res["inferior_stdout_delta"] = preview
                        run_res = session._finalize(run_res, protocol.METHOD_RUN, apply_budget=True)
                run_res["matched"] = bool(matched)
                if not matched:
                    run_res["ok"] = False
                    run_res["timed_out"] = True
                    run_res.setdefault(
                        "error",
                        {
                            "code": protocol.ERR_TIMEOUT,
                            "stage": "debug_io",
                            "message": "Expected output pattern was not observed before inferior stopped or timed out.",
                            "recoverable": True,
                        },
                    )
            return run_res

        if has_expect:
            exp = session.io.expect(
                expect_text=expect_text,
                expect_regex=expect_regex,
                expect_b64=expect_b64,
                timeout_ms=expect_timeout_ms,
                max_bytes=max(max_bytes, 65536),
            )
            written = 0
            if exp.get("matched") and data is not None:
                written = session.io.write(
                    data, encoding=encoding, append_newline=append_newline  # type: ignore[arg-type]
                )
            matched = bool(exp.get("matched", False))
            out: dict[str, Any] = {
                "ok": matched,
                "bytes_written": written,
                "inferior_state": session.inferior_state,
                "paused_reason": session.last_paused_reason,
                "needs_continue": session.inferior_state == "paused",
                **exp,
            }
            if not matched:
                out["timed_out"] = True
                if session.inferior_state == "paused":
                    out["error"] = {
                        "code": protocol.ERR_NEEDS_CONTINUE,
                        "stage": "debug_io",
                        "message": (
                            f"Inferior is paused ({session.last_paused_reason or 'paused'}) while waiting for expected output. "
                            "Pass auto_continue=true (or 'auto' when waiting_stdin) or call debug_run(action='continue')."
                        ),
                        "recoverable": True,
                    }
                    out["hint"] = (
                        "Inferior is currently paused (e.g. stopped on breakpoint or SIGINT at read()). "
                        "Pass `auto_continue=true` or call `debug_run(action='continue')` so the target can produce/consume I/O."
                    )
            return out

        written = 0
        if data is not None:
            written = session.io.write(
                data, encoding=encoding, append_newline=append_newline  # type: ignore[arg-type]
            )
        delta = session.io.read_delta(timeout_ms=read_timeout_ms, max_bytes=max_bytes)
        out = {
            "ok": True,
            "bytes_written": written,
            "inferior_state": session.inferior_state,
            "paused_reason": session.last_paused_reason,
            "needs_continue": session.inferior_state == "paused",
            **delta,
        }
        if written > 0 and delta.get("bytes_read", 0) == 0 and session.inferior_state == "paused":
            out["hint"] = (
                "Bytes were queued into the PTY while the inferior is paused; "
                "call `debug_run(action='continue')` or pass `auto_continue=true` to let the target read them."
            )
        return out

    def restart_session(
        self,
        session_id: str,
        *,
        start_action: str = "run",
        clear_breakpoints: bool = False,
        profile: str = "standard",
        timeout_ms: int = 10000,
        until_stdin: bool | None = None,
        release_driver: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Restart the inferior cleanly, or self-heal by recycling GDB if the session desynced."""
        release_spec = validate_release_driver(release_driver) if release_driver is not None else None
        effective_until_stdin = (
            True
            if start_action == "until_stdin"
            else (bool(until_stdin) if until_stdin is not None else start_action == "run")
        )
        session = self.get_session(session_id)
        if session.is_healthy:
            session.io.reset_cursor_and_drain()
            try:
                res = session.call(
                    protocol.METHOD_RESTART,
                    {
                        "start_action": start_action,
                        "clear_breakpoints": clear_breakpoints,
                        "profile": profile,
                        "until_stdin": effective_until_stdin,
                    },
                    timeout_ms=timeout_ms,
                    interrupt_on_timeout=(start_action != "none"),
                    release_driver=release_spec,
                )
                if res.get("ok", True):
                    res["recovered_gdb"] = False
                    res["stdout_offset_mode"] = "session_global"
                    return res
            except Exception:
                pass

        saved_params = dict(session.init_params)
        session.close()
        recreated = self.create_session(session_id=session_id, **saved_params)
        if not recreated.get("ok", True):
            return recreated

        new_session = self.get_session(session_id)
        if start_action == "none":
            return {
                "ok": True,
                "session_id": session_id,
                "restarted": True,
                "recovered_gdb": True,
                "alive": False,
                "stop_reason": "ready",
                "stdout_offset_mode": "reset_on_recovery",
                "profile": recreated.get("profile", {}),
            }

        run_params: dict[str, Any] = {
            "action": "run" if start_action in ("run", "until_stdin") else start_action,
            "until_stdin": effective_until_stdin if start_action in ("run", "until_stdin") else False,
            "profile": profile,
            "full_regs": True,
        }
        run_res = new_session.call(
            protocol.METHOD_RUN,
            run_params,
            timeout_ms=timeout_ms,
            interrupt_on_timeout=True,
            release_driver=release_spec,
        )
        run_res["restarted"] = True
        run_res["recovered_gdb"] = True
        run_res["stdout_offset_mode"] = "reset_on_recovery"
        return run_res

    def run_scenario(
        self,
        session_id: str,
        steps: list[dict[str, Any]],
        *,
        stop_on_error: bool = True,
        initial_vars: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a sequence of debugging, I/O, variable extraction, and assertion steps server-side."""
        if not isinstance(steps, list) or not steps:
            return {
                "ok": False,
                "error": {
                    "code": protocol.ERR_INVALID_REQUEST,
                    "stage": "scenario",
                    "message": "'steps' must be a non-empty list of step objects",
                    "recoverable": True,
                },
            }

        scenario_vars: dict[str, Any] = dict(initial_vars or {})
        step_outputs: dict[int, bytes] = {}
        last_output_step: tuple[int, bytes] | None = None
        scenario_state: dict[str, Any] = {"pending_pty_input": False}
        results: list[dict[str, Any]] = []
        all_ok = True

        for idx, raw_step in enumerate(steps):
            if not isinstance(raw_step, dict) or not raw_step.get("op"):
                results.append(
                    {
                        "step": idx,
                        "ok": False,
                        "error": {"code": protocol.ERR_INVALID_REQUEST, "message": "Step missing 'op' field"},
                    }
                )
                all_ok = False
                if stop_on_error:
                    break
                continue

            op = str(raw_step["op"])
            try:
                session = self.get_session(session_id)
                res = self._exec_scenario_step(
                    session,
                    session_id,
                    op,
                    raw_step,
                    scenario_vars,
                    step_outputs=step_outputs,
                    last_output_step=last_output_step,
                    scenario_state=scenario_state,
                )
                if res.get("stdout_b64"):
                    try:
                        step_bytes = base64.b64decode(res["stdout_b64"])
                    except Exception:
                        step_bytes = b""
                    if step_bytes:
                        step_outputs[idx] = step_bytes
                        last_output_step = (idx, step_bytes)
                if raw_step.get("extract") and res.get("ok", True):
                    extracted = _extract_scenario_vars(raw_step["extract"], res, scenario_vars)
                    res["extracted"] = extracted
            except Exception as exc:
                err_code = (
                    protocol.ERR_INVALID_REQUEST
                    if isinstance(exc, ValueError)
                    else protocol.ERR_INTERNAL
                )
                res = {
                    "ok": False,
                    "error": {
                        "code": err_code,
                        "stage": f"scenario_step_{idx}:{op}",
                        "message": str(exc),
                        "recoverable": True,
                    },
                }

            step_ok = bool(res.get("ok", True))
            results.append({"step": idx, "op": op, **res})
            if not step_ok:
                all_ok = False
                if stop_on_error:
                    break

        serializable_vars = {
            k: (v.hex() if isinstance(v, (bytes, bytearray)) else v)
            for k, v in scenario_vars.items()
        }
        return {
            "ok": all_ok,
            "session_id": session_id,
            "steps_executed": len(results),
            "steps_total": len(steps),
            "vars": serializable_vars,
            "results": results,
        }

    def _resolve_send_payload(
        self, step: dict[str, Any], scenario_vars: dict[str, Any], *, allow_text_alias: bool = True
    ) -> tuple[str | None, str]:
        """Resolve unified data aliases (`data_expr` / `data_b64_expr` / `data` / `write_data` / `send_data` / `text`)."""
        expr = step.get("data_expr") or step.get("data_b64_expr")
        if expr is not None:
            raw = _eval_data_expr(str(expr), scenario_vars)
            return base64.b64encode(raw).decode("ascii"), "base64"
        keys = ("data", "write_data", "send_data", "text") if allow_text_alias else ("data", "write_data", "send_data")
        for key in keys:
            if key in step and step[key] is not None:
                return str(step[key]), str(step.get("encoding") or "utf-8")
        return None, str(step.get("encoding") or "utf-8")

    def _exec_scenario_step(
        self,
        session: GdbSession,
        session_id: str,
        op: str,
        step: dict[str, Any],
        scenario_vars: dict[str, Any],
        *,
        step_outputs: dict[int, bytes] | None = None,
        last_output_step: tuple[int, bytes] | None = None,
        scenario_state: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        state = scenario_state if scenario_state is not None else {"pending_pty_input": False}
        if op in (
            "run",
            "start",
            "starti",
            "continue",
            "continue_until_stdin",
            "step_in",
            "step_over",
            "stepi",
            "nexti",
            "finish",
            "nextcall",
            "nextret",
            "nextsyscall",
        ):
            state["pending_pty_input"] = False
            return session.call(
                protocol.METHOD_RUN,
                {
                    "action": op,
                    "until": step.get("until") or step.get("until_pc") or step.get("until_breakpoint"),
                    "until_stdin": bool(step.get("until_stdin", False)),
                    "count": int(step.get("count") or 1),
                    "profile": str(step.get("profile") or "minimal"),
                    "full_regs": bool(step.get("full_regs", False)),
                    "include": step.get("include"),
                    "verbose_on_wait": bool(step.get("verbose_on_wait", False)),
                },
                timeout_ms=int(step.get("timeout_ms") or 10000),
                interrupt_on_timeout=True,
                until_output=step.get("until_output"),
                until_output_regex=step.get("until_output_regex"),
                until_output_b64=step.get("until_output_b64"),
                until_idle_ms=int(step["until_idle_ms"]) if step.get("until_idle_ms") is not None else None,
                release_driver=step.get("release_driver"),
            )
        if op == "release_driver":
            spec = step.get("release_driver")
            if not isinstance(spec, dict):
                spec = {key: value for key, value in step.items() if key not in ("op", "extract")}
            return fire_driver_release(spec, driver=session.driver)
        if op == "driver_send":
            payload, encoding = self._resolve_send_payload(step, scenario_vars)
            return fire_driver_release(
                {"stdin": payload, "encoding": encoding, "append_newline": step.get("append_newline", False)},
                driver=session.driver,
            )
        if op == "restart":
            state["pending_pty_input"] = False
            return self.restart_session(
                session_id,
                start_action=str(step.get("start_action") or "run"),
                clear_breakpoints=bool(step.get("clear_breakpoints", False)),
                profile=str(step.get("profile") or "minimal"),
                timeout_ms=int(step.get("timeout_ms") or 10000),
                release_driver=step.get("release_driver"),
            )
        if op == "breakpoint":
            specs = step.get("specs")
            if specs is None and step.get("location"):
                specs = [
                    {
                        "location": step["location"],
                        "kind": step.get("kind", "breakpoint"),
                        "condition": step.get("condition"),
                        "temporary": bool(step.get("temporary", False)),
                    }
                ]
            return session.call(
                protocol.METHOD_BREAKPOINTS,
                {
                    "action": str(step.get("action") or "add"),
                    "specs": specs or [],
                    "ids": step.get("ids") or [],
                    "enabled": bool(step.get("enabled", True)),
                },
            )
        if op == "send":
            payload, enc = self._resolve_send_payload(step, scenario_vars, allow_text_alias=True)
            if payload is None:
                raise ValueError("'send' step requires 'data', 'text', 'write_data', 'send_data', or 'data_expr'")
            has_inline_wait = any(
                step.get(k) is not None
                for k in ("until_output", "until_output_regex", "until_idle_ms", "expect_text", "expect_regex", "expect_b64")
            )
            step_ac = step.get("auto_continue")
            explicit_false = step_ac is False or (
                isinstance(step_ac, str) and step_ac.strip().lower() in ("false", "0", "no")
            )
            explicit_true = step_ac is True or (
                isinstance(step_ac, str) and step_ac.strip().lower() in ("true", "1", "yes")
            )
            if not explicit_false and (explicit_true or has_inline_wait):
                state["pending_pty_input"] = False
                return self.io_interact(
                    session_id,
                    data=payload,
                    encoding=enc,
                    append_newline=bool(step.get("append_newline", False)),
                    expect_text=step.get("until_output") or step.get("expect_text"),
                    expect_regex=step.get("until_output_regex") or step.get("expect_regex"),
                    expect_b64=step.get("expect_b64"),
                    expect_timeout_ms=int(step.get("timeout_ms") or step.get("expect_timeout_ms") or 5000),
                    auto_continue=True,
                    until_idle_ms=int(step["until_idle_ms"]) if step.get("until_idle_ms") is not None else None,
                    continue_timeout_ms=int(step.get("timeout_ms") or 5000),
                )
            written = session.io.write(
                payload,
                encoding=enc,  # type: ignore[arg-type]
                append_newline=bool(step.get("append_newline", False)),
            )
            state["pending_pty_input"] = True
            return {
                "ok": True,
                "bytes_written": written,
                "inferior_state": session.inferior_state,
                "paused_reason": session.last_paused_reason,
                "needs_continue": session.inferior_state == "paused",
            }
        if op in ("expect", "expect_and_send"):
            exp_text = step.get("expect_text")
            if exp_text is None:
                exp_text = step.get("text") if step.get("text") is not None else step.get("contains")
            exp_regex = step.get("expect_regex") if step.get("expect_regex") is not None else step.get("regex")
            exp_b64 = step.get("expect_b64") if step.get("expect_b64") is not None else step.get("b64")
            if exp_text is None and exp_regex is None and exp_b64 is None:
                raise ValueError(
                    f"'{op}' step requires 'expect_text' (or 'text'/'contains'), "
                    "'expect_regex' (or 'regex'), or 'expect_b64' (or 'b64')"
                )
            payload, enc = (
                self._resolve_send_payload(step, scenario_vars, allow_text_alias=False)
                if op == "expect_and_send"
                else (None, "utf-8")
            )
            if op == "expect_and_send" and payload is None:
                raise ValueError(
                    "'expect_and_send' step requires 'data', 'write_data', 'send_data', or 'data_expr'"
                )
            step_ac = step.get("auto_continue", "auto")
            effective_ac: bool | str = step_ac
            if step_ac == "auto" and session.inferior_state == "paused":
                if state.get("pending_pty_input") or session.last_paused_reason == "waiting_stdin":
                    effective_ac = True

            # Wait for expected output first (continuing if needed); never send payload before prompt arrives!
            exp_res = self.io_interact(
                session_id,
                data=None,
                expect_text=exp_text,
                expect_regex=exp_regex,
                expect_b64=exp_b64,
                expect_timeout_ms=int(step.get("timeout_ms") or step.get("expect_timeout_ms") or 3000),
                max_bytes=int(step.get("max_bytes") or 65536),
                auto_continue=effective_ac,
            )
            if exp_res.get("auto_continued"):
                state["pending_pty_input"] = False
            if op == "expect_and_send" and exp_res.get("ok") and payload is not None:
                written = session.io.write(
                    payload,
                    encoding=enc,  # type: ignore[arg-type]
                    append_newline=bool(step.get("append_newline", False)),
                )
                exp_res["bytes_written"] = written
                state["pending_pty_input"] = True
            return exp_res
        if op == "read_io":
            delta = session.io.read_delta(
                timeout_ms=int(step.get("timeout_ms") or 100),
                max_bytes=int(step.get("max_bytes") or 8192),
            )
            return {"ok": True, **delta}
        if op == "assert_output":
            step_outputs = step_outputs or {}
            source = "pty_delta"
            raw = b""
            extra_io: dict[str, Any] = {}

            if step.get("step") is not None:
                target_idx = int(step["step"])
                raw = step_outputs.get(target_idx, b"")
                source = f"step_{target_idx}"
            else:
                step_ac = step.get("auto_continue")
                should_ac = step_ac is True or (
                    isinstance(step_ac, str) and step_ac.strip().lower() in ("true", "1", "yes")
                )
                if should_ac:
                    cont = session.call(
                        protocol.METHOD_RUN,
                        {"action": "continue", "profile": "minimal"},
                        timeout_ms=int(step.get("timeout_ms") or 3000),
                        interrupt_on_timeout=True,
                        until_output=step.get("contains"),
                        until_output_regex=step.get("regex"),
                        until_idle_ms=int(step["until_idle_ms"]) if step.get("until_idle_ms") is not None else 150,
                        release_driver=step.get("release_driver"),
                    )
                    raw = base64.b64decode(cont["stdout_b64"]) if cont.get("stdout_b64") else b""
                    source = "auto_continue"
                    extra_io = {
                        "stdout_b64": cont.get("stdout_b64", ""),
                        "stdout_text_preview": cont.get("stdout_text_preview", ""),
                    }
                else:
                    delta = session.io.read_delta(
                        timeout_ms=int(step.get("timeout_ms") or 100),
                        max_bytes=int(step.get("max_bytes") or 16384),
                    )
                    raw = base64.b64decode(delta["stdout_b64"]) if delta.get("stdout_b64") else b""
                    extra_io = delta
                    if not raw and last_output_step is not None:
                        source = f"step_{last_output_step[0]}"
                        raw = last_output_step[1]
                        extra_io = {
                            "stdout_b64": base64.b64encode(raw).decode("ascii"),
                            "stdout_len": len(raw),
                        }

            passed = True
            if step.get("contains") is not None:
                passed = str(step["contains"]).encode("utf-8") in raw
            elif step.get("regex") is not None:
                passed = bool(re.search(str(step["regex"]).encode("utf-8"), raw, re.DOTALL))
            return {"ok": passed, "assertion": "assert_output", "source": source, "passed": passed, **extra_io}
        if op == "assert_expr":
            expr = str(step.get("expression") or step.get("expr") or "").strip()
            if not expr:
                raise ValueError("'assert_expr' requires 'expression'")
            # Substitute known scalar `scenario_vars` cleanly, and support pure-Python var expressions directly
            has_gdb_syntax = bool(
                re.search(r"[\$&]|->|\b(u64|u32|i64|ptr_at|cstr|bytes_at|sym)\s*\(", expr)
            )
            if not has_gdb_syntax and scenario_vars:
                try:
                    py_env = {
                        "__builtins__": {"int": int, "len": len, "str": str, "bool": bool, "hex": hex},
                        **scenario_vars,
                    }
                    py_val = eval(expr, py_env, py_env)  # noqa: S307
                    if "equals" in step:
                        expected = step["equals"]
                        if isinstance(expected, str) and expected.startswith("0x"):
                            expected = int(expected, 16)
                        passed = py_val == expected
                    else:
                        passed = bool(py_val)
                    return {
                        "ok": passed,
                        "assertion": "assert_expr",
                        "source": "scenario_vars",
                        "passed": passed,
                        "actual": {"ok": True, "value": py_val},
                    }
                except Exception:
                    pass

            # Substitute integer scenario_vars into GDB expression (word-boundary safe)
            gdb_expr = expr
            for vname, vval in scenario_vars.items():
                if isinstance(vval, int):
                    gdb_expr = re.sub(rf"\b{re.escape(vname)}\b", hex(vval), gdb_expr)

            ev = session.call(protocol.METHOD_EVAL_BATCH, {"expressions": [gdb_expr]})
            item = (ev.get("results") or {}).get(gdb_expr) or {}
            actual = item.get("int", item.get("value"))
            if "equals" in step:
                expected = step["equals"]
                if isinstance(expected, str) and expected.startswith("0x"):
                    expected = int(expected, 16)
                passed = bool(item.get("ok")) and actual == expected
            else:
                passed = bool(item.get("ok")) and bool(actual)
            return {"ok": passed, "assertion": "assert_expr", "source": "gdb", "passed": passed, "actual": item}
        if op == "assert_mem":
            addr = step.get("address")
            expected_hex = (
                step.get("equals_hex") if step.get("equals_hex") is not None else step.get("expected_hex")
            )
            if not addr or not expected_hex:
                raise ValueError("'assert_mem' requires 'address' and 'equals_hex'")
            clean_hex = re.sub(r"\s+", "", str(expected_hex).removeprefix("0x"))
            nbytes = len(bytes.fromhex(clean_hex))
            mem = session.call(
                protocol.METHOD_INSPECT_MEMORY,
                {"mode": "hexdump", "address": addr, "size": nbytes},
            )
            actual_hex = "".join(line["hex"].replace(" ", "") for line in mem.get("lines", []))
            passed = actual_hex.lower() == clean_hex.lower()
            return {
                "ok": passed,
                "assertion": "assert_mem",
                "passed": passed,
                "expected_hex": clean_hex.lower(),
                "actual_hex": actual_hex.lower(),
            }
        if op == "inspect_context":
            return session.call(
                protocol.METHOD_INSPECT_CONTEXT,
                {
                    "full_regs": bool(step.get("full_regs", False)),
                    "disasm_lines": int(step.get("disasm_lines") or 8),
                    "bt_limit": int(step.get("bt_limit") or 12),
                    "source_lines": int(step.get("source_lines") or 3),
                    "include_stack": bool(step.get("include_stack", False)),
                    "stack_count": int(step.get("stack_count") or 8),
                    "include": step.get("include"),
                },
            )
        if op == "inspect_memory":
            return session.call(
                protocol.METHOD_INSPECT_MEMORY,
                {
                    "mode": str(step.get("mode") or "telescope"),
                    "address": step.get("address"),
                    "count": int(step.get("count") or 8),
                    "size": int(step.get("size") or 64),
                    "pattern": step.get("pattern"),
                    "pattern_type": str(step.get("pattern_type") or "string"),
                    "perms": step.get("perms"),
                    "mapping": step.get("mapping"),
                    "limit": int(step.get("limit") or 50),
                },
            )
        if op == "inspect_layout":
            return session.call(
                protocol.METHOD_INSPECT_LAYOUT,
                {
                    "view": str(step.get("view") or "bases"),
                    "filter": step.get("filter"),
                    "perms": step.get("perms"),
                    "addresses": step.get("addresses") or [],
                    "limit": int(step.get("limit") or 60),
                },
            )
        if op == "inspect_heap":
            return session.call(
                protocol.METHOD_INSPECT_HEAP,
                {
                    "view": str(step.get("view") or "summary"),
                    "address": step.get("address"),
                    "bin_types": step.get("bin_types"),
                    "limit": int(step.get("limit") or 32),
                    "offset": int(step.get("offset") or 0),
                    "main_arena_addr": step.get("main_arena_addr"),
                    "symbol_files": step.get("symbol_files"),
                    "heap_start": step.get("heap_start"),
                    "heap_end": step.get("heap_end"),
                    "save_snapshot": step.get("save_snapshot"),
                    "diff_from": step.get("diff_from"),
                    "table_count": int(step.get("table_count") or 16),
                    "stride": step.get("stride"),
                    "field_offset": int(step.get("field_offset") or 0),
                },
            )
        if op == "heap_trace":
            return session.call(
                protocol.METHOD_HEAP_TRACE,
                {
                    "max_events": int(step.get("max_events") or 50),
                    "start_action": str(step.get("start_action") or "continue"),
                    "ops": step.get("ops") or ["malloc", "calloc", "realloc", "free"],
                    "skip_loader": bool(step.get("skip_loader", True)),
                    "caller_filter": step.get("caller_filter"),
                },
                timeout_ms=int(step.get("timeout_ms") or 10000),
                interrupt_on_timeout=True,
                release_driver=step.get("release_driver"),
            )
        if op == "eval_batch":
            return session.call(
                protocol.METHOD_EVAL_BATCH,
                {
                    "expressions": step.get("expressions") or [],
                    "frame": int(step.get("frame") or 0),
                    "max_depth": int(step.get("max_depth") or 2),
                    "max_elements": int(step.get("max_elements") or 16),
                },
            )
        if op == "exec_raw":
            return session.call(
                protocol.METHOD_EXEC_RAW,
                {"command": step.get("command"), "python_code": step.get("python_code")},
            )
        raise ValueError(f"Unsupported scenario op: {op!r}")

    def get_session(self, session_id: str) -> GdbSession:
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise KeyError(f"Unknown debug session_id: {session_id!r}")
        return session

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._sessions.values())
        return [
            {
                "session_id": s.session_id,
                "gdbinit_mode": s.gdbinit_mode,
                "pwndbg_loaded": s.pwndbg_loaded,
                "inferior_pid": s.inferior_pid,
                "inferior_state": s.inferior_state,
                "healthy": s.is_healthy,
                "created_at": s.created_at,
            }
            for s in items
        ]

    @staticmethod
    def _snapshot_prebuild(status: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": status["status"],
            "session_id": status["session_id"],
            "depth": status["depth"],
            "targets": list(status["targets"]),
            "completed": [dict(item) for item in status["completed"]],
            "errors": [dict(item) for item in status["errors"]],
            "started_at": status["started_at"],
            "finished_at": status["finished_at"],
        }

    def schedule_gadget_prebuild(
        self,
        session_id: str,
        *,
        depth: int = 6,
        modules: tuple[str, ...] | list[str] = ("libc", "pie", "ld"),
    ) -> dict[str, Any]:
        """Build/cache gadget indexes for loaded session modules in a background thread."""
        session = self.get_session(session_id)
        if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 10:
            raise ValueError("prebuild depth must be an integer between 1 and 10")
        targets = [str(m).strip() for m in modules if str(m).strip()]
        if not targets:
            raise ValueError("prebuild modules list must not be empty")
        status: dict[str, Any] = {
            "status": "scheduled",
            "session_id": session_id,
            "depth": depth,
            "targets": targets,
            "completed": [],
            "errors": [],
            "started_at": time.time(),
            "finished_at": None,
        }
        with self._prebuild_lock:
            self._gadget_prebuild[session_id] = status
        thread = threading.Thread(
            target=self._run_gadget_prebuild,
            args=(session, status),
            name=f"gadget-prebuild-{session_id}",
            daemon=True,
        )
        with self._prebuild_lock:
            status["status"] = "running"
        thread.start()
        return self._snapshot_prebuild(status)

    def _run_gadget_prebuild(self, session: GdbSession, status: dict[str, Any]) -> None:
        from agentic_pwndbg.server.gadgets import cache as gadget_cache
        from agentic_pwndbg.server.gadgets import resolver as gadget_resolver
        from agentic_pwndbg.server.gadgets import scanner as gadget_scanner

        depth = int(status["depth"])
        try:
            for token in status["targets"]:
                if session.closed:
                    raise RuntimeError("session closed before prebuild finished")
                try:
                    warnings: list[str] = []
                    info = gadget_resolver.resolve_module(
                        session=session,
                        module=token,
                        path=None,
                        warnings=warnings,
                    )
                    gadgets, meta = gadget_cache.load_or_build(
                        info.elf,
                        depth=depth,
                        policy=gadget_scanner.DEFAULT_POLICY,
                    )
                    entry = {
                        "module": token,
                        "resolved_module": info.name,
                        "path": info.path,
                        "gadget_count": len(gadgets),
                        "cache_hit": bool(meta.get("hit")),
                        "build_depth": meta.get("build_depth"),
                    }
                    with self._prebuild_lock:
                        status["completed"].append(entry)
                except Exception as exc:
                    with self._prebuild_lock:
                        status["errors"].append({"module": token, "message": str(exc)})
            with self._prebuild_lock:
                if status["completed"] and not status["errors"]:
                    status["status"] = "completed"
                elif status["completed"]:
                    status["status"] = "completed_with_errors"
                else:
                    status["status"] = "failed"
                status["finished_at"] = time.time()
        except Exception as exc:
            with self._prebuild_lock:
                status["errors"].append({"module": "*", "message": str(exc)})
                status["status"] = "failed"
                status["finished_at"] = time.time()

    def gadget_prebuild_status(self, session_id: str) -> dict[str, Any]:
        with self._prebuild_lock:
            status = self._gadget_prebuild.get(session_id)
            if status is None:
                return {"status": "idle", "session_id": session_id}
            return self._snapshot_prebuild(status)

    def close_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            session = self._sessions.pop(session_id, None)
        with self._prebuild_lock:
            self._gadget_prebuild.pop(session_id, None)
        if session is None:
            return {
                "ok": False,
                "error": {
                    "code": protocol.ERR_INVALID_REQUEST,
                    "stage": "debug_stop",
                    "message": f"Unknown debug session_id: {session_id!r}",
                    "recoverable": False,
                },
            }
        session.close()
        return {"ok": True, "session_id": session_id, "closed": True}

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        with self._prebuild_lock:
            self._gadget_prebuild.clear()
        for s in sessions:
            try:
                s.close()
            except Exception:
                pass
