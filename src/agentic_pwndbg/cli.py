"""Lightweight CLI entrypoint for `apwn` / `agentic-pwndbg` backed by an on-demand daemon."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agentic_pwndbg import __version__, protocol
from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.daemon import DaemonClient, DebuggerDaemon, resolve_socket_path
from agentic_pwndbg.server.gadgets import find_gadgets as find_gadgets_service
from agentic_pwndbg.server.manager import SessionManager
from agentic_pwndbg.server.session import discover_pwndbg_gdbinit

_SKILL_NAME = "agentic-pwndbg"
_SKILL_TARGET_DIRS: dict[str, tuple[str, ...]] = {
    "claude": (".claude", "skills"),
    "codex": (".codex", "skills"),
    "antigravity": (".gemini", "antigravity", "skills"),
}


def find_bundled_skill_dir() -> Path | None:
    """Locate the bundled `skills/agentic-pwndbg` directory (wheel or editable checkout)."""
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_bundled_skill" / _SKILL_NAME,
        pkg_dir.parents[1] / "skills" / _SKILL_NAME,
    ]
    for candidate in candidates:
        if (candidate / "SKILL.md").is_file():
            return candidate
    return None


def _install_skill(
    *,
    targets: list[str] | None,
    dest: str | None,
    caller_cwd: str,
    force: bool = False,
) -> dict[str, Any]:
    src = find_bundled_skill_dir()
    if src is None:
        raise FileNotFoundError(
            "Bundled skill directory not found in package or repository checkout."
        )
    src_resolved = src.resolve()

    plan: list[tuple[str, Path]] = []
    seen_paths: set[Path] = set()

    if targets:
        expanded_targets: list[str] = []
        for t in targets:
            if t == "all":
                expanded_targets.extend(("claude", "codex", "antigravity"))
            else:
                expanded_targets.append(t)
        home = Path.home()
        for t in expanded_targets:
            rel_parts = _SKILL_TARGET_DIRS[t]
            dst = home.joinpath(*rel_parts, _SKILL_NAME)
            key = Path(os.path.abspath(dst))
            if key not in seen_paths:
                seen_paths.add(key)
                plan.append((t, dst))

    if dest:
        abs_dest = Path(_abs_path(dest, caller_cwd) or dest)
        dst = abs_dest / _SKILL_NAME
        key = Path(os.path.abspath(dst))
        if key not in seen_paths:
            seen_paths.add(key)
            plan.append(("custom", dst))

    if not plan:
        raise ValueError(
            "Specify at least one --target {claude,codex,antigravity,all} or --dest DIR."
        )

    # Validate all destinations before modifying disk so failures stay atomic.
    for _label, dst in plan:
        dst_abs = Path(os.path.abspath(dst))
        dst_real = dst.resolve() if not dst.is_symlink() else dst_abs
        if (
            dst_abs == src_resolved
            or dst_real == src_resolved
            or dst_abs in src_resolved.parents
            or dst_real in src_resolved.parents
            or src_resolved in dst_abs.parents
            or src_resolved in dst_real.parents
        ):
            raise ValueError(f"Refusing to install bundled skill over/inside its own source: {dst}")
        if dst.exists() or dst.is_symlink():
            if not force:
                raise ValueError(
                    f"Destination already exists: {dst} (pass --force to overwrite)"
                )

    files = sorted(
        str(p.relative_to(src)).replace(os.sep, "/") for p in src.rglob("*") if p.is_file()
    )
    installed: list[dict[str, str]] = []
    for label, dst in plan:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not force:
            # Never delete an existing path when --force is False; let copytree reject races.
            shutil.copytree(src, dst)
        else:
            staging_root = Path(
                tempfile.mkdtemp(dir=str(dst.parent), prefix=f".{_SKILL_NAME}.staging-")
            )
            staged_new = staging_root / _SKILL_NAME
            backup_old = staging_root / "previous"
            moved_old = False
            try:
                shutil.copytree(src, staged_new)
                if dst.is_symlink() or dst.is_file():
                    dst.unlink()
                elif dst.is_dir():
                    os.replace(dst, backup_old)
                    moved_old = True
                try:
                    os.replace(staged_new, dst)
                except BaseException:
                    if moved_old and not dst.exists() and backup_old.exists():
                        os.replace(backup_old, dst)
                    raise
            finally:
                shutil.rmtree(staging_root, ignore_errors=True)
        installed.append({"target": label, "path": str(dst)})

    return {
        "ok": True,
        "version": __version__,
        "source": str(src),
        "installed": installed,
        "files": files,
    }


def _check_env(gdb_binary: str, pwndbg_path: str | None) -> dict[str, object]:
    gdb_resolved = shutil.which(gdb_binary)
    gdb_version = None
    if gdb_resolved:
        try:
            out = subprocess.check_output([gdb_resolved, "--version"], text=True, timeout=5)
            gdb_version = out.splitlines()[0].strip() if out else None
        except Exception as exc:
            gdb_version = f"error: {exc}"
    pwn_init = discover_pwndbg_gdbinit(pwndbg_path)
    bridge_entry = Path(__file__).resolve().parent / "bridge" / "entry.py"
    skill_dir = find_bundled_skill_dir()
    return {
        "ok": bool(gdb_resolved and bridge_entry.is_file()),
        "version": __version__,
        "python": sys.version.split()[0],
        "gdb_path": gdb_resolved,
        "gdb_version": gdb_version,
        "pwndbg_gdbinit": str(pwn_init) if pwn_init else None,
        "bridge_entry": str(bridge_entry),
        "bridge_exists": bridge_entry.is_file(),
        "skill_source": str(skill_dir) if skill_dir else None,
        "skill_exists": skill_dir is not None,
    }


def _parse_kv_pairs(items: list[str] | None) -> dict[str, str] | None:
    if not items:
        return None
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Expected KEY=VALUE, got {item!r}")
        k, v = item.split("=", 1)
        out[k] = v
    return out


def _parse_csv_list(items: list[str] | None) -> list[str] | None:
    if not items:
        return None
    out: list[str] = []
    for item in items:
        for part in item.split(","):
            tok = part.strip()
            if tok:
                out.append(tok)
    return out or None


def _parse_bp_spec(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("JSON breakpoint spec must be an object")
        return parsed
    for prefix in ("watch:", "rwatch:", "awatch:", "catch:"):
        if text.startswith(prefix):
            return {"kind": prefix[:-1], "location": text[len(prefix) :].strip()}
    return {"location": text}


def _abs_path(path: str | None, caller_cwd: str) -> str | None:
    if path is None:
        return None
    expanded = os.path.expanduser(path)
    if os.path.isabs(expanded):
        return expanded
    return os.path.abspath(os.path.join(caller_cwd, expanded))


def _abs_binary_path(binary: str | None, caller_cwd: str) -> str | None:
    """Resolve relative binary paths from caller_cwd while preserving bare PATH command names."""
    if binary is None:
        return None
    expanded = os.path.expanduser(binary)
    if os.path.isabs(expanded):
        return expanded
    candidate = os.path.abspath(os.path.join(caller_cwd, expanded))
    if "/" in expanded or os.path.exists(candidate):
        return candidate
    return binary


def _abs_library_path(lib_path: str | None, caller_cwd: str) -> str | None:
    if not lib_path:
        return lib_path
    parts = [_abs_path(p, caller_cwd) or "" for p in lib_path.split(":") if p]
    return ":".join(parts) if parts else lib_path


def _parse_release_driver(args: argparse.Namespace, *, caller_cwd: str) -> dict[str, Any] | None:
    spec: dict[str, Any] = {}
    raw_json = getattr(args, "release_driver", None)
    if raw_json:
        loaded = json.loads(raw_json)
        if not isinstance(loaded, dict):
            raise ValueError("--release-driver must be a JSON object")
        spec.update(loaded)
    if getattr(args, "release_stdin", None) is not None:
        spec["stdin"] = args.release_stdin
    if getattr(args, "release_signal_pid", None) is not None:
        val = str(args.release_signal_pid)
        spec["signal_pid"] = int(val) if val.isascii() and val.isdecimal() else val
    if getattr(args, "release_signal", None) is not None:
        val = str(args.release_signal)
        spec["signal"] = int(val) if val.isascii() and val.isdecimal() else val
    if getattr(args, "release_touch", None) is not None:
        spec["touch_file"] = args.release_touch
    if getattr(args, "release_write_file", None) is not None:
        spec["write_file"] = args.release_write_file
    if getattr(args, "release_content", None) is not None:
        spec["content"] = args.release_content
    if getattr(args, "release_fifo", None) is not None:
        spec["fifo_path"] = args.release_fifo
    if getattr(args, "release_delay_ms", None) is not None:
        spec["delay_ms"] = int(args.release_delay_ms)
    for key in ("touch_file", "write_file", "fifo_path"):
        if isinstance(spec.get(key), str) and spec[key]:
            spec[key] = _abs_path(spec[key], caller_cwd)
    return spec or None


def _add_session_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-s",
        "--session",
        dest="session_id",
        default=None,
        help="Target session ID (defaults to active session).",
    )


def _add_release_args(parser: argparse.ArgumentParser, *, full: bool = False) -> None:
    parser.add_argument(
        "--release-driver",
        default=None,
        help="JSON object specifying release_driver trigger after GDB resumes.",
    )
    parser.add_argument(
        "--release-stdin",
        default=None,
        help="Shorthand for release_driver={'stdin': TEXT}.",
    )
    if full:
        parser.add_argument("--release-signal-pid", default=None, help="PID or 'driver'.")
        parser.add_argument("--release-signal", default=None, help="Signal name or number.")
        parser.add_argument("--release-touch", default=None, help="File path to touch on resume.")
        parser.add_argument("--release-write-file", default=None, help="File path to write on resume.")
        parser.add_argument("--release-content", default=None, help="Content for --release-write-file.")
        parser.add_argument("--release-fifo", default=None, help="FIFO path to write on resume.")
        parser.add_argument("--release-delay-ms", type=int, default=None, help="Delay ms after resume.")


def _make_common_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--pretty", action="store_true", default=argparse.SUPPRESS, help="Pretty-print JSON output.")
    common.add_argument("--runtime-dir", default=argparse.SUPPRESS, help="Override daemon runtime directory.")
    common.add_argument("--socket", default=argparse.SUPPRESS, help="Override daemon Unix socket path.")
    common.add_argument("--gdb", default=argparse.SUPPRESS, help="Path or name of GDB binary (default: gdb).")
    common.add_argument("--pwndbg-path", default=argparse.SUPPRESS, help="Explicit pwndbg path or gdbinit.py.")
    common.add_argument(
        "--idle-timeout",
        type=float,
        default=argparse.SUPPRESS,
        help="Daemon idle auto-exit timeout in seconds when 0 sessions are active (0 disables).",
    )
    return common


def build_parser() -> argparse.ArgumentParser:
    common = _make_common_parser()
    parser = argparse.ArgumentParser(
        prog="apwn",
        description="Agent-first GDB & pwndbg CLI backed by an on-demand local daemon.",
    )
    parser.add_argument("--version", action="version", version=f"agentic-pwndbg {__version__}")
    parser.add_argument(
        "--check-env",
        action="store_true",
        help="Inspect local GDB, pwndbg, and bridge installation and exit.",
    )
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    parser.add_argument("--runtime-dir", default=None, help="Override daemon runtime directory.")
    parser.add_argument("--socket", default=None, help="Override daemon Unix socket path.")
    parser.add_argument("--gdb", default=None, help="Path or name of GDB binary (default: gdb).")
    parser.add_argument("--pwndbg-path", default=None, help="Explicit pwndbg path or gdbinit.py.")
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=None,
        help="Daemon idle auto-exit timeout in seconds when 0 sessions are active (0 disables).",
    )

    sub = parser.add_subparsers(dest="command")

    # check-env
    sub.add_parser("check-env", parents=[common], help="Inspect local GDB, pwndbg, and bridge installation.")

    # install-skill
    p_skill = sub.add_parser(
        "install-skill",
        parents=[common],
        help="Copy the bundled agent workflow skill into an agent's skills directory.",
    )
    p_skill.add_argument(
        "--target",
        dest="targets",
        action="append",
        choices=("claude", "codex", "antigravity", "all"),
        default=None,
        help="Agent target (repeatable: claude, codex, antigravity, or all).",
    )
    p_skill.add_argument(
        "--dest",
        default=None,
        help="Custom skills root directory (installs <dest>/agentic-pwndbg).",
    )
    p_skill.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing installed skill directory.",
    )

    # daemon
    p_daemon = sub.add_parser("daemon", parents=[common], help="Inspect, stop, or run the local background daemon.")
    p_daemon.add_argument("daemon_action", choices=("status", "stop", "serve"))

    # sessions
    sub.add_parser("sessions", parents=[common], help="List active debug sessions and current default session.")

    # start
    p_start = sub.add_parser("start", parents=[common], help="Launch, attach, or open a core/remote/rr session.")
    p_start.add_argument("binary", nargs="?", default=None, help="Binary path to launch.")
    p_start.add_argument(
        "--mode",
        choices=("launch", "attach", "core", "remote", "rr_replay"),
        default=None,
        help="Session mode (defaults to 'attach' if --pid/--pid-file/--process-name/--driver is set, else 'launch').",
    )
    p_start.add_argument("--target-binary", default=None)
    p_start.add_argument("--ld", dest="ld_path", default=None, help="Dynamic loader path.")
    p_start.add_argument("--library-path", default=None)
    p_start.add_argument("--libc", dest="libc_path", default=None, help="Custom libc path (auto-stages libc.so.6).")
    p_start.add_argument("--symbol-file", dest="symbol_files", action="append", default=None)
    p_start.add_argument("--env", action="append", default=None, help="Inferior env KEY=VALUE (repeatable).")
    p_start.add_argument("--cwd", default=None)
    p_start.add_argument("--pid", type=int, default=None)
    p_start.add_argument("--pid-file", default=None)
    p_start.add_argument("--process-name", default=None)
    p_start.add_argument("--attach-timeout-ms", type=int, default=5000)
    p_start.add_argument("--driver", action="append", default=None, help="Managed driver argv token (repeatable).")
    p_start.add_argument("--driver-json", default=None, help="Managed driver argv as JSON array.")
    p_start.add_argument("--driver-cwd", default=None)
    p_start.add_argument("--driver-env", action="append", default=None, help="Driver env KEY=VALUE (repeatable).")
    p_start.add_argument("--driver-ready-regex", default=None)
    p_start.add_argument("--driver-timeout-ms", type=int, default=10000)
    p_start.add_argument("--bp", action="append", default=None, help="Startup breakpoint (location, watch:loc, or JSON).")
    p_start.add_argument("--core", default=None)
    p_start.add_argument("--remote", default=None)
    p_start.add_argument(
        "--gdbinit-mode",
        choices=("pwndbg_only", "user_default", "plain_gdb"),
        default="pwndbg_only",
    )
    p_start.add_argument("--follow-fork", choices=("parent", "child"), default="parent")
    p_start.add_argument("--detach-on-fork", action=argparse.BooleanOptionalAction, default=None)
    p_start.add_argument("--ignore-signal", dest="ignore_signals", action="append", default=None)
    p_start.add_argument("--main-arena", dest="main_arena_addr", default=None)
    p_start.add_argument(
        "--auto-run",
        choices=("false", "until_stdin", "run", "start", "starti"),
        default="false",
    )
    p_start.add_argument("--until-stdin", action="store_true", help="Shorthand for --auto-run until_stdin.")
    p_start.add_argument("--auto-run-timeout-ms", type=int, default=10000)
    p_start.add_argument("--pty-raw", action=argparse.BooleanOptionalAction, default=True)
    p_start.add_argument("--prebuild-gadgets", action="store_true")
    p_start.add_argument(
        "inferior_args",
        nargs="*",
        help="Target arguments (pass after '--', e.g. 'apwn start ./bin --until-stdin -- arg1').",
    )

    # stop
    p_stop = sub.add_parser("stop", parents=[common], help="Close active/specified session (or --all).")
    _add_session_arg(p_stop)
    p_stop.add_argument("--all", action="store_true", help="Close all active sessions.")

    # restart
    p_restart = sub.add_parser("restart", parents=[common], help="Restart the target in place.")
    _add_session_arg(p_restart)
    p_restart.add_argument(
        "--start-action",
        choices=("run", "start", "starti", "until_stdin", "none"),
        default="run",
    )
    p_restart.add_argument("--clear-breakpoints", action="store_true")
    p_restart.add_argument(
        "--profile", choices=("minimal", "standard", "pwn", "source"), default="standard"
    )
    p_restart.add_argument("--timeout-ms", type=int, default=10000)
    p_restart.add_argument("--until-stdin", action=argparse.BooleanOptionalAction, default=None)
    _add_release_args(p_restart, full=False)

    # run
    p_run = sub.add_parser("run", parents=[common], help="Run, continue, step, or reverse-step the inferior.")
    _add_session_arg(p_run)
    p_run.add_argument(
        "action",
        nargs="?",
        default="continue",
        choices=(
            "run",
            "restart",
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
            "reverse_continue",
            "reverse_step",
        ),
    )
    p_run.add_argument("--until", default=None)
    p_run.add_argument("--until-pc", default=None)
    p_run.add_argument("--until-stdin", action="store_true")
    p_run.add_argument("--until-output", default=None)
    p_run.add_argument("--until-output-regex", default=None)
    p_run.add_argument("--until-idle-ms", type=int, default=None)
    _add_release_args(p_run, full=True)
    p_run.add_argument("--count", type=int, default=1)
    p_run.add_argument("--timeout-ms", type=int, default=10000)
    p_run.add_argument(
        "--profile", choices=("minimal", "standard", "pwn", "source"), default="standard"
    )
    p_run.add_argument("--full-regs", action="store_true")
    p_run.add_argument("--include", action="append", default=None)
    p_run.add_argument("--verbose-on-wait", action="store_true")

    # io
    p_io = sub.add_parser("io", parents=[common], help="Read or write binary-safe PTY I/O with optional expect.")
    _add_session_arg(p_io)
    p_io.add_argument("--data", default=None)
    p_io.add_argument("--hex", dest="hex_data", default=None, help="Hex bytes to send (sets encoding=hex).")
    p_io.add_argument("--b64", dest="b64_data", default=None, help="Base64 bytes to send (sets encoding=base64).")
    p_io.add_argument("--encoding", choices=("utf-8", "hex", "base64"), default=None)
    p_io.add_argument("-n", "--newline", dest="append_newline", action="store_true")
    p_io.add_argument("--expect", dest="expect_text", default=None)
    p_io.add_argument("--expect-regex", default=None)
    p_io.add_argument("--expect-b64", default=None)
    p_io.add_argument("--expect-timeout-ms", type=int, default=3000)
    p_io.add_argument("--read-timeout-ms", type=int, default=100)
    p_io.add_argument("--max-bytes", type=int, default=8192)
    p_io.add_argument("--auto-continue", choices=("auto", "true", "false"), default="auto")
    p_io.add_argument("--until-idle-ms", type=int, default=None)
    p_io.add_argument("--continue-timeout-ms", type=int, default=5000)
    p_io_raw = p_io.add_mutually_exclusive_group()
    p_io_raw.add_argument("--raw", dest="raw_mode", action="store_true", default=None)
    p_io_raw.add_argument("--cooked", dest="raw_mode", action="store_false")

    # bp
    p_bp = sub.add_parser("bp", aliases=("breakpoints",), parents=[common], help="Manage breakpoints, watchpoints, and catchpoints.")
    _add_session_arg(p_bp)
    p_bp.add_argument("action", nargs="?", default="list", choices=("list", "add", "remove", "toggle"))
    p_bp.add_argument("locations", nargs="*", help="Breakpoint locations (for add) or IDs (for remove/toggle).")
    p_bp.add_argument(
        "--kind", choices=("breakpoint", "watch", "rwatch", "awatch", "catch"), default="breakpoint"
    )
    p_bp.add_argument("--condition", default=None)
    p_bp.add_argument("--temporary", action="store_true")
    p_bp.add_argument("--id", dest="ids", action="append", type=int, default=None)
    p_bp.add_argument("--disable", action="store_true", help="Disable breakpoints when action=toggle.")
    p_bp.add_argument("--specs-json", default=None, help="Raw JSON list of breakpoint specs.")

    # ctx
    p_ctx = sub.add_parser("ctx", aliases=("context",), parents=[common], help="Read registers, disasm, source, backtrace, and stack.")
    _add_session_arg(p_ctx)
    p_ctx.add_argument("--full-regs", action="store_true")
    p_ctx.add_argument("--disasm-lines", type=int, default=8)
    p_ctx.add_argument("--bt-limit", type=int, default=12)
    p_ctx.add_argument("--source-lines", type=int, default=3)
    p_ctx.add_argument("--stack", dest="include_stack", action="store_true")
    p_ctx.add_argument("--stack-count", type=int, default=8)
    p_ctx.add_argument("--include", action="append", default=None)

    # mem
    p_mem = sub.add_parser("mem", aliases=("memory",), parents=[common], help="Read, disassemble, or search memory.")
    _add_session_arg(p_mem)
    p_mem.add_argument(
        "mode", nargs="?", default="telescope", choices=("telescope", "hexdump", "raw", "disasm", "search")
    )
    p_mem.add_argument("pos_address", nargs="?", default=None, help="Address or module!symbol+-offset.")
    p_mem.add_argument("pos_amount", nargs="?", type=int, default=None, help="Size (raw/hexdump) or count (telescope/disasm).")
    p_mem.add_argument("--address", default=None)
    p_mem.add_argument("--count", type=int, default=None)
    p_mem.add_argument("--size", type=int, default=None)
    p_mem.add_argument("--pattern", default=None)
    p_mem.add_argument("--pattern-type", choices=("string", "hex", "int"), default="string")
    p_mem.add_argument("--perms", default=None)
    p_mem.add_argument("--mapping", default=None)
    p_mem.add_argument("--limit", type=int, default=50)

    # layout
    p_layout = sub.add_parser("layout", parents=[common], help="Inspect mappings, bases, address metadata, GOT/PLT, and libc.")
    _add_session_arg(p_layout)
    p_layout.add_argument(
        "view", nargs="?", default="bases", choices=("vmmap", "bases", "addr_info", "got_plt", "libc")
    )
    p_layout.add_argument("addresses", nargs="*", help="Addresses for addr_info view.")
    p_layout.add_argument("--filter", default=None)
    p_layout.add_argument("--perms", default=None)
    p_layout.add_argument("--limit", type=int, default=60)

    # heap
    p_heap = sub.add_parser("heap", parents=[common], help="Inspect glibc arenas, tcache, bins, chunks, pointers, and diffs.")
    _add_session_arg(p_heap)
    p_heap.add_argument(
        "view",
        nargs="?",
        default="summary",
        choices=("summary", "tcache", "bins", "chunks", "chunk_at", "diff", "pointers"),
    )
    p_heap.add_argument("pos_address", nargs="?", default=None)
    p_heap.add_argument("--address", default=None)
    p_heap.add_argument("--bin-types", action="append", default=None)
    p_heap.add_argument("--limit", type=int, default=32)
    p_heap.add_argument("--offset", type=int, default=0)
    p_heap.add_argument("--main-arena", dest="main_arena_addr", default=None)
    p_heap.add_argument("--symbol-file", dest="symbol_files", action="append", default=None)
    p_heap.add_argument("--heap-start", default=None)
    p_heap.add_argument("--heap-end", default=None)
    p_heap.add_argument("--save-snapshot", nargs="?", const="", default=None)
    p_heap.add_argument("--diff-from", default=None)
    p_heap.add_argument("--include-empty", action="store_true")
    p_heap.add_argument("--table-count", type=int, default=16)
    p_heap.add_argument("--stride", type=int, default=None)
    p_heap.add_argument("--field-offset", type=int, default=0)

    # eval
    p_eval = sub.add_parser("eval", parents=[common], help="Evaluate GDB expressions and memory helpers in batch.")
    _add_session_arg(p_eval)
    p_eval.add_argument("expressions", nargs="+")
    p_eval.add_argument("--frame", type=int, default=0)
    p_eval.add_argument("--max-depth", type=int, default=2)
    p_eval.add_argument("--max-elements", type=int, default=16)
    p_eval.add_argument("--no-auto-cast", action="store_true")

    # trace
    p_trace = sub.add_parser("trace", parents=[common], help="Collect expressions and registers across breakpoint hits.")
    _add_session_arg(p_trace)
    p_trace.add_argument("locations", nargs="+")
    p_trace.add_argument("--collect", action="append", default=None)
    p_trace.add_argument("--max-hits", type=int, default=20)
    p_trace.add_argument("--timeout-ms", type=int, default=10000)
    p_trace.add_argument("--start-action", choices=("continue", "run"), default="continue")
    _add_release_args(p_trace, full=False)

    # heap-trace
    p_ht = sub.add_parser("heap-trace", parents=[common], help="Trace malloc/calloc/realloc/free events.")
    _add_session_arg(p_ht)
    p_ht.add_argument("--max-events", type=int, default=50)
    p_ht.add_argument("--timeout-ms", type=int, default=10000)
    p_ht.add_argument("--start-action", choices=("continue", "run"), default="continue")
    p_ht.add_argument("--ops", action="append", default=None)
    p_ht.add_argument("--no-skip-loader", action="store_true")
    p_ht.add_argument("--caller-filter", default=None)
    p_ht.add_argument("--until-output", default=None)
    p_ht.add_argument("--until-idle-ms", type=int, default=None)
    _add_release_args(p_ht, full=False)

    # checkpoint
    p_cp = sub.add_parser("checkpoint", parents=[common], help="Manage GDB checkpoints for single-threaded rewind.")
    _add_session_arg(p_cp)
    p_cp.add_argument("action", nargs="?", default="list", choices=("list", "save", "restore", "delete"))
    p_cp.add_argument("checkpoint_id", nargs="?", type=int, default=None)

    # scenario
    p_scen = sub.add_parser("scenario", parents=[common], help="Run ordered debugger steps from JSON or file.")
    _add_session_arg(p_scen)
    p_scen.add_argument("--steps-json", default=None, help="JSON array of scenario step objects.")
    p_scen.add_argument("--file", dest="steps_file", default=None, help="Path to JSON file ('-' for stdin).")
    p_scen.add_argument("--continue-on-error", action="store_true")
    p_scen.add_argument("--vars-json", default=None, help="Initial scenario_vars JSON object.")

    # raw
    p_raw = sub.add_parser("raw", parents=[common], help="Run a raw GDB/pwndbg command or GDB Python snippet.")
    _add_session_arg(p_raw)
    p_raw.add_argument("gdb_command", nargs="*", help="GDB/pwndbg command tokens.")
    p_raw.add_argument("--python", dest="python_code", default=None)
    p_raw.add_argument("--max-chars", type=int, default=4096)

    # libcs
    p_libcs = sub.add_parser("libcs", parents=[common], help="List local libc and loader pairs.")
    p_libcs.add_argument("--extra-dir", dest="extra_dirs", action="append", default=None)

    # gadgets
    p_gad = sub.add_parser("gadgets", parents=[common], help="Query ELF instruction sequences (static or live session).")
    _add_session_arg(p_gad)
    p_gad.add_argument("--prebuild-status", action="store_true", help="Check background gadget prebuild status.")
    p_gad.add_argument("--module", default=None)
    p_gad.add_argument("--path", default=None)
    p_gad.add_argument(
        "--preset",
        choices=(
            "pop_rdi",
            "pop_rsi",
            "pop_rdx",
            "pop_rax",
            "pop_rcx",
            "pop_rbp",
            "leave_ret",
            "syscall",
            "pivot",
            "write_mem",
            "ret2csu",
        ),
        default=None,
    )
    p_gad.add_argument("--asm", default=None)
    p_gad.add_argument("--regex", default=None)
    p_gad.add_argument("--depth", type=int, default=6)
    p_gad.add_argument(
        "--terminator", choices=("ret", "retf", "syscall", "jmp", "call", "any"), default="ret"
    )
    p_gad.add_argument("--constraints-json", default=None)
    p_gad.add_argument("--no-unique", action="store_true")
    p_gad.add_argument("--limit", type=int, default=10)
    p_gad.add_argument("--offset", type=int, default=0)
    p_gad.add_argument("--detailed", action="store_true")
    p_gad.add_argument("--no-verify", action="store_true")
    p_gad.add_argument("--semantic-timeout-ms", type=int, default=250)

    return parser


def _print_json(data: dict[str, Any], *, pretty: bool) -> None:
    if pretty:
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        print(json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str))


def _make_client(args: argparse.Namespace) -> DaemonClient:
    return DaemonClient(
        runtime_dir=args.runtime_dir,
        socket_path=args.socket,
        gdb_binary=args.gdb or "gdb",
        idle_timeout_s=args.idle_timeout,
    )


def _dispatch_cli(args: argparse.Namespace) -> dict[str, Any]:
    cmd = args.command
    caller_cwd = os.getcwd()
    gdb_effective = args.gdb or "gdb"

    if args.check_env or cmd == "check-env":
        return _check_env(gdb_effective, _abs_path(args.pwndbg_path, caller_cwd))

    if cmd == "install-skill":
        return _install_skill(
            targets=args.targets,
            dest=args.dest,
            caller_cwd=caller_cwd,
            force=bool(args.force),
        )

    if cmd == "libcs":
        extra_dirs = (
            [_abs_path(d, caller_cwd) or d for d in args.extra_dirs] if args.extra_dirs else None
        )
        return {"ok": True, "libcs": elf_inspect.list_available_libcs(extra_dirs=extra_dirs)}

    if cmd == "daemon":
        if args.daemon_action == "serve":
            sock = resolve_socket_path(runtime_dir=args.runtime_dir, socket_path=args.socket)
            daemon = DebuggerDaemon(
                socket_path=sock,
                gdb_binary=gdb_effective,
                idle_timeout_s=args.idle_timeout,
                managed_dir=(args.socket is None),
            )
            daemon.serve_forever()
            return {"ok": True, "stopped": True}
        client = _make_client(args)
        if args.daemon_action == "status":
            res = client.call("daemon_status", {}, auto_start=False, timeout_s=5.0)
            if not res.get("ok") and res.get("running") is False:
                return {"ok": True, "running": False, "socket_path": str(client.socket_path)}
            return res
        if args.daemon_action == "stop":
            res = client.call("daemon_shutdown", {}, auto_start=False, timeout_s=10.0)
            if not res.get("ok") and res.get("running") is False:
                return {"ok": True, "running": False, "already_stopped": True}
            return res

    if cmd == "sessions":
        client = _make_client(args)
        res = client.call("sessions", {}, auto_start=False, timeout_s=5.0)
        if not res.get("ok") and res.get("running") is False:
            return {"ok": True, "daemon_running": False, "current_session_id": None, "sessions": []}
        return res

    if cmd == "gadgets":
        if args.prebuild_status:
            return _make_client(args).call("gadget_prebuild_status", {"session_id": args.session_id})
        constraints = json.loads(args.constraints_json) if args.constraints_json else None
        resolved_path = _abs_path(args.path, caller_cwd)
        params = {
            "session_id": args.session_id,
            "module": args.module,
            "path": resolved_path,
            "preset": args.preset,
            "asm": args.asm,
            "regex": args.regex,
            "depth": args.depth,
            "terminator": args.terminator,
            "constraints": constraints,
            "unique": not args.no_unique,
            "limit": args.limit,
            "offset": args.offset,
            "detailed": args.detailed,
            "verify": not args.no_verify,
            "semantic_timeout_ms": args.semantic_timeout_ms,
        }
        # Static ELF gadget queries do not need a daemon or GDB session.
        if resolved_path and not args.session_id and not args.module:
            mgr = SessionManager(gdb_binary=gdb_effective)
            try:
                return find_gadgets_service(mgr, **params)
            finally:
                mgr.close_all()
        return _make_client(args).call("gadgets", params, timeout_s=60.0)

    if cmd == "start":
        driver_cmd: list[str] | None = None
        if args.driver_json:
            parsed = json.loads(args.driver_json)
            if not isinstance(parsed, list):
                raise ValueError("--driver-json must be a JSON array")
            driver_cmd = [str(x) for x in parsed]
        elif args.driver:
            driver_cmd = list(args.driver)
        if driver_cmd and driver_cmd[0]:
            driver_cmd[0] = _abs_binary_path(driver_cmd[0], caller_cwd) or driver_cmd[0]

        mode = args.mode
        if mode is None:
            if any(x is not None for x in (args.pid, args.pid_file, args.process_name, driver_cmd)):
                mode = "attach"
            elif args.core is not None:
                mode = "core"
            elif args.remote is not None:
                mode = "remote"
            else:
                mode = "launch"

        inf_args = list(args.inferior_args or [])
        if inf_args and inf_args[0] == "--":
            inf_args = inf_args[1:]

        breakpoints = [_parse_bp_spec(b) for b in args.bp] if args.bp else None
        auto_run = "until_stdin" if args.until_stdin else args.auto_run
        # Budget sequential startup stages: driver readiness + attach + GDB/bridge startup + auto_run.
        phase_ms = (
            (args.driver_timeout_ms if driver_cmd else 0)
            + (args.attach_timeout_ms if mode == "attach" else 0)
            + (args.auto_run_timeout_ms if auto_run != "false" else 0)
        )
        timeout_s = max(40.0, phase_ms / 1000.0 + 35.0)
        resolved_cwd = _abs_path(args.cwd, caller_cwd) if args.cwd is not None else caller_cwd
        resolved_driver_cwd = (
            _abs_path(args.driver_cwd, caller_cwd)
            if args.driver_cwd is not None
            else (resolved_cwd if driver_cmd else None)
        )
        resolved_sym_files = (
            [_abs_path(p, caller_cwd) or p for p in args.symbol_files]
            if args.symbol_files
            else None
        )
        return _make_client(args).call(
            "start",
            {
                "mode": mode,
                "binary": _abs_binary_path(args.binary, caller_cwd),
                "target_binary": _abs_binary_path(args.target_binary, caller_cwd),
                "ld_path": _abs_path(args.ld_path, caller_cwd),
                "library_path": _abs_library_path(args.library_path, caller_cwd),
                "libc_path": _abs_path(args.libc_path, caller_cwd),
                "symbol_files": resolved_sym_files,
                "args": inf_args or None,
                "env": _parse_kv_pairs(args.env),
                "cwd": resolved_cwd,
                "pid": args.pid,
                "pid_file": _abs_path(args.pid_file, caller_cwd),
                "process_name": args.process_name,
                "attach_timeout_ms": args.attach_timeout_ms,
                "driver_cmd": driver_cmd,
                "driver_cwd": resolved_driver_cwd,
                "driver_env": _parse_kv_pairs(args.driver_env),
                "driver_ready_regex": args.driver_ready_regex,
                "driver_timeout_ms": args.driver_timeout_ms,
                "breakpoints": breakpoints,
                "core": _abs_path(args.core, caller_cwd),
                "remote": args.remote,
                "gdbinit_mode": args.gdbinit_mode,
                "pwndbg_path": _abs_path(args.pwndbg_path, caller_cwd),
                "gdb_binary": args.gdb,
                "follow_fork_mode": args.follow_fork,
                "detach_on_fork": args.detach_on_fork,
                "ignore_signals": args.ignore_signals,
                "main_arena_addr": args.main_arena_addr,
                "auto_run": auto_run,
                "auto_run_timeout_ms": args.auto_run_timeout_ms,
                "pty_raw": args.pty_raw,
                "prebuild_gadget_index": args.prebuild_gadgets,
            },
            timeout_s=timeout_s,
        )

    if cmd == "stop":
        client = _make_client(args)
        if args.all:
            res = client.call("stop_all", {}, auto_start=False, timeout_s=15.0)
            if not res.get("ok") and res.get("running") is False:
                return {"ok": True, "closed_count": 0}
            return res
        return client.call("stop", {"session_id": args.session_id}, auto_start=False, timeout_s=15.0)

    if cmd == "restart":
        timeout_s = max(25.0, args.timeout_ms / 1000.0 + 15.0)
        return _make_client(args).call(
            "restart",
            {
                "session_id": args.session_id,
                "start_action": args.start_action,
                "clear_breakpoints": args.clear_breakpoints,
                "profile": args.profile,
                "timeout_ms": args.timeout_ms,
                "until_stdin": args.until_stdin,
                "release_driver": _parse_release_driver(args, caller_cwd=caller_cwd),
            },
            timeout_s=timeout_s,
        )

    if cmd == "run":
        timeout_s = max(25.0, args.timeout_ms / 1000.0 + 15.0)
        return _make_client(args).call(
            "run",
            {
                "session_id": args.session_id,
                "action": args.action,
                "until": args.until,
                "until_pc": args.until_pc,
                "until_stdin": args.until_stdin,
                "until_output": args.until_output,
                "until_output_regex": args.until_output_regex,
                "until_idle_ms": args.until_idle_ms,
                "release_driver": _parse_release_driver(args, caller_cwd=caller_cwd),
                "count": args.count,
                "timeout_ms": args.timeout_ms,
                "profile": args.profile,
                "full_regs": args.full_regs,
                "include": _parse_csv_list(args.include),
                "verbose_on_wait": args.verbose_on_wait,
            },
            timeout_s=timeout_s,
        )

    if cmd == "io":
        data = args.data
        encoding = args.encoding
        if args.hex_data is not None:
            data = args.hex_data
            encoding = "hex"
        elif args.b64_data is not None:
            data = args.b64_data
            encoding = "base64"
        if encoding is None:
            encoding = "utf-8"
        timeout_s = max(
            20.0,
            max(args.expect_timeout_ms, args.continue_timeout_ms, args.read_timeout_ms) / 1000.0
            + 15.0,
        )
        return _make_client(args).call(
            "io",
            {
                "session_id": args.session_id,
                "data": data,
                "encoding": encoding,
                "append_newline": args.append_newline,
                "expect_text": args.expect_text,
                "expect_regex": args.expect_regex,
                "expect_b64": args.expect_b64,
                "expect_timeout_ms": args.expect_timeout_ms,
                "read_timeout_ms": args.read_timeout_ms,
                "max_bytes": args.max_bytes,
                "auto_continue": args.auto_continue,
                "until_idle_ms": args.until_idle_ms,
                "continue_timeout_ms": args.continue_timeout_ms,
                "raw_mode": args.raw_mode,
            },
            timeout_s=timeout_s,
        )

    if cmd in ("bp", "breakpoints"):
        specs: list[dict[str, Any]] = []
        ids: list[int] = list(args.ids or [])
        if args.specs_json:
            parsed = json.loads(args.specs_json)
            if not isinstance(parsed, list):
                raise ValueError("--specs-json must be a JSON array")
            specs.extend(parsed)
        if args.action == "add":
            for loc in args.locations:
                spec = _parse_bp_spec(loc)
                spec.setdefault("kind", args.kind)
                if args.condition:
                    spec.setdefault("condition", args.condition)
                if args.temporary:
                    spec.setdefault("temporary", True)
                specs.append(spec)
        elif args.action in ("remove", "toggle"):
            for tok in args.locations:
                ids.append(int(tok))
        return _make_client(args).call(
            "breakpoints",
            {
                "session_id": args.session_id,
                "action": args.action,
                "specs": specs,
                "ids": ids,
                "enabled": not args.disable,
            },
        )

    if cmd in ("ctx", "context"):
        return _make_client(args).call(
            "context",
            {
                "session_id": args.session_id,
                "full_regs": args.full_regs,
                "disasm_lines": args.disasm_lines,
                "bt_limit": args.bt_limit,
                "source_lines": args.source_lines,
                "include_stack": args.include_stack,
                "stack_count": args.stack_count,
                "include": _parse_csv_list(args.include),
            },
        )

    if cmd in ("mem", "memory"):
        address = args.address if args.address is not None else args.pos_address
        size = args.size
        count = args.count
        if args.pos_amount is not None:
            if args.mode in ("raw", "hexdump") and size is None:
                size = args.pos_amount
            elif count is None:
                count = args.pos_amount
        return _make_client(args).call(
            "memory",
            {
                "session_id": args.session_id,
                "mode": args.mode,
                "address": address,
                "count": 8 if count is None else count,
                "size": 64 if size is None else size,
                "pattern": args.pattern,
                "pattern_type": args.pattern_type,
                "perms": args.perms,
                "mapping": args.mapping,
                "limit": args.limit,
            },
        )

    if cmd == "layout":
        return _make_client(args).call(
            "layout",
            {
                "session_id": args.session_id,
                "view": args.view,
                "filter": args.filter,
                "perms": args.perms,
                "addresses": list(args.addresses or []),
                "limit": args.limit,
            },
        )

    if cmd == "heap":
        address = args.address if args.address is not None else args.pos_address
        resolved_sym_files = (
            [_abs_path(p, caller_cwd) or p for p in args.symbol_files]
            if args.symbol_files
            else None
        )
        return _make_client(args).call(
            "heap",
            {
                "session_id": args.session_id,
                "view": args.view,
                "address": address,
                "bin_types": _parse_csv_list(args.bin_types),
                "limit": args.limit,
                "offset": args.offset,
                "main_arena_addr": args.main_arena_addr,
                "symbol_files": resolved_sym_files,
                "heap_start": args.heap_start,
                "heap_end": args.heap_end,
                "save_snapshot": args.save_snapshot,
                "diff_from": args.diff_from,
                "include_empty": args.include_empty,
                "table_count": args.table_count,
                "stride": args.stride,
                "field_offset": args.field_offset,
            },
        )

    if cmd == "eval":
        return _make_client(args).call(
            "eval",
            {
                "session_id": args.session_id,
                "expressions": list(args.expressions),
                "frame": args.frame,
                "max_depth": args.max_depth,
                "max_elements": args.max_elements,
                "auto_cast_unknown_symbols": not args.no_auto_cast,
            },
        )

    if cmd == "trace":
        timeout_s = max(25.0, args.timeout_ms / 1000.0 + 15.0)
        return _make_client(args).call(
            "trace",
            {
                "session_id": args.session_id,
                "locations": list(args.locations),
                "collect": list(args.collect or []),
                "max_hits": args.max_hits,
                "timeout_ms": args.timeout_ms,
                "start_action": args.start_action,
                "release_driver": _parse_release_driver(args, caller_cwd=caller_cwd),
            },
            timeout_s=timeout_s,
        )

    if cmd == "heap-trace":
        timeout_s = max(25.0, args.timeout_ms / 1000.0 + 15.0)
        return _make_client(args).call(
            "heap_trace",
            {
                "session_id": args.session_id,
                "max_events": args.max_events,
                "timeout_ms": args.timeout_ms,
                "start_action": args.start_action,
                "ops": _parse_csv_list(args.ops) or ["malloc", "calloc", "realloc", "free"],
                "skip_loader": not args.no_skip_loader,
                "caller_filter": args.caller_filter,
                "until_output": args.until_output,
                "until_idle_ms": args.until_idle_ms,
                "release_driver": _parse_release_driver(args, caller_cwd=caller_cwd),
            },
            timeout_s=timeout_s,
        )

    if cmd == "checkpoint":
        return _make_client(args).call(
            "checkpoint",
            {
                "session_id": args.session_id,
                "action": args.action,
                "checkpoint_id": args.checkpoint_id,
            },
        )

    if cmd == "scenario":
        if args.steps_json is not None:
            raw_steps = args.steps_json
        elif args.steps_file is not None:
            raw_steps = (
                sys.stdin.read()
                if args.steps_file == "-"
                else Path(args.steps_file).read_text(encoding="utf-8")
            )
        else:
            raise ValueError("Specify --steps-json or --file (use '-' for stdin)")
        steps = json.loads(raw_steps)
        initial_vars = json.loads(args.vars_json) if args.vars_json else None
        return _make_client(args).call(
            "scenario",
            {
                "session_id": args.session_id,
                "steps": steps,
                "stop_on_error": not args.continue_on_error,
                "initial_vars": initial_vars,
            },
            timeout_s=120.0,
        )

    if cmd == "raw":
        command_str = " ".join(args.gdb_command).strip() if args.gdb_command else None
        return _make_client(args).call(
            "raw",
            {
                "session_id": args.session_id,
                "command": command_str or None,
                "python_code": args.python_code,
                "max_chars": args.max_chars,
            },
        )

    raise ValueError("No command specified; run `apwn --help` for usage.")


_ROOT_OPTS_WITH_VALUE = frozenset(
    {"--runtime-dir", "--socket", "--gdb", "--pwndbg-path", "--idle-timeout"}
)


def parse_cli_args(
    argv: Sequence[str] | None = None, *, parser: argparse.ArgumentParser | None = None
) -> argparse.Namespace:
    """Parse CLI arguments, cleanly forwarding everything after `--` in `apwn start`."""
    p = parser or build_parser()
    tokens = list(sys.argv[1:] if argv is None else argv)
    passthrough: list[str] = []

    idx = 0
    subcmd: str | None = None
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            break
        if tok in _ROOT_OPTS_WITH_VALUE:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        subcmd = tok
        break

    if subcmd == "start":
        try:
            dd_idx = tokens.index("--", idx + 1)
        except ValueError:
            dd_idx = -1
        if dd_idx != -1:
            passthrough = tokens[dd_idx + 1 :]
            tokens = tokens[:dd_idx]

    args = p.parse_args(tokens)
    if passthrough:
        args.inferior_args = list(getattr(args, "inferior_args", None) or []) + passthrough
    return args


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parse_cli_args(argv, parser=parser)
    if not args.check_env and not args.command:
        parser.print_help()
        return 0
    try:
        result = _dispatch_cli(args)
    except Exception as exc:
        result = {
            "ok": False,
            "error": {
                "code": protocol.ERR_INVALID_REQUEST
                if isinstance(exc, (ValueError, json.JSONDecodeError))
                else protocol.ERR_INTERNAL,
                "stage": str(args.command or "cli"),
                "message": str(exc),
                "recoverable": True,
            },
        }
    if not (
        args.command == "daemon"
        and getattr(args, "daemon_action", None) == "serve"
        and result.get("ok", True)
    ):
        _print_json(result, pretty=bool(args.pretty))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
