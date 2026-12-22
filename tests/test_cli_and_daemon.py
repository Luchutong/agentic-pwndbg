"""Unit and end-to-end integration tests for the `apwn` CLI and on-demand local daemon."""

from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import textwrap
import time
import tomllib
from pathlib import Path
from typing import Any

import pytest

from agentic_pwndbg import __version__, protocol
from agentic_pwndbg.cli import build_parser, main, parse_cli_args
from agentic_pwndbg.server.daemon import DaemonClient, _format_exception, resolve_socket_path
from agentic_pwndbg.server.manager import SessionManager

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_apwn(
    *argv: str,
    runtime_dir: Path | None = None,
    timeout: float = 45.0,
    stdin_text: str | None = None,
) -> tuple[int, dict]:
    env = dict(os.environ)
    if runtime_dir is not None:
        env["AGENTIC_PWNDBG_SOCK_DIR"] = str(runtime_dir)
    proc = subprocess.run(
        [sys.executable, "-m", "agentic_pwndbg.cli", *argv],
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    assert proc.stdout.strip(), f"Empty stdout (rc={proc.returncode}, stderr={proc.stderr!r})"
    return proc.returncode, json.loads(proc.stdout)


def _compile_c(tmp_path: Path, name: str, source: str) -> Path:
    src = tmp_path / f"{name}.c"
    out = tmp_path / name
    src.write_text(source, encoding="utf-8")
    subprocess.check_call(["gcc", "-g", "-O0", "-no-pie", str(src), "-o", str(out)])
    return out


# ---------------------------------------------------------------------------
# Fast unit tests
# ---------------------------------------------------------------------------


def test_package_version_matches_pyproject() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert __version__ == pyproject["project"]["version"]
    scripts = pyproject["project"]["scripts"]
    assert scripts["apwn"] == "agentic_pwndbg.cli:main"
    assert scripts["agentic-pwndbg"] == "agentic_pwndbg.cli:main"


def test_skill_bundle_structure_and_frontmatter() -> None:
    skill_md = REPO_ROOT / "skills" / "agentic-pwndbg" / "SKILL.md"
    patterns_md = REPO_ROOT / "skills" / "agentic-pwndbg" / "references" / "patterns.md"
    assert skill_md.is_file()
    assert patterns_md.is_file()

    text = skill_md.read_text(encoding="utf-8")
    assert text.startswith("---\n")
    frontmatter, body = text[4:].split("\n---\n", 1)
    assert "name: agentic-pwndbg" in frontmatter
    assert "description:" in frontmatter
    assert len(text.splitlines()) < 260
    assert "apwn " in body
    assert "command -v apwn" in body
    for legacy_tool in ("debug_start", "inspect_heap", "debug_io", "debug_scenario"):
        assert legacy_tool not in body


def test_cli_install_skill_targets_dest_and_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentic_pwndbg import cli as cli_mod

    uncreated_runtime = tmp_path / "never_created_runtime"

    # 1. Missing --target/--dest returns structured invalid_request error
    rc, err = _run_apwn("install-skill", runtime_dir=uncreated_runtime)
    assert rc == 1 and err["ok"] is False
    assert err["error"]["code"] == protocol.ERR_INVALID_REQUEST
    assert not uncreated_runtime.exists()

    # 2. Custom --dest always installs under <dest>/agentic-pwndbg (even if <dest> is named agentic-pwndbg)
    named_parent = tmp_path / "agentic-pwndbg"
    named_parent.mkdir()
    checkout_sentinel = named_parent / "keep_repo_file.txt"
    checkout_sentinel.write_text("do-not-delete", encoding="utf-8")
    rc, res = _run_apwn(
        "install-skill", "--dest", str(named_parent), "--force", runtime_dir=uncreated_runtime
    )
    assert rc == 0 and res["ok"] is True
    installed_dir = named_parent / "agentic-pwndbg"
    assert checkout_sentinel.read_text(encoding="utf-8") == "do-not-delete"
    assert not installed_dir.is_symlink()
    assert (installed_dir / "SKILL.md").is_file()
    assert (installed_dir / "references" / "patterns.md").is_file()
    assert "SKILL.md" in res["files"]
    assert "references/patterns.md" in res["files"]
    assert not uncreated_runtime.exists()

    # 3. Refuses overwrite without --force; succeeds with --force (staged replacement)
    marker = installed_dir / "custom_note.txt"
    marker.write_text("keep", encoding="utf-8")
    rc, clash = _run_apwn("install-skill", "--dest", str(named_parent), runtime_dir=uncreated_runtime)
    assert rc == 1 and clash["ok"] is False
    assert "--force" in clash["error"]["message"]
    assert marker.is_file()

    rc, forced = _run_apwn(
        "install-skill", "--dest", str(named_parent), "--force", runtime_dir=uncreated_runtime
    )
    assert rc == 0 and forced["ok"] is True
    assert not marker.exists()
    assert (installed_dir / "SKILL.md").is_file()

    # 4. --target all installs into claude, codex, and antigravity (~/.gemini/antigravity/skills)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    env = dict(os.environ)
    env["HOME"] = str(fake_home)
    env["AGENTIC_PWNDBG_SOCK_DIR"] = str(uncreated_runtime)
    proc = subprocess.run(
        [sys.executable, "-m", "agentic_pwndbg.cli", "install-skill", "--target", "all"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0
    out = json.loads(proc.stdout)
    assert out["ok"] is True
    assert [item["target"] for item in out["installed"]] == ["claude", "codex", "antigravity"]
    for rel in (
        ".claude/skills/agentic-pwndbg/SKILL.md",
        ".codex/skills/agentic-pwndbg/SKILL.md",
        ".gemini/antigravity/skills/agentic-pwndbg/SKILL.md",
    ):
        assert (fake_home / rel).is_file()

    # 5. Source self-overwrite guard tested strictly on a temp fixture (never touches tracked repo files)
    fake_skills_root = tmp_path / "fake_skills_root"
    fake_src = fake_skills_root / "agentic-pwndbg"
    fake_src.mkdir(parents=True)
    (fake_src / "SKILL.md").write_text("---\nname: agentic-pwndbg\n---\n", encoding="utf-8")
    monkeypatch.setattr(cli_mod, "find_bundled_skill_dir", lambda: fake_src)
    with pytest.raises(ValueError, match="source"):
        cli_mod._install_skill(
            targets=None, dest=str(fake_skills_root), caller_cwd=str(tmp_path), force=True
        )
    assert (fake_src / "SKILL.md").is_file()


def test_discover_pwndbg_parses_user_gdbinit_and_respects_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentic_pwndbg.server import session as session_mod

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("PWNDBG_PATH", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
    monkeypatch.setattr(session_mod, "_PWNDBG_SYSTEM_CANDIDATE_PATHS", ())

    # Custom pwndbg location (with spaces, not ~/pwndbg) + non-pwndbg script (gef)
    custom_pwn = tmp_path / "Debug Tools" / "qwb2026" / "pwndbg" / "gdbinit.py"
    custom_pwn.parent.mkdir(parents=True)
    custom_pwn.write_text("# pwndbg init\n", encoding="utf-8")

    gef = tmp_path / "gef" / "gef.py"
    gef.parent.mkdir(parents=True)
    gef.write_text("# gef\n", encoding="utf-8")

    # Nested gdbinit + cycle + unresolvable ~user + commented line + non-pwndbg source
    nested = fake_home / ".gdbinit.local"
    nested.write_text(
        f"source {fake_home / '.gdbinit'}\n"
        f"source ~nonexistent_user_for_apwn_test/pwndbg/gdbinit.py\n"
        f"source -s {custom_pwn}\n",
        encoding="utf-8",
    )
    (fake_home / ".gdbinit").write_text(
        f"# source /nonexistent/pwndbg/gdbinit.py\n"
        f"source {gef}\n"
        f"source {nested}\n",
        encoding="utf-8",
    )

    assert session_mod.discover_pwndbg_gdbinit() == custom_pwn.resolve()

    # XDG gdbinit takes precedence over ~/.gdbinit (matching GDB's actual lookup order)
    xdg_pwn = tmp_path / "xdg_pwndbg" / "gdbinit.py"
    xdg_pwn.parent.mkdir(parents=True)
    xdg_pwn.write_text("# xdg pwndbg\n", encoding="utf-8")
    xdg_gdbinit = fake_home / ".config" / "gdb" / "gdbinit"
    xdg_gdbinit.parent.mkdir(parents=True)
    xdg_gdbinit.write_text(f'source "{xdg_pwn}"\n', encoding="utf-8")
    assert session_mod.discover_pwndbg_gdbinit() == xdg_pwn.resolve()

    # Precedence: PWNDBG_PATH overrides user gdbinit; explicit overrides PWNDBG_PATH
    env_pwn = tmp_path / "env_pwndbg" / "gdbinit.py"
    env_pwn.parent.mkdir(parents=True)
    env_pwn.write_text("# env pwndbg\n", encoding="utf-8")
    monkeypatch.setenv("PWNDBG_PATH", str(env_pwn.parent))
    assert session_mod.discover_pwndbg_gdbinit() == env_pwn.resolve()

    explicit_pwn = tmp_path / "explicit_pwndbg" / "gdbinit.py"
    explicit_pwn.parent.mkdir(parents=True)
    explicit_pwn.write_text("# explicit pwndbg\n", encoding="utf-8")
    assert session_mod.discover_pwndbg_gdbinit(str(explicit_pwn)) == explicit_pwn.resolve()


def test_pwndbg_adapter_supports_aglib_search_and_resilient_submodules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib
    import types

    import agentic_pwndbg.bridge as bridge_pkg

    bridge_submods = (
        "agentic_pwndbg.bridge.pwndbg_adapter",
        "agentic_pwndbg.bridge.gdb_fallback",
        "agentic_pwndbg.bridge.pwn_symbols",
        "agentic_pwndbg.bridge.pwn_heap",
    )
    saved_bridge_attrs = {
        name.rsplit(".", 1)[-1]: getattr(bridge_pkg, name.rsplit(".", 1)[-1])
        for name in bridge_submods
        if hasattr(bridge_pkg, name.rsplit(".", 1)[-1])
    }

    def _load_adapter_with_fake_pwndbg(*, search_location: str, include_memory: bool = True) -> Any:
        fake_gdb = types.ModuleType("gdb")
        fake_pwndbg = types.ModuleType("pwndbg")
        fake_pwndbg.__version__ = "2026.10.28"  # type: ignore[attr-defined]
        fake_aglib = types.ModuleType("pwndbg.aglib")
        fake_pwndbg.aglib = fake_aglib  # type: ignore[attr-defined]

        mods: dict[str, types.ModuleType] = {
            "gdb": fake_gdb,
            "pwndbg": fake_pwndbg,
            "pwndbg.aglib": fake_aglib,
        }
        for name in ("disasm", "elf", "heap", "memory", "regs", "symbol", "vmmap"):
            if name == "memory" and not include_memory:
                continue
            sub = types.ModuleType(f"pwndbg.aglib.{name}")
            setattr(fake_aglib, name, sub)
            mods[f"pwndbg.aglib.{name}"] = sub

        fake_chain = types.ModuleType("pwndbg.chain")
        fake_chain.format = lambda v, limit=5: f"{hex(v)} -> 'ok'"  # type: ignore[attr-defined]
        fake_pwndbg.chain = fake_chain  # type: ignore[attr-defined]
        mods["pwndbg.chain"] = fake_chain

        if search_location == "aglib":
            fake_search = types.ModuleType("pwndbg.aglib.search")
            fake_search.search = lambda pat, start=0, end=0, limit=50: iter([start + 0x10])  # type: ignore[attr-defined]
            fake_aglib.search = fake_search  # type: ignore[attr-defined]
            mods["pwndbg.aglib.search"] = fake_search
        elif search_location == "legacy":
            fake_search = types.ModuleType("pwndbg.search")
            fake_search.search = lambda pat, start=0, end=0, limit=50: iter([start + 0x20])  # type: ignore[attr-defined]
            fake_pwndbg.search = fake_search  # type: ignore[attr-defined]
            mods["pwndbg.search"] = fake_search

        for k in list(sys.modules):
            if k == "pwndbg" or k.startswith("pwndbg.") or k in bridge_submods:
                monkeypatch.delitem(sys.modules, k, raising=False)
        for k, m in mods.items():
            monkeypatch.setitem(sys.modules, k, m)

        return importlib.import_module("agentic_pwndbg.bridge.pwndbg_adapter")

    try:
        # 1. pwndbg 2026.10.28+ (`pwndbg.aglib.search`, NO `pwndbg.search`)
        pwn_new = _load_adapter_with_fake_pwndbg(search_location="aglib")
        assert pwn_new.HAS_PWNDBG is True
        assert pwn_new.pwndbg_search is sys.modules["pwndbg.aglib.search"]
        monkeypatch.setattr(pwn_new.fb, "is_process_alive", lambda: True)
        monkeypatch.setattr(
            pwn_new,
            "get_vmmap",
            lambda: [{"start": 0x400000, "end": 0x401000, "base": 0x400000, "perms": "r--p", "objfile": "/bin/x"}],
        )
        res_new = pwn_new.search_memory(b"ABCD")
        assert res_new["returned"] == 1 and res_new["hits"][0]["addr"] == "0x400010"

        # 2. Legacy pwndbg (`pwndbg.search`, NO `pwndbg.aglib.search`)
        pwn_old = _load_adapter_with_fake_pwndbg(search_location="legacy")
        assert pwn_old.HAS_PWNDBG is True
        assert pwn_old.pwndbg_search is sys.modules["pwndbg.search"]
        monkeypatch.setattr(pwn_old.fb, "is_process_alive", lambda: True)
        monkeypatch.setattr(
            pwn_old,
            "get_vmmap",
            lambda: [{"start": 0x500000, "end": 0x501000, "base": 0x500000, "perms": "r--p", "objfile": "/bin/y"}],
        )
        res_old = pwn_old.search_memory(b"ABCD")
        assert res_old["returned"] == 1 and res_old["hits"][0]["addr"] == "0x500020"

        # 3. Missing search & memory submodules keep pwndbg enabled and fall back cleanly to plain GDB
        pwn_missing = _load_adapter_with_fake_pwndbg(search_location="none", include_memory=False)
        assert pwn_missing.HAS_PWNDBG is True
        assert pwn_missing.pwndbg_search is None
        assert pwn_missing.pwndbg_memory is None
        assert pwn_missing.PWNDBG_IMPORT_WARNINGS
        monkeypatch.setattr(pwn_missing.fb, "is_process_alive", lambda: True)
        monkeypatch.setattr(
            pwn_missing.fb,
            "search_memory_plain",
            lambda pat, **kw: {"returned": 1, "has_more": False, "hits": [{"addr": "0x600000"}]},
        )
        monkeypatch.setattr(
            pwn_missing.fb,
            "telescope_plain",
            lambda addr, count=8: [{"addr": hex(addr), "val": "0x0", "chain": "0x0"}],
        )
        assert pwn_missing.search_memory(b"ABCD")["hits"] == [{"addr": "0x600000"}]
        assert pwn_missing.telescope(0x700000, count=2)[0]["addr"] == "0x700000"
    finally:
        for mod_name in bridge_submods:
            sys.modules.pop(mod_name, None)
            attr = mod_name.rsplit(".", 1)[-1]
            if attr in saved_bridge_attrs:
                setattr(bridge_pkg, attr, saved_bridge_attrs[attr])
            elif hasattr(bridge_pkg, attr):
                delattr(bridge_pkg, attr)


def test_cli_parser_ergonomics_before_and_after_subcommand() -> None:
    parser = build_parser()

    ns1 = parser.parse_args(["--pretty", "--idle-timeout", "42", "layout", "bases"])
    assert ns1.pretty is True
    assert ns1.idle_timeout == 42.0
    assert ns1.command == "layout" and ns1.view == "bases"

    ns2 = parser.parse_args(["layout", "bases", "--pretty", "--idle-timeout", "15"])
    assert ns2.pretty is True
    assert ns2.idle_timeout == 15.0

    ns_start = parse_cli_args(
        [
            "start",
            "./target",
            "--until-stdin",
            "--bp",
            "main",
            "--bp",
            "watch:g_flag",
            "--pwndbg-path",
            "/opt/pwndbg",
            "--",
            "--loop",
            "3",
        ],
        parser=parser,
    )
    assert ns_start.binary == "./target"
    assert ns_start.until_stdin is True
    assert ns_start.bp == ["main", "watch:g_flag"]
    assert ns_start.pwndbg_path == "/opt/pwndbg"
    assert ns_start.inferior_args == ["--loop", "3"]

    ns_drv = parser.parse_args(
        ["start", "--driver", "python3", "--driver", "exp.py", "--driver-ready-regex", r"pid=(\d+)"]
    )
    assert ns_drv.driver == ["python3", "exp.py"]
    assert ns_drv.driver_ready_regex == r"pid=(\d+)"

    ns_mem = parser.parse_args(["mem", "raw", "0x401000", "32"])
    assert ns_mem.mode == "raw" and ns_mem.pos_address == "0x401000" and ns_mem.pos_amount == 32

    ns_io = parser.parse_args(["io", "--hex", "000304", "--raw", "--expect-b64", "AAME"])
    assert ns_io.hex_data == "000304" and ns_io.raw_mode is True and ns_io.expect_b64 == "AAME"

    ns_restart = parser.parse_args(["restart", "--release-stdin", "GO\n", "--start-action", "until_stdin"])
    assert ns_restart.release_stdin == "GO\n" and ns_restart.start_action == "until_stdin"


def test_daemon_format_exception_strips_ansi_and_suggests_active_sessions() -> None:
    mgr = SessionManager()
    err = _format_exception("eval", RuntimeError("\x1b[31mBoom\x1b[0m"), mgr, session_id="s1")
    assert err["ok"] is False
    assert err["error"]["code"] == protocol.ERR_BRIDGE_DISCONNECTED
    assert err["error"]["message"] == "Boom"
    assert "\x1b[" not in err["error"]["message"]

    err_internal = _format_exception("eval", TypeError("\x1b[33mBad\x1b[0m"), mgr, session_id="s1")
    assert err_internal["error"]["code"] == protocol.ERR_INTERNAL
    assert err_internal["error"]["message"] == "Bad"

    err2 = _format_exception("eval", KeyError("Unknown session: nope"), mgr, session_id="nope")
    assert err2["error"]["code"] == protocol.ERR_INVALID_REQUEST
    assert "active_sessions" in err2["error"]


def test_cli_stateless_commands_do_not_spawn_daemon(tmp_path: Path) -> None:
    sock = resolve_socket_path(runtime_dir=tmp_path)

    rc, env_info = _run_apwn("check-env", runtime_dir=tmp_path)
    assert rc == 0 and env_info["ok"] is True
    assert env_info["version"] == __version__
    assert env_info["skill_exists"] is True
    assert env_info["skill_source"] and Path(env_info["skill_source"]).is_dir()

    rc, status = _run_apwn("daemon", "status", runtime_dir=tmp_path)
    assert rc == 0 and status["ok"] is True and status["running"] is False

    rc, sessions = _run_apwn("sessions", runtime_dir=tmp_path)
    assert rc == 0 and sessions["ok"] is True and sessions["daemon_running"] is False
    assert sessions["sessions"] == []

    rc, stop_all = _run_apwn("stop", "--all", runtime_dir=tmp_path)
    assert rc == 0 and stop_all["ok"] is True and stop_all["closed_count"] == 0

    rc, dstop = _run_apwn("daemon", "stop", runtime_dir=tmp_path)
    assert rc == 0 and dstop["ok"] is True and dstop["already_stopped"] is True

    rc, libcs = _run_apwn("libcs", runtime_dir=tmp_path)
    assert rc == 0 and libcs["ok"] is True and isinstance(libcs["libcs"], list)

    assert not sock.exists(), "Stateless/status/stop commands must not spawn a daemon"


def test_cli_static_gadgets_runs_without_daemon(tmp_path: Path) -> None:
    if not shutil.which("gcc"):
        pytest.skip("gcc not available")
    target = _compile_c(
        tmp_path,
        "gad_bin",
        "int helper(int x) { return x + 1; }\nint main(void) { return helper(0); }\n",
    )
    sock = resolve_socket_path(runtime_dir=tmp_path)
    rc, res = _run_apwn(
        "gadgets", "--path", str(target), "--terminator", "ret", "--limit", "5", runtime_dir=tmp_path
    )
    assert rc == 0 and res["ok"] is True
    assert res["total_matched"] >= 1
    assert not sock.exists(), "Static --path gadget search must not spawn a daemon"


def test_cli_inprocess_help_and_invalid_json_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    captured = capsys.readouterr()
    assert "usage: apwn" in captured.out

    rc = main(["scenario", "--steps-json", "{bad-json"])
    assert rc == 1
    err = json.loads(capsys.readouterr().out)
    assert err["ok"] is False
    assert err["error"]["code"] == protocol.ERR_INVALID_REQUEST


# ---------------------------------------------------------------------------
# End-to-end daemon + GDB integration tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not (shutil.which("gdb") and shutil.which("gcc")), reason="gdb and gcc required")
def test_daemon_auto_spawn_implicit_session_and_full_cli_flow(tmp_path: Path) -> None:
    target = _compile_c(
        tmp_path,
        "cli_demo",
        r"""
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <unistd.h>

        unsigned int g_secret = 0x11223344;

        int main(void) {
            setvbuf(stdout, NULL, _IONBF, 0);
            char *p = malloc(0x40);
            memset(p, 'A', 0x40);
            free(p);
            char buf[64] = {0};
            puts("READY");
            ssize_t n = read(0, buf, sizeof(buf) - 1);
            if (n > 0) {
                printf("ECHO:%s", buf);
            }
            return 0;
        }
        """,
    )
    runtime_dir = tmp_path / "run"
    try:
        rc, started = _run_apwn(
            "start",
            str(target),
            "--until-stdin",
            "--gdbinit-mode",
            "plain_gdb",
            runtime_dir=runtime_dir,
        )
        assert rc == 0 and started["ok"] is True
        sid = started["session_id"]
        assert started["waiting_mechanism"] == "syscall_entry"

        rc, status = _run_apwn("daemon", "status", runtime_dir=runtime_dir)
        assert rc == 0 and status["running"] is True and status["current_session_id"] == sid

        # Implicit session ID across layout, eval, mem, heap, ctx, bp, io, stop
        rc, bases = _run_apwn("layout", "bases", runtime_dir=runtime_dir)
        assert rc == 0 and bases["ok"] is True and bases["bases"].get("pie")

        rc, ev = _run_apwn("eval", "g_secret", "&g_secret", runtime_dir=runtime_dir)
        assert rc == 0 and ev["ok"] is True
        g_val = ev["results"]["g_secret"]["value"]
        assert (int(g_val, 0) if isinstance(g_val, str) else int(g_val)) == 0x11223344
        addr_entry = ev["results"]["&g_secret"]
        secret_addr = str(addr_entry["value"]["ptr"])

        rc, raw_mem = _run_apwn("mem", "raw", secret_addr, "4", runtime_dir=runtime_dir)
        assert rc == 0 and raw_mem["ok"] is True
        assert base64.b64decode(raw_mem["bytes_b64"]) == (0x11223344).to_bytes(4, "little")

        rc, heap = _run_apwn("heap", "summary", runtime_dir=runtime_dir)
        assert rc == 0 and heap["ok"] is True

        rc, ctx = _run_apwn("ctx", "--disasm-lines", "4", runtime_dir=runtime_dir)
        assert rc == 0 and ctx["ok"] is True and (ctx.get("regs") or ctx.get("registers"))

        rc, io_res = _run_apwn(
            "io",
            "--data",
            "hello",
            "--newline",
            "--expect",
            "ECHO:hello",
            "--expect-timeout-ms",
            "4000",
            runtime_dir=runtime_dir,
        )
        assert rc == 0 and io_res["ok"] is True and io_res["matched"] is True

        rc, stopped = _run_apwn("stop", runtime_dir=runtime_dir)
        assert rc == 0 and stopped["ok"] is True

        rc, sessions = _run_apwn("sessions", runtime_dir=runtime_dir)
        assert rc == 0 and sessions["sessions"] == [] and sessions["current_session_id"] is None

        # Calling a session command when 0 sessions exist returns exit code 1 + structured error
        rc, missing = _run_apwn("ctx", runtime_dir=runtime_dir)
        assert rc == 1 and missing["ok"] is False
        assert missing["error"]["code"] == protocol.ERR_INVALID_REQUEST
    finally:
        _run_apwn("daemon", "stop", runtime_dir=runtime_dir)


@pytest.mark.skipif(not (shutil.which("gdb") and shutil.which("gcc")), reason="gdb and gcc required")
def test_cli_pty_raw_and_cooked_switching_and_restart(tmp_path: Path) -> None:
    echo_bin = _compile_c(
        tmp_path,
        "pty_echo",
        r"""
        #include <unistd.h>
        int main(void) {
            unsigned char buf[64];
            ssize_t n;
            while ((n = read(0, buf, sizeof(buf))) > 0) {
                ssize_t off = 0;
                while (off < n) {
                    ssize_t w = write(1, buf + off, (size_t)(n - off));
                    if (w <= 0) return 1;
                    off += w;
                }
            }
            return 0;
        }
        """,
    )
    runtime_dir = tmp_path / "run_pty"
    try:
        rc, started = _run_apwn(
            "start",
            str(echo_bin),
            "--no-pty-raw",
            "--until-stdin",
            "--gdbinit-mode",
            "plain_gdb",
            runtime_dir=runtime_dir,
        )
        assert rc == 0 and started["ok"] is True

        # Switch to raw mode and send 0x00 0x03 0x04 without SIGINT/EOF mangling
        rc, raw_io = _run_apwn(
            "io",
            "--hex",
            "000304",
            "--raw",
            "--expect-b64",
            base64.b64encode(b"\x00\x03\x04").decode("ascii"),
            "--expect-timeout-ms",
            "4000",
            runtime_dir=runtime_dir,
        )
        assert rc == 0 and raw_io["ok"] is True
        assert raw_io["matched"] is True

        # Switch back to cooked mode (ONLCR translates \n -> \r\n on echo)
        rc, cooked_io = _run_apwn(
            "io",
            "--data",
            "hi",
            "--newline",
            "--cooked",
            "--expect",
            "hi\r\n",
            "--expect-timeout-ms",
            "4000",
            runtime_dir=runtime_dir,
        )
        assert rc == 0 and cooked_io["ok"] is True
        assert cooked_io["matched"] is True

        # Restart in place cleanly
        rc, restarted = _run_apwn(
            "restart", "--start-action", "until_stdin", runtime_dir=runtime_dir
        )
        assert rc == 0 and restarted["ok"] is True
    finally:
        _run_apwn("daemon", "stop", runtime_dir=runtime_dir)


@pytest.mark.skipif(not (shutil.which("gdb") and shutil.which("gcc")), reason="gdb and gcc required")
def test_cli_stop_before_match_structured_errors(tmp_path: Path) -> None:
    target = _compile_c(
        tmp_path,
        "stop_modes",
        r"""
        #include <stdio.h>
        #include <stdlib.h>
        #include <unistd.h>

        void bp_target(void) {
            puts("AT_BP");
        }

        int main(void) {
            setvbuf(stdout, NULL, _IONBF, 0);
            char c = 0;
            if (read(0, &c, 1) != 1) return 2;
            if (c == 'A') {
                abort();
            } else if (c == 'E') {
                return 0;
            } else if (c == 'B') {
                bp_target();
                return 0;
            }
            sleep(2);
            return 0;
        }
        """,
    )
    runtime_dir = tmp_path / "run_stops"
    try:
        # 1. SIGABRT before expected output
        rc, s = _run_apwn(
            "start", str(target), "--until-stdin", "--gdbinit-mode", "plain_gdb", runtime_dir=runtime_dir
        )
        assert rc == 0 and s["ok"] is True
        rc, out = _run_apwn(
            "io", "--data", "A", "--expect", "NEVER", "--expect-timeout-ms", "3000", runtime_dir=runtime_dir
        )
        assert rc == 1 and out["ok"] is False
        assert out["error"]["code"] == protocol.ERR_SIGNAL
        assert out["error"]["signal"] == "SIGABRT"
        assert out["error"]["abort"] is True

        # 2. Clean exit before expected output
        rc, _ = _run_apwn("restart", "--start-action", "until_stdin", runtime_dir=runtime_dir)
        assert rc == 0
        rc, out = _run_apwn(
            "io", "--data", "E", "--expect", "NEVER", "--expect-timeout-ms", "3000", runtime_dir=runtime_dir
        )
        assert rc == 1 and out["ok"] is False
        assert out["error"]["code"] == protocol.ERR_EXITED

        # 3. Breakpoint hit before expected output (via scenario stdin)
        rc, _ = _run_apwn("restart", "--start-action", "until_stdin", runtime_dir=runtime_dir)
        assert rc == 0
        rc, _ = _run_apwn("bp", "add", "bp_target", runtime_dir=runtime_dir)
        assert rc == 0
        steps = [{"op": "send", "data": "B"}, {"op": "expect", "text": "NEVER", "timeout_ms": 3000}]
        rc, scen = _run_apwn(
            "scenario", "--file", "-", runtime_dir=runtime_dir, stdin_text=json.dumps(steps)
        )
        assert rc == 1 and scen["ok"] is False
        assert scen["results"][1]["error"]["code"] == protocol.ERR_BREAKPOINT

        # 4. True timeout when silent
        rc, _ = _run_apwn(
            "restart", "--start-action", "until_stdin", "--clear-breakpoints", runtime_dir=runtime_dir
        )
        assert rc == 0
        rc, out = _run_apwn(
            "io", "--data", "T", "--expect", "NEVER", "--expect-timeout-ms", "500", runtime_dir=runtime_dir
        )
        assert rc == 1 and out["ok"] is False
        assert out["error"]["code"] == protocol.ERR_TIMEOUT
    finally:
        _run_apwn("daemon", "stop", runtime_dir=runtime_dir)


@pytest.mark.skipif(not (shutil.which("gdb") and shutil.which("gcc")), reason="gdb and gcc required")
def test_cli_managed_driver_attach_and_release_stdin(tmp_path: Path) -> None:
    target = _compile_c(
        tmp_path,
        "drv_target",
        r"""
        #include <stdio.h>
        #include <sys/prctl.h>
        #include <unistd.h>
        volatile int marker = 0;
        void hit_me(int v) { marker = v; }
        int main(void) {
            prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
            char buf[8];
            if (read(0, buf, 1) > 0) hit_me(7);
            return marker;
        }
        """,
    )
    driver = tmp_path / "driver.py"
    driver.write_text(
        textwrap.dedent(
            f"""\
            import subprocess, sys
            p = subprocess.Popen([{str(target)!r}], stdin=subprocess.PIPE)
            print(f"READY pid={{p.pid}}", flush=True)
            line = sys.stdin.readline()
            if p.stdin:
                p.stdin.write(b"X")
                p.stdin.flush()
                p.stdin.close()
            p.wait(timeout=10)
            """
        ),
        encoding="utf-8",
    )
    runtime_dir = tmp_path / "run_drv"
    try:
        rc, started = _run_apwn(
            "start",
            "--driver",
            sys.executable,
            "--driver",
            str(driver),
            "--driver-ready-regex",
            r"READY pid=(\d+)",
            "--bp",
            "hit_me",
            "--gdbinit-mode",
            "plain_gdb",
            runtime_dir=runtime_dir,
        )
        assert rc == 0 and started["ok"] is True
        assert started.get("inferior_pid")

        rc, cont = _run_apwn(
            "run", "continue", "--release-stdin", "GO\n", "--timeout-ms", "8000", runtime_dir=runtime_dir
        )
        assert rc == 0 and cont["ok"] is True
        assert cont["stop_reason"] == "breakpoint"
    finally:
        _run_apwn("daemon", "stop", runtime_dir=runtime_dir)


def test_daemon_concurrent_spawn_and_idle_auto_shutdown(tmp_path: Path) -> None:
    runtime_dir = tmp_path / "run_idle"
    sock = resolve_socket_path(runtime_dir=runtime_dir)
    c1 = DaemonClient(runtime_dir=runtime_dir, idle_timeout_s=0.6)
    c2 = DaemonClient(runtime_dir=runtime_dir, idle_timeout_s=0.6)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(c1.call, "daemon_status", {})
        f2 = pool.submit(c2.call, "daemon_status", {})
        r1, r2 = f1.result(timeout=15), f2.result(timeout=15)

    assert r1["ok"] is True and r2["ok"] is True
    assert r1["pid"] == r2["pid"], "Concurrent clients must serialize onto one daemon PID"

    # Wait for idle auto-shutdown (0.6s timeout + watchdog interval)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not sock.exists():
            break
        time.sleep(0.1)
    assert not sock.exists(), "Idle daemon should auto-exit and remove its Unix socket"

    # Subsequent status call should report not running without re-spawning
    rc, st = _run_apwn("daemon", "status", runtime_dir=runtime_dir)
    assert rc == 0 and st["running"] is False


def test_daemon_security_guards_and_error_reporting(tmp_path: Path) -> None:
    # 1. Refuses symlink as managed runtime dir and emits structured JSON error on serve failure
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir(mode=0o700)
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    rc, err = _run_apwn("--runtime-dir", str(sym_dir), "daemon", "serve")
    assert rc == 1 and err["ok"] is False
    assert "symlink" in err["error"]["message"].lower()

    # 2. Refuses to overwrite a regular file at --socket without deleting it or chmodding parent
    shared_dir = tmp_path / "shared"
    shared_dir.mkdir(mode=0o755)
    os.chmod(shared_dir, 0o755)
    sentinel = shared_dir / "keep.txt"
    sentinel.write_text("important", encoding="utf-8")
    rc, err = _run_apwn("--socket", str(sentinel), "daemon", "serve")
    assert rc == 1 and err["ok"] is False
    assert sentinel.read_text(encoding="utf-8") == "important"
    assert (os.lstat(shared_dir).st_mode & 0o777) == 0o755

    # 3. Refuses to clobber a live listener on the same socket
    custom_sock = shared_dir / "live.sock"
    client = DaemonClient(socket_path=custom_sock, idle_timeout_s=30.0)
    try:
        st = client.call("daemon_status", {})
        assert st["ok"] is True and st["running"] is True
        assert (os.lstat(shared_dir).st_mode & 0o777) == 0o755

        rc, dup = _run_apwn("--socket", str(custom_sock), "daemon", "serve")
        assert rc == 1 and dup["ok"] is False
        assert "already" in dup["error"]["message"].lower()

        # Original daemon is still alive and reachable
        st2 = client.call("daemon_status", {}, auto_start=False)
        assert st2["ok"] is True and st2["pid"] == st["pid"]
    finally:
        client.call("daemon_shutdown", {}, auto_start=False)


def test_cli_local_commands_do_not_create_runtime_dir(tmp_path: Path) -> None:
    uncreated_dir = tmp_path / "never_created" / "nested"
    rc, libcs = _run_apwn("libcs", runtime_dir=uncreated_dir)
    assert rc == 0 and libcs["ok"] is True
    assert not uncreated_dir.exists()


@pytest.mark.skipif(not (shutil.which("gdb") and shutil.which("gcc")), reason="gdb and gcc required")
def test_cli_start_resolves_relative_paths_from_caller_cwd(tmp_path: Path) -> None:
    dir_a = tmp_path / "proj_a"
    dir_b = tmp_path / "proj_b"
    dir_a.mkdir()
    dir_b.mkdir()
    _compile_c(dir_a, "app", '#include <stdio.h>\nint main(void){ puts("FROM_A"); return 0; }\n')
    _compile_c(dir_b, "app", '#include <stdio.h>\nint main(void){ puts("FROM_B"); return 0; }\n')

    runtime_dir = tmp_path / "run_cwd"
    env = dict(os.environ)
    env["AGENTIC_PWNDBG_SOCK_DIR"] = str(runtime_dir)

    try:
        # Spawn daemon from proj_a
        p1 = subprocess.run(
            [sys.executable, "-m", "agentic_pwndbg.cli", "start", "./app", "--gdbinit-mode", "plain_gdb"],
            cwd=str(dir_a),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p1.returncode == 0
        s1 = json.loads(p1.stdout)
        assert s1["ok"] is True and Path(s1["target_binary"]).resolve() == (dir_a / "app").resolve()

        # Reuse the SAME daemon from proj_b with relative `./app`
        p2 = subprocess.run(
            [sys.executable, "-m", "agentic_pwndbg.cli", "start", "./app", "--gdbinit-mode", "plain_gdb"],
            cwd=str(dir_b),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p2.returncode == 0
        s2 = json.loads(p2.stdout)
        assert s2["ok"] is True and Path(s2["target_binary"]).resolve() == (dir_b / "app").resolve()
    finally:
        _run_apwn("daemon", "stop", runtime_dir=runtime_dir)

