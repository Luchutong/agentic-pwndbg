"""Tests for lossless inferior I/O and standalone ELF inspection."""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import termios
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentic_pwndbg.server import elf_inspect
from agentic_pwndbg.server.elf_inspect import (
    check_glibc_compatibility,
    extract_loader_target,
    inspect_elf_file,
    is_dynamic_loader,
    list_available_libcs,
)
from agentic_pwndbg.server.inferior_io import InferiorIO, format_escaped_preview
from agentic_pwndbg.server.launch_spec import (
    _build_startup_result,
    _LaunchMetadata,
    _resolve_launch_spec,
)


@pytest.fixture
def pty_output(request):
    inferior = InferiorIO(max_buffer_bytes=getattr(request, "param", 1024))
    slave = os.open(inferior.slave_path, os.O_WRONLY | os.O_NOCTTY)
    try:
        yield inferior, slave
    finally:
        os.close(slave)
        inferior.close()


def _wait_for_output(inferior, end):
    with inferior._condition:
        assert inferior._condition.wait_for(
            lambda: inferior._buffer_offset + len(inferior._buffer) >= end, timeout=1
        )


def test_format_escaped_preview_keeps_complete_escapes():
    assert format_escaped_preview(b" ~\n\r\t\x00\x1b\xff") == " ~\n\r\t\\x00\\x1b\\xff"
    assert format_escaped_preview(b"a\xffb", max_chars=5) == "a\\xff"
    assert format_escaped_preview(b"a\xffb", max_chars=4) == "a"
    assert format_escaped_preview(b"a", max_chars=0) == ""


@pytest.mark.parametrize("raw", [True, False])
def test_pty_raw_mode_switch_and_repair(raw):
    inferior = InferiorIO(raw=raw)
    slave = os.open(inferior.slave_path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        assert inferior.is_raw() is raw
        assert inferior.set_raw(False) is False
        cooked = termios.tcgetattr(slave)
        assert cooked[3] & termios.ICANON
        inferior.ensure_mode()
        assert termios.tcgetattr(slave) == cooked

        assert inferior.set_raw(True) is True
        termios.tcsetattr(slave, termios.TCSANOW, cooked)
        assert inferior.is_raw() is False
        assert inferior.write("000304", encoding="hex") == 3
        assert inferior.is_raw() is True
        assert os.read(slave, 3) == b"\x00\x03\x04"

        termios.tcsetattr(slave, termios.TCSANOW, cooked)
        inferior.ensure_mode()
        assert inferior.is_raw() is True
        termios.tcsetattr(slave, termios.TCSANOW, cooked)
        inferior.reset_cursor_and_drain()
        assert inferior.is_raw() is True
        assert inferior.set_raw(False) is False
        assert termios.tcgetattr(slave) == cooked
    finally:
        os.close(slave)
        inferior.close()
    assert inferior.is_raw() is False


def test_read_delta_preserves_raw_output(pty_output):
    inferior, slave = pty_output
    payload = b"\xc0\x7c\x88\xf7\xff\x7f\n"
    os.write(slave, payload)
    _wait_for_output(inferior, len(payload))

    result = inferior.read_delta()

    assert base64.b64decode(result["stdout_b64"]) == payload
    assert result["stdout_hex"] == result["hex_preview"] == "c07c88f7ff7f0a"
    assert result["stdout_offset"] == 0
    assert result["stdout_len"] == result["bytes_read"] == len(payload)
    assert result["stdout_truncated"] is result["truncated"] is False
    assert result["stdout_text_preview"] == "\\xc0|\\x88\\xf7\\xff\\x7f\n"
    assert "\ufffd" in result["text"]


def test_read_delta_limits_hex_and_tracks_offsets(pty_output):
    inferior, slave = pty_output
    payload = b"x" * 520 + b"tail"
    os.write(slave, payload)
    _wait_for_output(inferior, len(payload))

    first = inferior.read_delta(max_bytes=520)
    assert base64.b64decode(first["stdout_b64"]) == payload[:520]
    assert first["stdout_hex"] == "78" * 512
    assert first["stdout_text_preview"] == "x" * 512
    assert "hex_preview" not in first
    assert first["stdout_truncated"] is first["truncated"] is True

    second = inferior.read_delta()
    assert second["text"] == "tail"
    assert second["stdout_offset"] == 520
    assert second["stdout_truncated"] is False

    empty = inferior.read_delta()
    assert empty["stdout_offset"] == len(payload)
    assert empty["stdout_len"] == 0
    assert empty["stdout_b64"] == empty["stdout_hex"] == empty["stdout_text_preview"] == ""


@pytest.mark.parametrize("pty_output", [4], indirect=True)
def test_buffer_overflow_and_reset_preserve_stream_offset(pty_output):
    inferior, slave = pty_output
    os.write(slave, b"abcdef")
    _wait_for_output(inferior, 6)

    result = inferior.read_delta(max_bytes=4)
    assert result["text"] == "cdef"
    assert result["stdout_offset"] == 2
    assert result["stdout_truncated"] is True

    os.write(slave, b"old")
    _wait_for_output(inferior, 9)
    assert inferior.reset_cursor_and_drain() == 3
    assert inferior.reset_cursor_and_drain() == 0
    assert inferior.read_delta()["stdout_offset"] == 9

    os.write(slave, b"new")
    _wait_for_output(inferior, 12)
    result = inferior.read_delta()
    assert result["text"] == "new"
    assert result["stdout_offset"] == 9
    assert result["stdout_truncated"] is False


@pytest.mark.parametrize(
    ("pattern", "match"),
    [
        ({"expect_text": "[café]"}, "[café]".encode()),
        ({"expect_regex": r"begin.\d+end"}, b"begin\n42end"),
        ({"expect_b64": base64.b64encode(b"\xff\x00").decode("ascii")}, b"\xff\x00"),
    ],
    ids=["text", "regex", "base64"],
)
def test_expect_consumes_through_match_and_leaves_tail(pty_output, pattern, match):
    inferior, slave = pty_output
    prefix = b"prefix:" + match
    payload = prefix + b"tail"
    os.write(slave, payload)
    _wait_for_output(inferior, len(payload))

    result = inferior.expect(**pattern, max_bytes=1)

    assert result["matched"] is True
    assert base64.b64decode(result["stdout_b64"]) == prefix
    assert result["stdout_offset"] == 0
    assert result["stdout_len"] == len(prefix)
    assert result["stdout_truncated"] is False
    tail = inferior.read_delta()
    assert tail["text"] == "tail"
    assert tail["stdout_offset"] == len(prefix)


def test_expect_waits_for_match_split_across_writes(pty_output, monkeypatch):
    inferior, slave = pty_output
    os.write(slave, b"ready: par")
    _wait_for_output(inferior, len(b"ready: par"))
    waiting = threading.Event()
    wait = inferior._condition.wait

    def signal_wait(timeout):
        waiting.set()
        return wait(timeout)

    monkeypatch.setattr(inferior._condition, "wait", signal_wait)

    def finish_line():
        if waiting.wait(timeout=1):
            os.write(slave, b"tial")

    writer = threading.Thread(target=finish_line)
    writer.start()
    try:
        result = inferior.expect(expect_text="partial", timeout_ms=1000)
    finally:
        writer.join()
    assert waiting.is_set()
    assert result["matched"] is True
    assert result["text"] == "ready: partial"


def test_expect_timeout_returns_partial_bytes_and_leaves_tail(pty_output):
    inferior, slave = pty_output
    os.write(slave, b"\xffpart")
    _wait_for_output(inferior, 5)

    result = inferior.expect(expect_text="done", timeout_ms=20, max_bytes=3)

    assert result["matched"] is False
    assert result["timed_out"] is True
    assert base64.b64decode(result["stdout_b64"]) == b"\xffpa"
    assert result["stdout_text_preview"] == "\\xffpa"
    assert result["stdout_offset"] == 0
    assert result["stdout_truncated"] is True
    tail = inferior.expect(expect_regex="^rt$", timeout_ms=0)
    assert tail["matched"] is True
    assert tail["stdout_offset"] == 3


@pytest.mark.parametrize("patterns", [{}, {"expect_text": "x", "expect_regex": "x"}])
def test_expect_requires_one_pattern(pty_output, patterns):
    inferior, _ = pty_output
    with pytest.raises(ValueError, match="exactly one"):
        inferior.expect(**patterns)


@pytest.mark.parametrize(
    ("binary", "args", "expected"),
    [
        (
            "ld-linux-x86-64.so.2",
            ["--library-path", "/tmp/libs", "./app", "arg1"],
            ("./app", ["arg1"]),
        ),
        ("ld-linux-x86-64.so.2", ["--library-path=/tmp/libs", "./app"], ("./app", [])),
        (
            "/tmp/ld-2.39.so",
            ["--list", "--verify", "--inhibit-cache", "./app", "--list"],
            ("./app", ["--list"]),
        ),
        (
            "/tmp/ld-2.39.so",
            [
                "--preload",
                "one.so",
                "--audit=two.so",
                "--inhibit-rpath",
                "",
                "--argv0",
                "custom",
                "./app",
            ],
            ("./app", []),
        ),
        ("ld-linux-x86-64.so.2", ["--library-path"], (None, ["--library-path"])),
        ("ld-linux-x86-64.so.2", None, (None, [])),
        ("/tmp/app", ["--library-path", "/tmp/libs"], (None, ["--library-path", "/tmp/libs"])),
        (None, None, (None, [])),
    ],
)
def test_extract_loader_target(binary, args, expected):
    assert extract_loader_target(binary, args) == expected


def test_dynamic_loader_matches_only_the_basename():
    assert is_dynamic_loader(Path("/usr/lib/ld-linux-x86-64.so.2"))
    assert is_dynamic_loader(Path("/tmp/ld-2.39.so"))
    assert not is_dynamic_loader(Path("/tmp/ld-2.39.so/app"))


@pytest.mark.parametrize(
    ("soname", "valid_alias"),
    [("libcustom.so.6", True), ("../outside.so", False), ("libc.so.6", False), (None, False)],
)
def test_resolve_launch_spec_stages_missing_libc(tmp_path, monkeypatch, soname, valid_alias):
    libc = tmp_path / "libc-2.27.so"
    libc.touch()
    other = tmp_path / "other"
    other.mkdir()
    other_libc = other / "libc.so.6"
    other_libc.touch()
    stage = tmp_path / "scratch" / "libstage"
    stage.mkdir(parents=True)
    (stage / "libc.so.6").symlink_to(other_libc)
    monkeypatch.setattr(
        elf_inspect,
        "_run_tool",
        lambda *_args: f" 0x000000000000000e (SONAME) Library soname: [{soname}]" if soname else None,
    )

    loader = "/lib64/ld-linux-x86-64.so.2"
    search_path = f"{other}:{tmp_path}"
    _, _, args, effective_path, _, _ = _resolve_launch_spec(
        binary="/target", target_binary=None, ld_path=loader, library_path=search_path,
        libc_path=str(libc), args=["argument"], staging_dir=stage,
    )
    assert effective_path == f"{stage}:{search_path}"
    assert args == ["--library-path", effective_path, "/target", "argument"]
    assert (stage / "libc.so.6").resolve() == libc
    expected_names = {"libc.so.6", soname} if valid_alias else {"libc.so.6"}
    assert {link.name for link in stage.iterdir()} == expected_names
    assert all(link.is_symlink() and link.resolve() == libc for link in stage.iterdir())


def test_resolve_launch_spec_uses_first_search_directory_and_loader_options(tmp_path):
    libc = tmp_path / "libc-2.27.so"
    libc.touch()
    (tmp_path / "libc.so.6").symlink_to(libc)
    loader = "/lib64/ld-linux-x86-64.so.2"
    target_args = ["/target", "--library-path", "app-argument"]
    stage = tmp_path / "libstage"
    _, _, args, effective_path, _, _ = _resolve_launch_spec(
        binary=loader, target_binary=None, ld_path=None, library_path=None, libc_path=str(libc),
        args=[f"--library-path={tmp_path}", *target_args], staging_dir=stage,
    )
    assert effective_path == str(tmp_path)
    assert args == ["--library-path", str(tmp_path), *target_args]
    assert not stage.exists()


@pytest.mark.parametrize(
    ("loader_match", "same_libc", "applied"),
    [("mismatch", True, False), ("exact", False, False), ("exact", True, True)],
)
def test_startup_result_reports_libc_override(loader_match, same_libc, applied, tmp_path, pty_output):
    libc = tmp_path / "libc-2.27.so"
    libc.touch()
    selected_libc = tmp_path / "libc.so.6"
    if same_libc:
        selected_libc.symlink_to(libc)
    else:
        selected_libc.touch()
    note = "libc release 2.27 and loader release 2.39 differ."
    metadata = _LaunchMetadata(
        target_binary="/target",
        target_elf_info=None,
        glibc_compat={
            "selected_libc": str(selected_libc),
            "loader_match": loader_match,
            "loader_note": note if loader_match == "mismatch" else None,
        },
        libc_file=str(libc),
        launched_via_loader=True,
        libc_override_applied=True,
        auto_matched_debuginfo=None,
        libc_build_id=None,
        ld_build_id=None,
    )
    session = SimpleNamespace(
        io=pty_output[0], session_id="test", pwndbg_loaded=False, pwndbg_version=None,
    )
    result = _build_startup_result(
        session, {}, metadata, gdbinit_mode="plain_gdb", effective_follow_fork="parent",
        driver=None, requested_libc=str(libc), eff_ld_path=None, loader_match_info=None,
    )
    assert result["inferior_tty_raw"] is True
    assert result["libc_override_applied"] is result["glibc_compatibility"]["applied"] is applied
    if loader_match == "mismatch":
        assert result["warnings"] == [note]
    elif not same_libc:
        assert str(libc) in result["warnings"][0]
        assert "was not resolved as libc.so.6" in result["warnings"][0]
    else:
        assert "warnings" not in result


@pytest.fixture(scope="module")
def target_basic():
    if shutil.which("readelf") is None:
        pytest.skip("requires readelf")
    fixtures = Path(__file__).parent / "fixtures"
    subprocess.run(["make", "-C", fixtures, "bin/target_basic"], check=True)
    return fixtures / "bin/target_basic"


def test_inspect_elf_file_on_compiled_fixture(target_basic):
    result = inspect_elf_file(target_basic)

    assert result["path"] == str(target_basic.resolve())
    assert result["arch"] == "x86-64"
    assert result["elf_type"] == "DYN"
    assert int(result["entry_point"], 16) > 0
    assert is_dynamic_loader(result["interpreter"])
    assert "libc.so.6" in result["needed"]
    assert result["checksec"]["pie"] is True
    assert result["checksec"]["nx"] is True
    assert result["checksec"]["relro"] in {"Partial RELRO", "Full RELRO"}
    assert isinstance(result["checksec"]["canary"], bool)
    assert result["checksec"]["stripped"] is False


_ELF_HEADER = """ELF Header:
  Class:                             ELF64
  Data:                              2's complement, little endian
  Machine:                           Advanced Micro Devices X86-64
"""


@pytest.mark.parametrize(
    ("elf_type", "entry", "stack", "dynamic", "relro", "symbols", "expected"),
    [
        ("EXEC", "0x1000", "RWE", "", False, "", (False, False, "No RELRO", False, True)),
        ("DYN", "0x0", "RW", "", True, "", (False, True, "Partial RELRO", False, True)),
        (
            "DYN",
            "0x1000",
            "RW",
            " 0x1e (FLAGS) BIND_NOW",
            True,
            "Symbol table '.symtab' contains 2 entries:\n"
            "  1: 0000 0 FUNC GLOBAL DEFAULT UND __stack_chk_fail@GLIBC_2.4",
            (True, True, "Full RELRO", True, False),
        ),
        (
            "DYN",
            "0x1000",
            "RW",
            " 0x6ffffffb (FLAGS_1) Flags: NOW PIE",
            True,
            "  1: 0000 0 FUNC GLOBAL DEFAULT UND __stack_chk_failover",
            (True, True, "Full RELRO", False, True),
        ),
    ],
    ids=["exec", "shared-library", "bind-now", "flags-1"],
)
def test_inspect_elf_file_checksec_flags(
    tmp_path, monkeypatch, elf_type, entry, stack, dynamic, relro, symbols, expected
):
    headers = f"  GNU_STACK 0x0 0x0 0x0 0x0 0x0 {stack} 0x10\n"
    if relro:
        headers += "  GNU_RELRO 0x0 0x0 0x0 0x0 0x0 R 0x1\n"
    output = (
        f"{_ELF_HEADER}  Type: {elf_type}\n  Entry point address: {entry}\n\n"
        f"{headers}\n{dynamic}\n\n{symbols}"
    )
    monkeypatch.setattr(elf_inspect, "_run_tool", lambda *args: output)

    result = inspect_elf_file(tmp_path / "app")["checksec"]

    assert tuple(result[key] for key in ("pie", "nx", "relro", "canary", "stripped")) == expected


def test_inspect_elf_file_handles_non_elf_and_missing_readelf(tmp_path, monkeypatch):
    text = tmp_path / "plain.txt"
    text.write_text("plain text")
    invalid = inspect_elf_file(text)
    assert invalid["path"] == str(text.resolve())
    assert invalid["elf_type"] is None
    assert invalid["needed"] == []
    assert invalid["error"]

    monkeypatch.setenv("PATH", str(tmp_path))
    unavailable = inspect_elf_file(text)
    assert unavailable == invalid
    assert check_glibc_compatibility(text)["compatible"] is False


def _versions(section, *versions):
    return (
        f"Version {section} section '.gnu.version' contains {len(versions)} entries:\n"
        + "\n".join(f"  0x0010: Name: GLIBC_{version}  Flags: none" for version in versions)
    )


@pytest.mark.parametrize(("libc_version", "compatible"), [("2.9", False), ("2.10", True)])
def test_glibc_compatibility_uses_numeric_versions_from_dependencies(
    tmp_path, monkeypatch, libc_version, compatible
):
    custom = tmp_path / "custom"
    custom.mkdir()
    target, libc, libstdcpp, libgcc = (
        tmp_path / "app",
        custom / "libc.so.6",
        tmp_path / "libstdc++.so.6",
        tmp_path / "libgcc_s.so.1",
    )
    for path in (target, libc, libstdcpp, libgcc):
        path.touch()

    dependencies = {target: (libc, libstdcpp), libc: (), libstdcpp: (libgcc,), libgcc: (libc,)}
    versions = {
        target: _versions("needs", "2.8", "2.3.4"),
        libc: (
            _versions("definition", "2.2.5", libc_version, "PRIVATE")
            + "\n\n"
            + _versions("needs", "9.9")
        ),
        libstdcpp: _versions("definition", "7.7") + "\n\n" + _versions("needs", "2.9"),
        libgcc: _versions("needs", "2.10"),
    }

    def run_tool(*args):
        if args == ("ldconfig", "-p"):
            return "\n".join(f"\t{p.name} (libc6,x86-64) => {p}" for p in (libstdcpp, libgcc))
        path = args[-1]
        if args[1] == "-V":
            return versions[path]
        return (
            _ELF_HEADER
            + "\n"
            + "\n".join(
                f" 0x001 (NEEDED) Shared library: [{dep.name}]" for dep in dependencies[path]
            )
        )

    monkeypatch.setattr(elf_inspect, "_run_tool", run_tool)

    result = check_glibc_compatibility(target, f"{tmp_path / 'missing'}:{custom}")

    assert result["selected_libc"] == str(libc)
    assert result["max_required_glibc"] == "GLIBC_2.10"
    assert result["libc_max_glibc"] == f"GLIBC_{libc_version}"
    assert result["compatible"] is compatible
    if compatible:
        assert result["warnings"] == []
    else:
        assert len(result["warnings"]) == 1
        assert "GLIBC_2.10" in result["warnings"][0]
        assert "GLIBC_2.9" in result["warnings"][0]


def test_glibc_compatibility_on_compiled_fixture(target_basic):
    result = check_glibc_compatibility(target_basic)

    assert result["compatible"] is True, result["warnings"]
    assert Path(result["selected_libc"]).is_file()
    assert result["libc_max_glibc"].startswith("GLIBC_")
    assert result["max_required_glibc"].startswith("GLIBC_")


def test_list_available_libcs_bounds_depth_and_ignores_directory_symlinks(tmp_path, monkeypatch):
    root = tmp_path / "libraries"
    named = root / "2.31-0ubuntu9.9_amd64" / "lib" / "x86_64-linux-gnu"
    unnamed = root / "unnamed"
    too_deep = named / "deeper"
    outside = tmp_path / "outside"
    for directory in (named, unnamed, too_deep, outside):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "libc.so.6").touch()
    loader = named / "ld-linux-x86-64.so.2"
    loader.touch()
    (root / "linked").symlink_to(outside, target_is_directory=True)
    loop = root / "loop"
    loop.symlink_to(loop.name, target_is_directory=True)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(elf_inspect, "_SYSTEM_LIBRARY_DIRS", ())

    def run_tool(*args):
        if args == ("readelf", "-V", "-W", unnamed / "libc.so.6"):
            return _versions("definition", "2.9", "2.38")
        return None

    monkeypatch.setattr(elf_inspect, "_run_tool", run_tool)

    assert list_available_libcs([str(root), str(root), str(root / "missing"), str(loop)]) == [
        {
            "dir": str(named),
            "libc": str(named / "libc.so.6"),
            "ld": str(loader),
            "version": "2.31",
            "build_id": None,
            "debug_symbols": None,
        },
        {
            "dir": str(unnamed),
            "libc": str(unnamed / "libc.so.6"),
            "ld": None,
            "version": "2.38",
            "build_id": None,
            "debug_symbols": None,
        },
    ]


def test_list_available_libcs_on_host():
    entries = list_available_libcs()

    assert all(Path(entry["libc"]).is_file() for entry in entries)
    assert all(entry["ld"] is None or is_dynamic_loader(entry["ld"]) for entry in entries)
    host_libc = Path("/lib/x86_64-linux-gnu/libc.so.6")
    if host_libc.is_file():
        assert any(Path(entry["libc"]).samefile(host_libc) for entry in entries)
