"""Tests for lossless inferior I/O and standalone ELF inspection."""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import threading
from pathlib import Path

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
