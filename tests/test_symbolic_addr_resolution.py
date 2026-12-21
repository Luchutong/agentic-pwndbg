"""Module-scoped address expressions and their GDB bridge entry points."""

from __future__ import annotations

import subprocess
import textwrap
from collections.abc import Iterator
from pathlib import Path

import pytest

from agentic_pwndbg import protocol
from agentic_pwndbg.bridge.addr import (
    expand_symbolic_tokens,
    format_offset,
    parse_module_symbol,
    parse_symbolic_base,
    resolve_address,
)
from agentic_pwndbg.bridge.pwn_symbols import is_libc_path
from agentic_pwndbg.elf_reader import PT_LOAD, ElfFile
from agentic_pwndbg.server.manager import SessionManager
from agentic_pwndbg.server.session import GdbSession

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/usr/lib/libc.so.6", True),
        ("libc-2.27.so", True),
        ("libc_2.27.so", True),
        ("libc6_2.27.so", True),
        ("libc6-2.27.so.1 (deleted)", True),
        ("libcrypt.so", False),
        ("libcap.so.2", False),
        ("libcidn.so.1", False),
        ("libcurl.so.4", False),
        ("libc-2.27.tar.gz", False),
    ],
)
def test_is_libc_path(path: str, expected: bool) -> None:
    assert is_libc_path(path) is expected


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ("libc!malloc", ("libc", "malloc", 0)),
        (" libc!_int_malloc + 0X120 - 8 + 010 ", ("libc", "_int_malloc", 0x122)),
        ("libc!__malloc_hook-0x30", ("libc", "__malloc_hook", -0x30)),
        ("BINARY!main", ("pie", "main", 0)),
        ("exe!main+4", ("pie", "main", 4)),
        ("loader!_dl_fixup+0x10", ("ld", "_dl_fixup", 0x10)),
        ("libm.so.6!Sin", ("libm.so.6", "Sin", 0)),
        ("libpthread!pthread_create", ("libpthread", "pthread_create", 0)),
        ("libfoo-v2.so!local.constprop.0", ("libfoo-v2.so", "local.constprop.0", 0)),
        ("libc!", None),
        ("libc!malloc+0x", None),
        ("*(void**)(libc!__free_hook)", None),
        ("libc+0x4", None),
    ],
)
def test_parse_module_symbol(expr: str, expected: tuple[str, str, int] | None) -> None:
    assert parse_module_symbol(expr) == expected


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ("libc+0x945f1+0x10", ("libc", 0x94601)),
        ("heap+0x290-0x10", ("heap", 0x280)),
        ("stack - 0x18 + 4", ("stack", -20)),
        ("BINARY-32+0X10", ("pie", -16)),
        ("libc+ 9 - 010", ("libc", -1)),
        ("libc+-8", None),
        ("libc+8*2", None),
        ("some_libc+8", None),
    ],
)
def test_parse_chained_symbolic_base(expr: str, expected: tuple[str, int] | None) -> None:
    assert parse_symbolic_base(expr) == expected


def test_expand_symbolic_tokens_preserves_literals_identifiers_and_precedence() -> None:
    calls: list[tuple[str, str]] = []

    def resolve(module: str, symbol: str) -> int:
        calls.append((module, symbol))
        return 0x3450

    expr = r"""*(void**)(LIBC!__free_hook) + 2 * libc + 0x10 + binary + $libc + libc_size + obj.libc + obj->libc + ns::libc + "libc!\"malloc" + 'pie!main'"""
    expanded = expand_symbolic_tokens(expr, {"libc": 0x1000, "pie": 0x2000}, resolve)
    assert expanded == r"""*(void**)(0x3450) + 2 * 0x1000 + 0x10 + binary + $libc + libc_size + obj.libc + obj->libc + ns::libc + "libc!\"malloc" + 'pie!main'"""
    assert calls == [("libc", "__free_hook")]
    assert expand_symbolic_tokens("*(unsigned long*)(libc+0x3ebc30)", {"libc": 0x1000}, resolve) == (
        "*(unsigned long*)(0x1000+0x3ebc30)"
    )


def test_expand_preserves_bare_base_alias_identifiers() -> None:
    bases = {"stack": 0x2000, "heap": 0x3000}
    expr = "sizeof(stack) + stack[0] + sizeof(heap) + (heap+0x290) + (stack - 18)"
    assert expand_symbolic_tokens(expr, bases) == (
        "sizeof(stack) + stack[0] + sizeof(heap) + (0x3000+0x290) + (0x2000 - 18)"
    )
    assert expand_symbolic_tokens("stack + count + heap-0xinvalid", bases) == (
        "stack + count + heap-0xinvalid"
    )
    assert resolve_address("stack", bases) == 0x2000


def test_resolve_address_delegates_only_compound_expressions() -> None:
    symbols = {("libc", "malloc"): 0x1100, ("pie", "main"): 0x2000}
    evaluated: list[str] = []

    def resolve(module: str, symbol: str) -> int | None:
        return symbols.get((module, symbol))

    def gdb_eval(expr: str) -> int:
        evaluated.append(expr)
        return 0x1234

    bases = {"libc": 0x1000, "heap": 0x3000}
    assert resolve_address("libc!malloc+0x18-8", bases, gdb_eval, symbol_resolver=resolve) == 0x1110
    assert resolve_address("heap+64-0x10", bases, gdb_eval, symbol_resolver=resolve) == 0x3030
    assert evaluated == []
    assert resolve_address("*(void **)(binary!main+8) + libc", bases, gdb_eval, symbol_resolver=resolve) == 0x1234
    assert evaluated == ["*(void **)(0x2000+8) + libc"]
    assert resolve_address("$pc + 4", bases, gdb_eval) == 0x1234
    assert evaluated[-1] == "$pc + 4"


@pytest.mark.parametrize(
    ("expr", "error"),
    [
        ("missing!malloc", "symbol 'malloc' in module 'missing'.*not mapped"),
        ("(libc!missing)", "symbol 'missing' in module 'libc'.*unavailable"),
        ("heap+8", "Base address for 'heap' is not available"),
    ],
)
def test_unresolved_addresses_report_scope(expr: str, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        resolve_address(expr, {}, lambda text: pytest.fail(text), symbol_resolver=lambda *_: None)


def test_format_offset_prefers_only_the_matching_alias() -> None:
    bases = {"pie": 0x1000, "heap": 0x3000, "stack": 0x4000, "libc": 0x5000, "ld": 0x8000}
    mappings = [
        {"start": 0x1000, "end": 0x2000, "base": 0x1000, "objfile": "/tmp/app"},
        {"start": 0x3000, "end": 0x4000, "base": 0x3000, "objfile": "[heap]"},
        {"start": 0x4000, "end": 0x5000, "base": 0x4000, "objfile": "[stack]"},
        {"start": 0x6000, "end": 0x7000, "base": 0x5000, "objfile": "/lib/libc.so.6"},
        {"start": 0x7000, "end": 0x8000, "base": 0x7000, "objfile": "/lib/libm.so.6"},
        {"start": 0x8000, "end": 0x9000, "base": 0x8000, "objfile": "/lib/ld-linux.so.2"},
    ]
    assert format_offset(0x1004, bases, mappings) == "pie+0x4"
    assert format_offset(0x3010, bases, mappings) == "heap+0x10"
    assert format_offset(0x4020, bases, mappings) == "stack+0x20"
    assert format_offset(0x6100, bases, mappings) == "libc+0x1100"
    assert format_offset(0x7010, bases, mappings) == "libm.so.6+0x10"
    assert format_offset(0x8008, bases, mappings) == "ld+0x8"
    assert format_offset(0x2500, bases, mappings) == "0x2500"


@pytest.fixture(scope="module")
def build_fixtures() -> None:
    subprocess.run(["make", "-C", str(FIXTURES_DIR), "all"], check=True)


@pytest.fixture()
def manager(build_fixtures: None) -> Iterator[SessionManager]:
    mgr = SessionManager()
    try:
        yield mgr
    finally:
        mgr.close_all()


def start_target(manager: SessionManager, target: Path, breakpoint: str | None = None) -> GdbSession:
    started = manager.create_session(mode="launch", binary=str(target), gdbinit_mode="plain_gdb")
    assert started["ok"], started
    session = manager.get_session(started["session_id"])
    if breakpoint:
        added = session.call(protocol.METHOD_BREAKPOINTS, {"action": "add", "specs": [{"location": breakpoint}]})
        assert added["ok"], added
    stop = session.call(
        protocol.METHOD_RUN, {"action": "run" if breakpoint else "start", "profile": "minimal"},
        timeout_ms=10000, interrupt_on_timeout=True,
    )
    assert stop["ok"] and stop["alive"] and stop["stop_reason"] == "breakpoint", stop
    return session


def _run_embedded_gdb(tmp_path: Path, body: str, executable: Path | None = None) -> None:
    script = tmp_path / "check_addresses.py"
    script.write_text(
        textwrap.dedent(f"""\
        import sys
        import gdb
        sys.path.insert(0, {str(FIXTURES_DIR.parents[1] / "src")!r})
        from agentic_pwndbg.bridge.handlers import BridgeDispatcher, BridgeState
        from agentic_pwndbg.bridge import pwndbg_adapter as pwn
        """)
        + textwrap.dedent(body)
        + '\nprint("module resolution verified")\n',
        encoding="utf-8",
    )
    command = ["gdb", "-nx", "-batch", "-x", str(script)]
    if executable is not None:
        command.append(str(executable))
    result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0 and "module resolution verified" in result.stdout, result.stderr


def test_embedded_gdb_tls_uses_thread_address_or_reports_a_clear_error(tmp_path: Path) -> None:
    library = tmp_path / "libc-tls.so"
    debug = tmp_path / "libc-tls.so.debug"
    subprocess.run(
        ["gcc", "-g", "-shared", "-fPIC", "-x", "c", "-", "-o", str(library)],
        input=(
            "__thread int public_tls = 1;\n"
            '__attribute__((visibility("hidden"))) __thread int hidden_tls = 2;\n'
        ),
        text=True,
        check=True,
    )
    subprocess.run(["objcopy", "--only-keep-debug", str(library), str(debug)], check=True)
    subprocess.run(["objcopy", "--strip-all", str(library)], check=True)
    _run_embedded_gdb(tmp_path, f"""\
        from types import SimpleNamespace

        path = {str(library)!r}
        state = BridgeState()
        state.libc_debuginfo_path = {str(debug)!r}
        dispatcher = BridgeDispatcher(state)
        bases = {{"libc": 0x70000000}}
        mappings = [{{"start": bases["libc"], "end": bases["libc"] + 0x10000, "offset": 0, "objfile": path}}]
        elf = pwn.get_local_elf(path, local=True)
        assert elf.resolve_symbol("public_tls").type == 6
        assert elf.resolve_symbol("hidden_tls") is None
        assert pwn.get_local_elf(state.libc_debuginfo_path, local=True).resolve_symbol("hidden_tls").type == 6

        for name in ("public_tls", "hidden_tls"):
            try:
                dispatcher._resolve_addr(f"libc!{{name}}", mappings, bases)
            except ValueError as exc:
                assert str(exc) == (
                    f"Symbol 'libc!{{name}}' is thread-local (STT_TLS) and cannot be resolved from static ELF offset"
                )
            else:
                raise AssertionError("TLS offset was treated as a module-relative address")

        pwn.fb.is_process_alive = lambda: True
        thread_addr = 0x60000000
        symbol = SimpleNamespace(value=lambda: SimpleNamespace(address=thread_addr))
        other_module = SimpleNamespace(
            owner=None, filename="/unrelated/lib.so",
            lookup_global_symbol=lambda name: SimpleNamespace(value=lambda: SimpleNamespace(address=1)),
        )
        loaded_module = SimpleNamespace(
            owner=None, filename=path, lookup_global_symbol=lambda name: symbol,
        )
        gdb.objfiles = lambda: [other_module, loaded_module]
        assert dispatcher._resolve_addr("libc!public_tls+4", mappings, bases) == thread_addr + 4
        """)


def test_embedded_gdb_deleted_mapping_ignores_replacement_elf_and_debuginfo(
    build_fixtures: None, tmp_path: Path,
) -> None:
    replacement = tmp_path / "libc-replaced.so"
    executable = FIXTURES_DIR / "bin" / "target_interactive"
    replacement.symlink_to(executable)
    _run_embedded_gdb(tmp_path, f"""\
        path = {str(replacement)!r}
        deleted_path = path + " (deleted)"
        elf = pwn.get_local_elf(path, local=True)
        assert elf.resolve_symbol("process_input") is not None
        state = BridgeState()
        state.libc_debuginfo_path = path
        state.main_arena_addr_expr = "libc+0x40"
        dispatcher = BridgeDispatcher(state)
        bases = {{"libc": 0x70000000}}
        mapping = {{
            "start": bases["libc"], "end": bases["libc"] + 0x10000, "base": bases["libc"],
            "offset": 0, "objfile": deleted_path, "perms": "rw-p",
        }}
        def reject_elf_read(*args):
            raise AssertionError(f"Unexpected ELF read: {{args}}")
        pwn._read_elf = reject_elf_read
        assert pwn.get_local_elf(deleted_path, local=True) is None
        assert pwn.get_libc_debuginfo(deleted_path, None, local=True, debug_path=path) is None
        dispatcher._maybe_load_libc_debuginfo([mapping])
        assert state.libc_debuginfo_loaded_base is None
        assert dispatcher._resolve_module_symbol("libc", "process_input", [mapping], bases) is None
        assert dispatcher._resolve_module_symbol("libc", "main_arena", [mapping], bases) is None
        assert pwn.get_libc_info([mapping])["build_id"] is None
        pwn.get_vmmap = lambda: [mapping]
        assert pwn._libc_rw_segments_and_malloc_hook() == ([(mapping["start"], mapping["end"])], None)

        addr = int(gdb.parse_and_eval("&process_input"))
        mapping.update(start=addr, end=addr + 1, base=addr)
        assert dispatcher._resolve_module_symbol("libc", "process_input", [mapping], bases) == addr
        mapping.update(start=addr - 1, end=addr, base=addr - 1)
        assert dispatcher._resolve_module_symbol("libc", "process_input", [mapping], bases) is None
        """, executable)


def test_embedded_gdb_formats_pre_run_executable_breakpoints(
    build_fixtures: None, tmp_path: Path,
) -> None:
    _run_embedded_gdb(tmp_path, """\
        import shlex

        dispatcher = BridgeDispatcher(BridgeState())
        assert not pwn.fb.is_process_alive() and pwn.get_vmmap() == []
        assert dispatcher._format_location_for_gdb("pie!main") == "main"
        main = int(gdb.parse_and_eval("&main"))
        for expr, offset in (("binary!main+0x10-4", 12), ("exe!main-2", -2)):
            location = dispatcher._format_location_for_gdb(expr)
            assert location.startswith("*") and "main" in location
            bp = gdb.Breakpoint(location)
            assert bp.locations[0].address == main + offset
        result = dispatcher.handle_breakpoints({"action": "add", "specs": [{"location": "pie!main"}]})
        assert result["added"][0]["location"] == "main"
        addresses = {bp.number: bp.locations[0].address for bp in gdb.breakpoints()}
        executable = shlex.quote(gdb.current_progspace().filename)
        gdb.execute(f"symbol-file -o 0x100000 {executable}", to_string=True)
        for bp in gdb.breakpoints():
            assert bp.locations[0].address == addresses[bp.number] + 0x100000
        """, FIXTURES_DIR / "bin" / "target_interactive")


def test_embedded_gdb_module_resolution_with_separate_debuginfo(
    build_fixtures: None, tmp_path: Path
) -> None:
    executable = tmp_path / "target_nonpie"
    subprocess.run(
        ["gcc", "-g", "-no-pie", str(FIXTURES_DIR / "target_interactive.c"), "-x", "c", "-", "-o", str(executable)],
        input="void *stack[2] = {(void *)0x1234, (void *)0x5678};\n",
        text=True,
        check=True,
    )
    executable_base = min(seg.vaddr for seg in ElfFile.from_path(executable).segments if seg.type == PT_LOAD)
    fixture = FIXTURES_DIR / "bin" / "target_heap"
    library = tmp_path / "libc-fixture.so"
    debug = tmp_path / "libc-fixture.so.debug"
    subprocess.run(["objcopy", "--strip-all", str(fixture), str(library)], check=True)
    subprocess.run(["objcopy", "--only-keep-debug", str(fixture), str(debug)], check=True)
    expected_pie_offset = ElfFile.from_path(fixture).resolve_symbol("heap_inspect_point").value
    _run_embedded_gdb(tmp_path, f"""\
        import os

        state = BridgeState()
        state.target_binary = {str(executable)!r}
        state.libc_debuginfo_path = {str(debug)!r}
        dispatcher = BridgeDispatcher(state)
        libc_path = {str(library)!r}
        elf = pwn.get_local_elf(libc_path, local=True)
        assert elf.resolve_symbol("heap_inspect_point") is None
        assert pwn.get_local_elf(libc_path, local=True) is elf
        stat = os.stat(libc_path)
        os.utime(libc_path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
        assert pwn.get_local_elf(libc_path, local=True) is not elf

        bases = {{"pie": {executable_base}, "libc": 0x70000000, "stack": 0x80000000}}
        mappings = [
            {{"start": bases["pie"], "end": bases["pie"] + 0x10000, "offset": 0,
              "objfile": state.target_binary}},
            {{"start": bases["libc"], "end": bases["libc"] + 0x10000, "offset": 0,
              "objfile": libc_path}},
        ]
        assert dispatcher._resolve_addr("pie!main", mappings, bases) == int(gdb.parse_and_eval("&main"))
        mappings[0]["offset"] = -1  # Force the ET_EXEC load-bias fallback.
        assert dispatcher._resolve_addr("exe!main", mappings, bases) == int(gdb.parse_and_eval("&main"))
        assert dispatcher._resolve_addr("libc!heap_inspect_point", mappings, bases) == (
            bases["libc"] + {expected_pie_offset}
        )
        assert dispatcher._resolve_addr("FIXTURE!heap_inspect_point", mappings, bases) == (
            bases["libc"] + {expected_pie_offset}
        )
        assert dispatcher._resolve_module_symbol("libc", "process_input", mappings, bases) is None

        state.main_arena_addr_expr = "libc+0x800"
        assert dispatcher._resolve_addr("libc!main_arena+8", mappings, bases) == bases["libc"] + 0x808
        state.discovered_main_arena = (bases["libc"], bases["libc"] + 0x900)
        assert dispatcher._resolve_addr("libc!main_arena", mappings, bases) == bases["libc"] + 0x900
        state.session_mode = "remote"
        assert dispatcher._resolve_module_symbol("libc", "heap_inspect_point", mappings, bases) is None

        state.session_mode = "launch"
        pwn.get_vmmap = lambda: mappings
        dispatcher._get_bases = lambda vmmap: bases
        main = int(gdb.parse_and_eval("&main"))
        expected_location = f"pie+{{hex(main - bases['pie'])}}"
        memory = dispatcher.handle_inspect_memory({{"mode": "raw", "address": "pie!main", "size": 8}})
        assert memory["address"] == hex(main) and memory["symbolic"] == expected_location
        assert memory["nearest_symbol"] == "main"
        bps = dispatcher.handle_breakpoints({{"action": "add", "specs": [{{"location": "(pie!main)"}}]}})
        assert bps["added"][0]["resolved_addr"] == hex(main)
        assert bps["breakpoints"][0]["symbolic"] == expected_location
        word_type = "unsigned int" if gdb.lookup_type("void").pointer().sizeof == 4 else "unsigned long"
        assert dispatcher._format_location_for_gdb("pie!main", mappings, bases, watch=True) == (
            f"*({{word_type}}*){{hex(main)}}"
        )
        assert dispatcher._format_location_for_gdb("*(int*)0x400000", watch=True) == "*(int*)0x400000"
        evaluate = dispatcher.handle_eval_batch({{"expressions": [
            "u64(pie!main)", "sym('pie!main')", "sizeof(stack)", "sym('pie!main') + stack[0]",
        ]}})
        word = int.from_bytes(bytes.fromhex(memory["bytes_hex"]), memory["endian"])
        assert evaluate["results"]["u64(pie!main)"]["value"] == word
        assert evaluate["results"]["sym('pie!main')"]["value"] == main
        assert evaluate["results"]["sizeof(stack)"]["value"] == 2 * gdb.lookup_type("void").pointer().sizeof
        assert evaluate["results"]["sym('pie!main') + stack[0]"]["value"] == main + 0x1234

        execute = gdb.execute
        gdb.execute = lambda command, **kwargs: None if command == "attach 123" else execute(command, **kwargs)
        pwn.fb.get_pc = lambda: main
        attach = dispatcher.handle_init_target({{"mode": "attach", "pid": 123}})
        assert attach["pc"] == hex(main) and attach["location"] == expected_location
        assert attach["inferior_state"] == "paused" and attach["bases"]["pie"] == hex(bases["pie"])
        """, executable)


def test_gdb_memory_breakpoints_and_eval_in_module_scope(manager: SessionManager) -> None:
    target = FIXTURES_DIR / "bin" / "target_heap"
    session = start_target(manager, target, "heap_inspect_point")
    layout = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "bases"})
    bases = {key: int(value, 16) for key, value in layout["bases"].items()}
    libc = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "libc"}, apply_budget=False)
    assert libc["ok"] and libc["loaded"], libc
    libc_elf = ElfFile.from_path(libc["path"])
    main_offset = ElfFile.from_path(target).resolve_symbol("main").value
    malloc_offset = libc_elf.resolve_symbol("malloc").value
    free_offset = libc_elf.resolve_symbol("free").value

    for expr, alias, offset in (
        ("libc!malloc+0x4", "libc", malloc_offset + 4),
        ("pie!main", "pie", main_offset),
        ("(unsigned long)(exe!main)", "pie", main_offset),
    ):
        raw = session.call(protocol.METHOD_INSPECT_MEMORY, {"mode": "raw", "address": expr, "size": 8})
        assert raw["ok"], raw
        assert raw["address"] == hex(bases[alias] + offset)
        assert raw["symbolic"] == f"{alias}+{hex(offset)}"

    for mode in ("telescope", "hexdump", "disasm"):
        memory = session.call(
            protocol.METHOD_INSPECT_MEMORY, {"mode": mode, "address": "binary!main", "count": 2, "size": 8},
        )
        assert memory["ok"], memory
        assert memory["symbolic"] == f"pie+{hex(main_offset)}"
        assert memory["nearest_symbol"] == "main"

    breakpoints = session.call(
        protocol.METHOD_BREAKPOINTS,
        {"action": "add", "specs": [{"location": "libc!malloc+0x4"}, {"location": "pie!main+0x4"}]},
    )
    assert breakpoints["ok"], breakpoints
    listing = {item["id"]: item for item in breakpoints["breakpoints"]}
    for item, alias, offset in zip(
        breakpoints["added"], ("libc", "pie"), (malloc_offset + 4, main_offset + 4), strict=True,
    ):
        assert item["location"] == f"*{hex(bases[alias] + offset)}"
        assert item["resolved_addr"] == hex(bases[alias] + offset)
        assert item["symbolic"] == f"{alias}+{hex(offset)}"
        assert listing[item["id"]]["symbolic"] == item["symbolic"]

    malloc_bytes = session.call(
        protocol.METHOD_INSPECT_MEMORY, {"mode": "raw", "address": "libc!malloc", "size": 8},
    )
    expressions = ["u64(libc!malloc)", "sym('libc!free')", "*(unsigned long long*)(libc!malloc)"]
    evaluate = session.call(protocol.METHOD_EVAL_BATCH, {"expressions": expressions})
    assert all(result["ok"] for result in evaluate["results"].values()), evaluate
    malloc_word = int.from_bytes(bytes.fromhex(malloc_bytes["bytes_hex"]), malloc_bytes["endian"])
    assert [evaluate["results"][expr]["value"] for expr in expressions] == [
        malloc_word, bases["libc"] + free_offset, malloc_word,
    ]

    addr_info = session.call(
        protocol.METHOD_INSPECT_LAYOUT,
        {"view": "addr_info", "addresses": ["libc!free", "libc!heap_inspect_point", "missing!malloc"]},
    )
    free, wrong_module, missing_module = addr_info["results"]
    assert free["addr"] == hex(bases["libc"] + free_offset)
    assert "libc" in wrong_module["error"] and "heap_inspect_point" in wrong_module["error"]
    assert "missing" in missing_module["error"]

    assert {"malloc", "free", "environ"} <= libc["symbols"].keys()
    libc_end = bases["libc"] + max(seg.vaddr + seg.memsz for seg in libc_elf.segments if seg.type == PT_LOAD)
    for name, symbol in libc["symbols"].items():
        addr = int(symbol["addr"], 16)
        assert bases["libc"] <= addr < libc_end, name
        assert int(symbol["offset"], 16) == addr - bases["libc"]
        if (elf_symbol := libc_elf.resolve_symbol(name)) is not None:
            assert symbol["source"] in ("symtab", "dynsym")
            assert addr == bases["libc"] + elf_symbol.value


def test_gdb_symbolic_watchpoint_is_a_memory_watchpoint(manager: SessionManager) -> None:
    session = start_target(manager, FIXTURES_DIR / "bin" / "target_heap", "heap_inspect_point")
    layout = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "bases"})
    heap_base = int(layout["bases"]["heap"], 16)
    args = session.call(protocol.METHOD_EVAL_BATCH, {"expressions": ["(unsigned long)b"]})
    buffer_addr = args["results"]["(unsigned long)b"]["value"]
    watched = session.call(
        protocol.METHOD_BREAKPOINTS,
        {
            "action": "add",
            "specs": [{"kind": "watch", "location": f"heap+{hex(buffer_addr - heap_base)}"}],
        },
    )
    assert watched["ok"], watched
    watchpoint = watched["added"][0]
    assert watchpoint["location"] in {f"*({word_type}*){hex(buffer_addr)}" for word_type in ("unsigned int", "unsigned long")}
    listed = session.call(protocol.METHOD_EXEC_RAW, {"command": "info breakpoints"})
    assert "hw watchpoint" in listed["output"]
    stop = session.call(
        protocol.METHOD_RUN, {"action": "continue", "profile": "minimal"},
        timeout_ms=10000, interrupt_on_timeout=True,
    )
    assert stop["ok"] and watchpoint["id"] in stop.get("bp_ids", []), stop


def test_gdb_run_until_and_trace_with_module_symbols(manager: SessionManager) -> None:
    session = start_target(manager, FIXTURES_DIR / "bin" / "target_interactive")
    target = session.call(protocol.METHOD_INSPECT_LAYOUT, {"view": "addr_info", "addresses": ["libc!setvbuf", "libc!puts"]})
    setvbuf, puts = [entry["addr"] for entry in target["results"]]
    stop = session.call(
        protocol.METHOD_RUN, {"action": "continue", "until_pc": "libc!setvbuf", "profile": "minimal"},
        timeout_ms=10000, interrupt_on_timeout=True,
    )
    assert stop["ok"] and stop["pc"] == setvbuf, stop
    trace = session.call(
        protocol.METHOD_TRACE, {"locations": ["libc!puts"], "max_hits": 1},
        timeout_ms=10000, interrupt_on_timeout=True,
    )
    assert trace["ok"] and trace["hit_count"] == 1, trace
    assert trace["hits"][0]["pc"] == puts


def test_gdb_live_eval_tcache_and_main_arena_in_plain_gdb(manager: SessionManager) -> None:
    """Real GDB session without pwndbg resolves libc!main_arena, libc!tcache, &main_arena, and &tcache."""
    started = manager.create_session(
        mode="launch",
        binary=str(FIXTURES_DIR / "bin" / "target_heap"),
        gdbinit_mode="plain_gdb",
        breakpoints=[{"location": "heap_inspect_point"}],
        auto_run="run",
    )
    assert started["ok"] is True, started
    session = manager.get_session(started["session_id"])

    summary = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "summary"})
    tcache = session.call(protocol.METHOD_INSPECT_HEAP, {"view": "tcache"})
    assert summary["ok"] and summary.get("main_arena"), summary
    assert tcache["ok"] and tcache["tcache"]["found"], tcache

    ev = session.call(
        protocol.METHOD_EVAL_BATCH,
        {
            "expressions": [
                "&main_arena",
                "&tcache",
                "tcache",
                "libc!main_arena",
                "libc!tcache",
                "u64(libc!tcache)",
                "heap!tcache",
            ]
        },
    )
    res = ev["results"]
    assert all(entry["ok"] for entry in res.values()), ev
    expected_arena = int(summary["main_arena"], 16)
    expected_tcache = int(tcache["tcache"]["struct_addr"], 16)
    assert res["libc!main_arena"]["value"] == expected_arena
    assert res["heap!tcache"]["value"] == expected_tcache
    # When libc debuginfo + libthread_db are present, libc!tcache is the TLS slot pointing to struct_addr;
    # on stripped libc without TLS, it falls back directly to struct_addr.
    assert (
        res["libc!tcache"]["value"] == expected_tcache
        or res["u64(libc!tcache)"]["value"] == expected_tcache
    )


def test_embedded_gdb_stripped_eval_and_tcache_fallbacks(
    build_fixtures: None, tmp_path: Path
) -> None:
    """eval_batch and module!symbol resolve main_arena, tcache, and ELF exports when GDB symbols are absent."""
    executable = FIXTURES_DIR / "bin" / "target_interactive"
    _run_embedded_gdb(tmp_path, f"""\
        from agentic_pwndbg.bridge import pwn_symbols

        state = BridgeState()
        state.target_binary = {str(executable)!r}
        dispatcher = BridgeDispatcher(state)
        bases = {{"pie": 0x400000, "libc": 0x70000000, "heap": 0x555555559000}}
        libc_path = "/tmp/fake-stripped/libc-2.27.so"
        mappings = [
            {{"start": bases["libc"], "end": bases["libc"] + 0x20000, "base": bases["libc"], "offset": 0, "perms": "rw-p", "objfile": libc_path}},
            {{"start": bases["heap"], "end": bases["heap"] + 0x21000, "base": bases["heap"], "offset": 0, "perms": "rw-p", "objfile": "[heap]"}},
        ]
        fake_arena = bases["libc"] + 0x1040
        fake_tcache = bases["heap"] + 0x10
        fake_hook = bases["libc"] + 0x1030

        state.discovered_main_arena = (bases["libc"], fake_arena)
        dispatcher._discover_tcache_struct_live = lambda _m: fake_tcache
        pwn.get_vmmap = lambda: mappings
        dispatcher._get_bases = lambda _m: bases

        # 1. libc!main_arena, libc!tcache, heap!tcache all resolve cleanly
        assert dispatcher._resolve_addr("libc!main_arena", mappings, bases) == fake_arena
        assert dispatcher._resolve_addr("libc!tcache", mappings, bases) == fake_tcache
        assert dispatcher._resolve_addr("heap!tcache+0x8", mappings, bases) == fake_tcache + 8

        # 2. ThreadLocalSymbolError for `tcache` falls back to tcache_fallback, while `errno` still raises
        orig_elf_sym = pwn.module_elf_symbol
        def fake_elf_sym(name, elf, bias, start, end, *, module_key):
            if name in ("tcache", "errno"):
                raise pwn.ThreadLocalSymbolError(f"TLS {{name}}")
            if name == "__malloc_hook":
                return (fake_hook, "dynsym")
            return None
        pwn.module_elf_symbol = fake_elf_sym
        pwn.module_tls_symbol = lambda name, path: None
        try:
            assert dispatcher._resolve_addr("libc!tcache", mappings, bases) == fake_tcache
            try:
                dispatcher._resolve_addr("libc!errno", mappings, bases)
            except ValueError as exc:
                assert "TLS errno" in str(exc)
            else:
                raise AssertionError("Non-tcache TLS symbol should still raise")

            # 3. eval_batch fallback resolves &main_arena, &tcache, tcache, &__malloc_hook, and helpers
            ev = dispatcher.handle_eval_batch({{"expressions": [
                "&main_arena",
                "&main_arena+0x60",
                "&tcache",
                "tcache",
                "&__malloc_hook",
                "sym('main_arena')",
                "sym('tcache')",
                "sym('__malloc_hook')",
            ]}})
            res = ev["results"]
            assert res["&main_arena"]["ok"] and res["&main_arena"]["int"] == fake_arena
            assert res["&main_arena+0x60"]["ok"] and res["&main_arena+0x60"]["int"] == fake_arena + 0x60
            assert res["&tcache"]["ok"] and res["&tcache"]["int"] == fake_tcache
            assert res["tcache"]["ok"] and res["tcache"]["int"] == fake_tcache
            assert res["&__malloc_hook"]["ok"] and res["&__malloc_hook"]["int"] == fake_hook
            assert res["sym('main_arena')"]["ok"] and res["sym('main_arena')"]["int"] == fake_arena
            assert res["sym('tcache')"]["ok"] and res["sym('tcache')"]["int"] == fake_tcache
            assert res["sym('__malloc_hook')"]["ok"] and res["sym('__malloc_hook')"]["int"] == fake_hook

            # 4. inspect_layout(view="libc") includes heuristically discovered main_arena
            libc_info = dispatcher.handle_inspect_layout({{"view": "libc"}})
            assert libc_info["symbols"]["main_arena"]["addr"] == hex(fake_arena)
            assert libc_info["symbols"]["main_arena"]["source"] == "heuristic_nosym"
        finally:
            pwn.module_elf_symbol = orig_elf_sym
        """)
