"""Unit tests for gadget query engine, cache, validation and verification helpers."""

from __future__ import annotations

import gzip
import json
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agentic_pwndbg.elf_reader import ElfFile
from agentic_pwndbg.server.gadgets import cache, find_gadgets, query
from agentic_pwndbg.server.gadgets.service import _verify_rows

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FIXTURE_ELF = FIXTURES_DIR / "bin" / "gadget_blob"


@pytest.fixture(scope="module", autouse=True)
def build_fixtures() -> None:
    subprocess.run(["make", "-C", str(FIXTURES_DIR), "all"], check=True)


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTIC_PWNDBG_CACHE_DIR", str(tmp_path / "gadget-cache"))
    cache.clear_memory_cache()
    yield
    cache.clear_memory_cache()


def _entry(**overrides: Any) -> dict[str, Any]:
    base = {
        "offsets": [0x100],
        "bytes": "5fc3",
        "asm": "pop rdi ; ret",
        "length": 2,
        "depth": 2,
        "terminator": "ret",
        "stack_delta": 16,
        "reads_memory": False,
        "writes_memory": False,
        "regs_read": ["rsp"],
        "regs_write": ["rdi", "rsp"],
        "has_branch": False,
        "has_endbr64": False,
        "tags": ["pop_final:rdi", "pop_reg:rdi", "ret"],
        "unknown_effects": False,
    }
    base.update(overrides)
    return base


def test_cache_roundtrip_invalidation_and_no_absolute_addresses(tmp_path: Path) -> None:
    elf = ElfFile.from_path(FIXTURE_ELF)
    cache_root = Path(tmp_path / "gadget-cache")
    g1, meta1 = cache.load_or_build(elf, depth=4, policy=("ret", "syscall"))
    assert meta1["built"] is True and meta1["hit"] is False
    assert meta1["build_depth"] == 4
    files = list(cache_root.glob("*.json.gz"))
    assert len(files) == 1

    with gzip.open(files[0], "rt", encoding="utf-8") as fh:
        payload = json.load(fh)
    dumped = json.dumps(payload)
    assert "addr" not in dumped
    assert payload["file_sha256"] and payload["capstone_version"]
    assert payload["gadgets"][0]["offsets"]

    # Disk cache hit after clearing the in-process cache.
    cache.clear_memory_cache()
    g2, meta2 = cache.load_or_build(elf, depth=4, policy=("ret", "syscall"))
    assert meta2["hit"] is True and meta2["built"] is False
    assert len(g2) == len(g1)

    # Different depth tier builds a separate index.
    _, meta3 = cache.load_or_build(elf, depth=5, policy=("ret", "syscall"))
    assert meta3["build_depth"] == 6 and meta3["built"] is True

    # Different terminator policy (JOP opt-in) uses an independent cache key/build.
    _, meta_policy = cache.load_or_build(elf, depth=4, policy=("ret", "call"))
    assert meta_policy["built"] is True and meta_policy["cache_path"] != meta1["cache_path"]

    # Corrupt cache file triggers a clean rebuild.
    for f in cache_root.glob("*.json.gz"):
        f.write_bytes(b"corrupt")
    cache.clear_memory_cache()
    g4, meta4 = cache.load_or_build(elf, depth=4, policy=("ret", "syscall"))
    assert meta4["built"] is True and len(g4) == len(g1)


def test_presets_on_fixture() -> None:
    r = find_gadgets(None, path=str(FIXTURE_ELF), preset="pop_rdi", detailed=True)
    assert r["ok"] is True and r["total_matched"] == 5
    plain = next(g for g in r["gadgets"] if g["asm"] == "pop rdi ; ret")
    assert plain["stack_delta"] == 16
    assert plain["also_at_count"] >= 2
    assert plain["also_at"]
    assert "pop_final:rdi" in plain["tags"]

    r = find_gadgets(None, path=str(FIXTURE_ELF), preset="pop_rsi")
    assert [g["asm"] for g in r["gadgets"]] == ["pop rsi ; pop r15 ; ret"]

    r = find_gadgets(None, path=str(FIXTURE_ELF), preset="syscall")
    assert sorted(g["asm"] for g in r["gadgets"]) == ["syscall", "syscall ; ret"]

    r = find_gadgets(None, path=str(FIXTURE_ELF), preset="pivot")
    asms = {g["asm"] for g in r["gadgets"]}
    assert "leave ; ret" in asms
    assert "mov rsp, rdx ; ret" in asms
    assert "xchg rsp, rax ; ret" in asms

    r = find_gadgets(None, path=str(FIXTURE_ELF), preset="write_mem")
    asms = {g["asm"] for g in r["gadgets"]}
    assert "mov qword ptr [rdi], rsi ; ret" in asms


def test_asm_regex_and_pagination() -> None:
    r = find_gadgets(None, path=str(FIXTURE_ELF), asm="pop rdi ; ret")
    # Exact template ignores a leading endbr64, so both encodings match.
    assert r["total_matched"] == 2
    assert {g["asm"] for g in r["gadgets"]} == {"pop rdi ; ret", "endbr64 ; pop rdi ; ret"}
    assert all(g["terminator"] == "ret" for g in r["gadgets"])

    r_expanded = find_gadgets(None, path=str(FIXTURE_ELF), asm="pop rdi ; ret", unique=False)
    assert r_expanded["total_matched"] > r["total_matched"]
    offsets = [g["offset"] for g in r_expanded["gadgets"]]
    assert len(offsets) == len(set(offsets))

    r_regex = find_gadgets(None, path=str(FIXTURE_ELF), regex=r"^lea .* ; ret$", detailed=True)
    assert [g["asm"] for g in r_regex["gadgets"]] == [
        "lea rax, [rdi + 0x10] ; ret",
        "lea eax, [rdi + 0x10] ; ret",
    ]

    empty = find_gadgets(None, path=str(FIXTURE_ELF), asm="pop rdi ; ret", regex="pop rsi")
    assert empty["total_matched"] == 0
    assert "hint" in empty

    page1 = find_gadgets(None, path=str(FIXTURE_ELF), preset="pop_rdi", limit=2, offset=0)
    page2 = find_gadgets(None, path=str(FIXTURE_ELF), preset="pop_rdi", limit=2, offset=2)
    page3 = find_gadgets(None, path=str(FIXTURE_ELF), preset="pop_rdi", limit=2, offset=4)
    assert page1["returned"] == 2 and page1["has_more"] is True
    assert page2["returned"] == 2 and page2["has_more"] is True
    assert page3["returned"] == 1 and page3["has_more"] is False
    ids = [g["asm"] for g in page1["gadgets"] + page2["gadgets"] + page3["gadgets"]]
    assert len(ids) == 5 and len(set(ids)) == 5

    beyond = find_gadgets(None, path=str(FIXTURE_ELF), preset="pop_rdi", offset=50)
    assert beyond["total_matched"] == 5 and beyond["returned"] == 0
    assert "offset=50" in beyond.get("hint", "")


def test_constraint_funnel_and_hints() -> None:
    blocked = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        asm="pop rdi ; ret",
        constraints={"avoid_bytes": ["0x5f", 0xC3]},
    )
    assert blocked["total_matched"] == 0
    assert blocked["stats"]["matched_before_constraints"] >= 1
    assert blocked["stats"]["excluded_bad_bytes"] == blocked["stats"]["matched_before_constraints"]
    assert "bad_bytes" in blocked.get("hint", "")

    wmem = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        regex=".",
        constraints={"writes_memory": True},
        detailed=True,
        limit=50,
    )
    assert wmem["total_matched"] >= 2
    assert all(g["writes_memory"] is True for g in wmem["gadgets"])

    clean_mem = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        regex=".",
        constraints={"writes_memory": False, "reads_memory": False},
        detailed=True,
        limit=50,
    )
    assert clean_mem["total_matched"] >= 1
    for g in clean_mem["gadgets"]:
        assert g["reads_memory"] is False
        assert g["writes_memory"] is False
        assert g["unknown_effects"] is False

    clobber = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        preset="pop_rdi",
        constraints={"must_not_clobber": ["rdi"]},
    )
    assert clobber["total_matched"] == 0
    assert clobber["stats"]["excluded_clobber"] == 5
    assert "clobber" in clobber.get("hint", "")

    keep = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        preset="pop_rdi",
        constraints={"must_not_clobber": ["rsi"]},
    )
    assert keep["total_matched"] == 5

    sd = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        asm="pop rdi ; ret",
        constraints={"stack_delta": {"min": 16, "max": 16}},
    )
    assert sd["total_matched"] == 2

    endbr = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        asm="pop rdi ; ret",
        constraints={"require_endbr64": True},
    )
    assert endbr["total_matched"] == 1
    assert endbr["gadgets"][0]["asm"] == "endbr64 ; pop rdi ; ret"

    insns = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        preset="pop_rsi",
        constraints={"max_insns": 2},
    )
    assert insns["total_matched"] == 0
    assert insns["stats"]["excluded_insns"] >= 1
    assert "instruction-count" in insns.get("hint", "")

    # asm explicitly mentioning syscall auto-enables allow_syscall.
    sys_auto = find_gadgets(None, path=str(FIXTURE_ELF), asm="syscall ; ret")
    assert sys_auto["total_matched"] == 1
    assert sys_auto["query"]["constraints"]["allow_syscall"] is False

    sys_allowed = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        asm="syscall ; ret",
        constraints={"allow_syscall": True},
    )
    assert sys_allowed["total_matched"] == 1

    # Side syscall (not mentioned by asm/regex) is still excluded by default, and the
    # hint explicitly points at constraints.allow_syscall=true.
    syscall_entry = _entry(
        asm="nop ; syscall ; ret",
        bytes="900f05c3",
        length=4,
        depth=3,
        tags=["ret", "syscall"],
        stack_delta=8,
    )
    module = SimpleNamespace(name="m", base=None)
    blocked_spec = query.build_spec(
        preset=None,
        asm=None,
        regex="nop",
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=False,
    )
    blocked_res = query.execute([syscall_entry], blocked_spec, module)
    assert blocked_res["total_matched"] == 0
    assert blocked_res["stats"]["excluded_syscall"] == 1
    assert "allow_syscall=true" in blocked_res["hint"]

    # A regex that mentions syscall auto-allows it too.
    regex_spec = query.build_spec(
        preset=None,
        asm=None,
        regex="syscall",
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=False,
    )
    assert query.execute([syscall_entry], regex_spec, module)["total_matched"] == 1

    # stack_delta={min,max} hint explains conservative exclusion of stack_delta=None gadgets.
    stack_none = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        asm="leave ; ret",
        constraints={"stack_delta": {"min": 0, "max": 64}},
    )
    assert stack_none["total_matched"] == 0
    assert stack_none["stats"]["excluded_stack"] == 1
    assert "stack_delta=None" in stack_none["hint"]


def test_build_spec_terminator_policies() -> None:
    spec = query.build_spec(
        preset=None,
        asm="jmp rax",
        regex=None,
        depth=6,
        terminator="jmp",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=True,
    )
    assert "jmp" in spec["policy"]
    assert spec["allowed_terminators"] == ["jmp"]

    spec_any = query.build_spec(
        preset=None,
        asm=None,
        regex=None,
        depth=6,
        terminator="any",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=True,
    )
    assert set(spec_any["policy"]) == {"ret", "retf", "syscall", "jmp", "call"}
    assert "retf" in spec_any["allowed_terminators"]

    spec_retf = query.build_spec(
        preset=None,
        asm=None,
        regex=None,
        depth=6,
        terminator="retf",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=True,
    )
    assert spec_retf["allowed_terminators"] == ["retf"]
    assert "retf" in spec_retf["policy"]
    assert "jmp" not in spec_retf["policy"] and "call" not in spec_retf["policy"]

    spec_csu = query.build_spec(
        preset="ret2csu",
        asm=None,
        regex=None,
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=True,
    )
    assert "call" in spec_csu["policy"]
    assert "call" in spec_csu["allowed_terminators"]
    # Classic 8-instruction pop chain requires auto-raising depth.
    assert spec_csu["depth"] == 8
    assert spec_csu["allowed_terminators"] == ["call", "ret"]

    spec_csu_call = query.build_spec(
        preset="ret2csu",
        asm=None,
        regex=None,
        depth=6,
        terminator="call",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=True,
    )
    assert spec_csu_call["allowed_terminators"] == ["call"]


def test_ret2csu_preset_matching_and_custom_terminator_rows() -> None:
    module = SimpleNamespace(name="m", base=0x1000)
    csu = _entry(
        asm="mov rdx, r15 ; mov rsi, r14 ; mov edi, r13d ; call qword ptr [r12 + rbx*8]",
        bytes="4c89fa4c89f34489ef41ff14dc",
        length=12,
        depth=4,
        terminator="call",
        stack_delta=None,
        has_branch=False,
        tags=["call", "read_mem"],
        regs_write=["rbx", "rdi", "rsi", "rdx"],
    )
    assert query._preset_matches(csu, "ret2csu") is True
    spec = query.build_spec(
        preset="ret2csu",
        asm=None,
        regex=None,
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=True,
        verify=False,
    )
    result = query.execute([csu], spec, module)
    assert result["total_matched"] == 1
    row = result["rows"][0]
    assert row["addr"] == "0x1100"
    assert row["id"] == "m+0x100"
    assert row["terminator"] == "call"

    # Terminator filtering: default ret query must not return call/jmp entries.
    default_spec = query.build_spec(
        preset=None,
        asm=None,
        regex=".",
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=False,
    )
    assert query.execute([csu], default_spec, module)["total_matched"] == 0


@pytest.mark.parametrize(
    "params,needle",
    [
        ({"constraints": {"bogus": 1}}, "Unknown constraints"),
        ({"constraints": {"avoid_bytes": "0a"}}, "avoid_bytes"),
        ({"constraints": {"avoid_bytes": ["zz"]}}, "Invalid byte"),
        ({"constraints": {"avoid_bytes": ["0x1ff"]}}, "out of range"),
        ({"constraints": {"max_insns": 0}}, "max_insns"),
        ({"constraints": {"no_branches": "yes"}}, "no_branches"),
        ({"constraints": {"must_not_clobber": ["notareg"]}}, "Unknown register"),
        ({"constraints": {"stack_delta": {"lo": 1}}}, "stack_delta"),
        ({"constraints": {"stack_delta": {"min": 10, "max": 5}}}, "must be <="),
        ({"constraints": {}}, None),
        ({"preset": "nope"}, "Unsupported preset"),
        ({"regex": "("}, "Invalid regex"),
        ({"depth": 0}, "depth"),
        ({"limit": 101}, "limit"),
        ({"offset": -1}, "offset"),
        ({"terminator": "nope"}, "terminator"),
    ],
)
def test_invalid_query_params_raise_value_error(params: dict[str, Any], needle: str | None) -> None:
    if needle is None:
        # Empty constraints object is valid.
        r = find_gadgets(None, path=str(FIXTURE_ELF), constraints=params["constraints"], limit=1)
        assert r["ok"] is True
        return
    with pytest.raises(ValueError, match=needle):
        find_gadgets(None, path=str(FIXTURE_ELF), **params)


class _FakeSession:
    def __init__(self, response: Any) -> None:
        self.response = response
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, method: str, params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        self.calls.append((method, params or {}))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def test_verify_rows_success_mismatch_and_errors() -> None:
    module = SimpleNamespace(base=0x7FFF0000, path="/tmp/libc.so.6")
    rows = [{"offset": "0x10", "bytes": "5fc3"}]
    stats: dict[str, int] = {"excluded_verify": 0}
    warnings: list[str] = []

    ok_session = _FakeSession({"ok": True, "results": [{"ok": True, "hex": "5fc3"}]})
    _verify_rows(ok_session, module, rows, stats, warnings)
    assert len(rows) == 1 and rows[0]["verified"] is True
    assert stats["excluded_verify"] == 0 and not warnings
    assert ok_session.calls[0][0] == "read_memory_batch"
    read = ok_session.calls[0][1]["reads"][0]
    assert read == {"addr": hex(0x7FFF0010), "size": 2}

    mismatch_rows = [{"offset": "0x10", "bytes": "5fc3"}]
    stats = {"excluded_verify": 0}
    warnings = []
    _verify_rows(
        _FakeSession({"ok": True, "results": [{"ok": True, "hex": "9090"}]}),
        module,
        mismatch_rows,
        stats,
        warnings,
    )
    assert mismatch_rows == []
    assert stats["excluded_verify"] == 1
    assert any("verify_mismatch" in w for w in warnings)

    err_rows = [{"offset": "0x10", "bytes": "5fc3"}]
    stats = {"excluded_verify": 0}
    warnings = []
    _verify_rows(
        _FakeSession({"ok": True, "results": [{"ok": False, "error": "cannot access memory"}]}),
        module,
        err_rows,
        stats,
        warnings,
    )
    assert len(err_rows) == 1 and err_rows[0]["verified"] is False
    assert stats["excluded_verify"] == 0
    assert any("verify_read_failed" in w for w in warnings)

    rpc_rows = [{"offset": "0x10", "bytes": "5fc3"}]
    warnings = []
    _verify_rows(
        _FakeSession({"ok": False, "error": {"message": "bad rpc"}}),
        module,
        rpc_rows,
        {"excluded_verify": 0},
        warnings,
    )
    assert any("verify_unavailable" in w for w in warnings)

    timeout_rows = [{"offset": "0x10", "bytes": "5fc3"}]
    warnings = []
    _verify_rows(_FakeSession(TimeoutError("slow")), module, timeout_rows, {}, warnings)
    assert any("verify_unavailable" in w for w in warnings)


def test_semantic_filter_constraint_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    r = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        regex=".",
        constraints={"semantic": "'rdi' in regs_write and not writes_memory and stack_delta == 16"},
        detailed=True,
        limit=50,
    )
    assert r["total_matched"] >= 1
    for g in r["gadgets"]:
        assert "rdi" in g["regs_write"]
        assert g["writes_memory"] is False
        assert g["stack_delta"] == 16
    assert r["query"]["constraints"]["semantic"] == (
        "'rdi' in regs_write and not writes_memory and stack_delta == 16"
    )

    none = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        constraints={"semantic": "stack_delta == 999"},
    )
    assert none["total_matched"] == 0
    assert none["stats"]["excluded_semantic"] > 0
    assert none["stats"]["excluded_semantic"] == max(
        v for k, v in none["stats"].items() if k.startswith("excluded_") and v is not None
    )
    assert "semantic" in none.get("hint", "")

    with pytest.raises(ValueError, match="Unsupported syntax"):
        find_gadgets(None, path=str(FIXTURE_ELF), constraints={"semantic": "__import__('os')"})
    with pytest.raises(ValueError, match="Unknown field"):
        find_gadgets(None, path=str(FIXTURE_ELF), constraints={"semantic": "no_such_field"})
    with pytest.raises(ValueError, match="Invalid constraints.semantic"):
        find_gadgets(None, path=str(FIXTURE_ELF), constraints={"semantic": "depth +"})
    with pytest.raises(ValueError, match="too long"):
        find_gadgets(
            None,
            path=str(FIXTURE_ELF),
            constraints={"semantic": "depth == 1 or " * 40 + "depth == 1"},
        )
    with pytest.raises(ValueError, match="type error"):
        find_gadgets(None, path=str(FIXTURE_ELF), constraints={"semantic": "depth in 5"})
    with pytest.raises(ValueError, match="semantic_timeout_ms"):
        find_gadgets(None, path=str(FIXTURE_ELF), semantic_timeout_ms=5)

    # Force the wall-clock deadline check to trigger deterministically.
    real_monotonic = time.monotonic
    calls = {"n": 0}

    def fake_monotonic() -> float:
        calls["n"] += 1
        if calls["n"] == 1:
            return real_monotonic()
        return real_monotonic() + 10.0

    monkeypatch.setattr(time, "monotonic", fake_monotonic)
    with pytest.raises(ValueError, match="exceeded semantic_timeout_ms"):
        find_gadgets(
            None,
            path=str(FIXTURE_ELF),
            constraints={"semantic": "depth >= 1"},
        )


def test_builder_api_typed_results_and_iteration() -> None:
    from agentic_pwndbg.server.gadgets import (
        GADGET_SCHEMA_VERSION,
        Gadget,
        GadgetIndex,
        open_gadget_index,
    )

    idx = open_gadget_index(path=str(FIXTURE_ELF))
    assert isinstance(idx, GadgetIndex)
    assert idx.module.name == "gadget_blob"
    assert idx.module.base is None

    res = idx.search(preset="pop_rdi", limit=2)
    assert res.schema_version == GADGET_SCHEMA_VERSION == 1
    assert res.total_matched == 5
    assert len(res.gadgets) == 2 and res.has_more is True
    for g in res.gadgets:
        assert isinstance(g, Gadget)
        assert isinstance(g.offset, int)
        assert g.bytes == bytes.fromhex(g.bytes_hex)
        assert g.addr is None
        payload = g.to_dict()
        assert payload["id"] == g.id
        assert payload["offset"] == hex(g.offset)
        assert "length" in payload and "regs_write" in payload
    doc = res.to_dict()
    assert doc["schema_version"] == 1
    assert doc["returned"] == 2
    assert doc["gadgets"][0]["module"] == "gadget_blob"
    compact = res.to_dict(detailed=False)
    assert "length" not in compact["gadgets"][0]

    expanded = list(idx.iter_gadgets(asm="pop rdi ; ret", unique=False, limit_per_page=2))
    assert len(expanded) == 4
    assert len({g.offset for g in expanded}) == 4
    assert all(isinstance(g, Gadget) for g in expanded)

    limited = list(idx.iter_gadgets(asm="pop rdi ; ret", unique=False, max_results=2))
    assert len(limited) == 2

    # With a module base attached, typed hits carry absolute addresses.
    idx.module.base = 0x70000000
    with_addr = idx.search(asm="pop rdi ; ret", limit=1)
    first = with_addr.gadgets[0]
    assert first.addr == 0x70000000 + first.offset
    assert first.id == f"gadget_blob+0x{first.offset:x}"

    # Constraints (including semantic) apply identically through the API.
    wmem = idx.search(constraints={"semantic": "writes_memory"}, limit=10)
    assert wmem.total_matched >= 2
    assert all(g.writes_memory for g in wmem.gadgets)


def test_memory_indirect_call_ret2csu_and_depth_auto_bump() -> None:
    from agentic_pwndbg.server.gadgets.scanner import scan_code_blob

    csu_call = bytes.fromhex("4c89f24c89ee4489e741ff14df")
    csu_pop = bytes.fromhex("4883c4085b5d415c415d415e415fc3")
    blob = csu_call + csu_pop
    gadgets = scan_code_blob(blob, depth=8, policy=("ret", "syscall", "call"))

    call_asm = "mov rdx, r14 ; mov rsi, r13 ; mov edi, r12d ; call qword ptr [r15 + rbx*8]"
    call_g = next(g for g in gadgets if g["asm"] == call_asm and g["offsets"][0] == 0)
    assert call_g["terminator"] == "call"
    assert call_g["reads_memory"] is True
    assert "call" in call_g["tags"]

    module = SimpleNamespace(name="pwn", base=0x555555554000)
    spec = query.build_spec(
        preset="ret2csu",
        asm=None,
        regex=None,
        depth=6,  # auto-raised to 8 for ret2csu
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=True,
        verify=False,
    )
    assert spec["depth"] == 8
    res = query.execute(gadgets, spec, module)
    rows = res["rows"]
    asms = [r["asm"] for r in rows]
    assert any(a == call_asm and r["terminator"] == "call" for a, r in zip(asms, rows, strict=True))
    pop_asm = "add rsp, 8 ; pop rbx ; pop rbp ; pop r12 ; pop r13 ; pop r14 ; pop r15 ; ret"
    assert any(a == pop_asm and r["terminator"] == "ret" for a, r in zip(asms, rows, strict=True))
    # Both csu roles match the preset directly.
    assert query._preset_matches(call_g, "ret2csu") is True
    pop_g = next(g for g in gadgets if g["asm"] == pop_asm)
    assert query._preset_matches(pop_g, "ret2csu") is True

    # The pop chain alone is matched too (no call gadget present).
    pop_only = scan_code_blob(csu_pop, depth=8)
    res_pop = query.execute(pop_only, spec, module)
    assert res_pop["total_matched"] >= 1
    assert any(r["asm"] == pop_asm for r in res_pop["rows"])


def test_retf_separated_from_ret() -> None:
    from agentic_pwndbg.server.gadgets.scanner import scan_code_blob

    assert scan_code_blob(bytes.fromhex("5fcb")) == []
    gadgets = scan_code_blob(bytes.fromhex("5fc35fcb"), policy=("ret", "retf"))
    retf_g = next(g for g in gadgets if g["asm"] == "pop rdi ; retf")
    assert retf_g["terminator"] == "retf"
    assert "retf" in retf_g["tags"]
    assert "ret" not in retf_g["tags"]
    assert retf_g["stack_delta"] is None

    module = SimpleNamespace(name="m", base=None)
    for term, min_expected in (("ret", 0), ("retf", 1)):
        spec = query.build_spec(
            preset=None,
            asm=None,
            regex=None,
            depth=6,
            terminator=term,
            constraints=None,
            unique=True,
            limit=10,
            offset=0,
            detailed=False,
            verify=False,
        )
        res = query.execute(gadgets, spec, module)
        assert res["total_matched"] >= min_expected, term
        if term == "ret":
            assert all(r["terminator"] != "retf" for r in res["rows"])
        else:
            assert all(r["terminator"] == "retf" for r in res["rows"])

    spec_any = query.build_spec(
        preset=None,
        asm=None,
        regex=None,
        depth=6,
        terminator="any",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=True,
        verify=False,
    )
    res_any = query.execute(gadgets, spec_any, module)
    assert any("retf" in r["tags"] for r in res_any["rows"])
    # retf ranks after near-ret gadgets under terminator='any'.
    assert res_any["rows"][0]["terminator"] != "retf"
    retf_positions = [i for i, r in enumerate(res_any["rows"]) if r["terminator"] == "retf"]
    ret_positions = [i for i, r in enumerate(res_any["rows"]) if r["terminator"] == "ret"]
    assert retf_positions and min(retf_positions) > max(ret_positions)


def test_cleanliness_ranking_and_syscall_preset_noise() -> None:
    from agentic_pwndbg.server.gadgets.scanner import scan_code_blob

    module = SimpleNamespace(name="m", base=None)

    # pop rdi ; ret (clean) vs out dx,eax ; pop rdi ; ret (privileged) vs pop rdi ; leave ; ret (pivot)
    blob = bytes.fromhex("ef" + "5fc3" + "5fc9c3" + "5fc3")
    gadgets = scan_code_blob(blob, depth=6)
    spec = query.build_spec(
        preset="pop_rdi",
        asm=None,
        regex=None,
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=True,
        verify=False,
    )
    res = query.execute(gadgets, spec, module)
    assert res["rows"][0]["asm"] == "pop rdi ; ret"
    privilege_rows = [r for r in res["rows"] if r["has_privileged"]]
    assert privilege_rows and privilege_rows[-1]["asm"].startswith("out ")
    pivot_rows = [r for r in res["rows"] if "stack_pivot" in r["tags"]]
    assert pivot_rows and pivot_rows[-1]["asm"] == "pop rdi ; leave ; ret"

    # syscall preset puts `syscall ; ret` / bare `syscall` before prefixed noise.
    sc_blob = bytes.fromhex("900f05c3" + "0f05c3" + "0f05" + "660fafc00f05c3")
    sc_gadgets = scan_code_blob(sc_blob, depth=6)
    spec_sc = query.build_spec(
        preset="syscall",
        asm=None,
        regex=None,
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=False,
    )
    sc_res = query.execute(sc_gadgets, spec_sc, module)
    sc_asms = [r["asm"] for r in sc_res["rows"]]
    # preset='syscall' now keeps only clean entry gadgets: syscall first (after optional
    # endbr) and a single syscall; prefixed and multi-syscall noise is filtered out.
    assert sc_asms == ["syscall ; ret", "syscall"]

    # Prefixed / noise variants remain reachable via terminator='syscall' without preset.
    spec_raw_sc = query.build_spec(
        preset=None,
        asm=None,
        regex=None,
        depth=6,
        terminator="syscall",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=False,
    )
    raw_sc = query.execute(sc_gadgets, spec_raw_sc, module)
    raw_asms = [r["asm"] for r in raw_sc["rows"]]
    assert any(a.startswith("imul ") for a in raw_asms)
    assert any(a.startswith("nop ") for a in raw_asms)

    # A gadget with a second syscall in its suffix is not a clean entry gadget.
    multi = _entry(
        asm="syscall ; imul ax, ax ; syscall ; ret",
        bytes="0f05660fafc00f05c3",
        length=9,
        depth=4,
        tags=["ret", "syscall"],
        stack_delta=8,
    )
    assert query._preset_matches(multi, "syscall") is False
    entry_gadget = _entry(
        asm="syscall ; ret", bytes="0f05c3", length=3, depth=2, tags=["ret", "syscall"], stack_delta=8
    )
    assert query._preset_matches(entry_gadget, "syscall") is True
    endbr_sys = _entry(
        asm="endbr64 ; syscall ; ret",
        bytes="f30f1efa0f05c3",
        length=7,
        depth=3,
        tags=["endbr64", "ret", "syscall"],
        stack_delta=8,
        has_endbr64=True,
    )
    assert query._preset_matches(endbr_sys, "syscall") is True
    prefixed = _entry(
        asm="nop ; syscall ; ret",
        bytes="900f05c3",
        length=4,
        depth=3,
        tags=["ret", "syscall"],
        stack_delta=8,
    )
    assert query._preset_matches(prefixed, "syscall") is False

    # No-match hint for syscall preset explains the entry-only rule + escape hatch.
    empty_spec = query.build_spec(
        preset="syscall",
        asm=None,
        regex=None,
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=False,
    )
    empty_res = query.execute([prefixed], empty_spec, module)
    assert empty_res["total_matched"] == 0
    assert "entry instruction" in empty_res["hint"]
    assert "terminator='syscall'" in empty_res["hint"]

    # pivot preset prefers full 64-bit pivots over 32-bit `xchg esp, eax`.
    pivot_blob = bytes.fromhex("94c3" + "c9c3" + "5cc3" + "4894c3")
    pivot_gadgets = scan_code_blob(pivot_blob, depth=6)
    spec_p = query.build_spec(
        preset="pivot",
        asm=None,
        regex=None,
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=True,
        verify=False,
    )
    p_rows = query.execute(pivot_gadgets, spec_p, module)["rows"]
    assert p_rows[0]["asm"] != "xchg esp, eax ; ret"
    xchg32_idx = next(i for i, r in enumerate(p_rows) if r["asm"] == "xchg esp, eax ; ret")
    assert xchg32_idx == len(p_rows) - 1
    assert p_rows[xchg32_idx]["uses_32bit"] is True


def test_module_path_precedence_and_syscall_hint_escape_hatch() -> None:
    from agentic_pwndbg.server.gadgets import resolver

    # Static mode (no session): path is scanned; a differing module string is a label hint + warning.
    warnings: list[str] = []
    info = resolver.resolve_module(
        session=None,
        module="mylabel",
        path=str(FIXTURE_ELF),
        warnings=warnings,
    )
    assert info.source == "file"
    assert any("without session_id" in w and "scanning path" in w for w in warnings)

    # Session mode with both module and path: module wins and a warning explains path is ignored.
    class _FakeSession:
        def call(self, method: str, params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
            return {
                "target_binary": "/tmp/target",
                "bases": {"pie": hex(0x555555554000)},
                "modules": [
                    {
                        "path": str(FIXTURE_ELF.resolve()),
                        "base": 0x555555554000,
                        "mappings": [{"start": 0x555555554000, "end": 0x555555555000, "offset": 0}],
                    }
                ],
            }

    warnings = []
    info = resolver.resolve_module(
        session=_FakeSession(),
        module="gadget_blob",
        path="/nonexistent/ignored.so",
        warnings=warnings,
    )
    assert info.source == "session"
    assert any("module takes precedence" in w and "path is ignored" in w for w in warnings)

    # preset='syscall' zero-result hints always include the entry-rule/escape-hatch note,
    # even when another filter (avoid_bytes) is the largest filter.
    blocked = find_gadgets(
        None,
        path=str(FIXTURE_ELF),
        preset="syscall",
        constraints={"avoid_bytes": ["0x0f"]},
    )
    assert blocked["total_matched"] == 0
    assert blocked["stats"]["excluded_bad_bytes"] > 0
    hint = blocked["hint"]
    assert "bad_bytes" in hint
    assert "entry instruction is syscall/svc" in hint
    assert "terminator='syscall'" in hint


def test_no_branches_excludes_intermediate_prefixed_call() -> None:
    from agentic_pwndbg.server.gadgets.scanner import scan_code_blob

    gadgets = scan_code_blob(bytes.fromhex("f2ffd05fc3"))
    module = SimpleNamespace(name="m", base=None)
    spec = query.build_spec(
        preset=None,
        asm=None,
        regex="bnd call",
        depth=6,
        terminator="ret",
        constraints=None,
        unique=True,
        limit=10,
        offset=0,
        detailed=False,
        verify=False,
    )
    res = query.execute(gadgets, spec, module)
    assert res["total_matched"] == 0
    assert res["stats"]["excluded_branch"] >= 1
    assert "branch=" in res["hint"]


def test_non_pie_et_exec_base_bias_no_warning_and_dedupe() -> None:
    from agentic_pwndbg import protocol
    from agentic_pwndbg.server.gadgets import resolver

    fixture = FIXTURE_ELF.resolve()
    mappings = [
        {"start": 0x400000, "end": 0x401000, "offset": 0, "perms": "r--p"},
        {"start": 0x401000, "end": 0x402000, "offset": 0x1000, "perms": "r-xp"},
    ]
    modules_resp = {
        "target_binary": str(fixture),
        "bases": {"pie": hex(0x400000)},
        "modules": [
            {"path": str(fixture), "base": 0x400000, "mappings": mappings},
        ],
    }

    class _FakeSession:
        def __init__(self, resp: dict[str, Any]) -> None:
            self._resp = resp

        def call(self, method: str, params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
            assert method == protocol.METHOD_GET_MODULES
            return self._resp

    class _FakeSessionManager:
        def __init__(self, session: _FakeSession) -> None:
            self._session = session

        def get_session(self, session_id: str) -> _FakeSession:
            assert session_id == "sess"
            return self._session

    warnings: list[str] = []
    info = resolver.resolve_module(
        session=_FakeSession(modules_resp), module="pie", path=None, warnings=warnings
    )
    assert info.source == "session"
    assert info.base == 0x400000  # module/image base reported for ET_EXEC
    assert info.bias == 0  # load bias is 0: offsets are absolute vaddrs
    assert warnings == []  # no misleading "load bias differs" warning
    d = info.to_dict()
    assert d["base"] == "0x400000"
    assert d["load_bias"] == "0x0"
    assert d["exec_ranges"][0][0] == "0x401000"
    assert resolver.module_address(info, 0x401001) == 0x401001
    assert info.addr_for(0x401001) == 0x401001

    # Gadget rows keep offset == ELF vaddr and addr == runtime address (no double base).
    row = query._format_row(
        {"asm": "pop rdi ; ret", "bytes": "5fc3", "tags": ["ret"], "offsets": [0x401001]},
        0x401001,
        info,
        detailed=False,
        unique=True,
    )
    assert row["id"] == "pie+0x401001"
    assert row["offset"] == "0x401001"
    assert row["addr"] == "0x401001"

    # Service-level warnings are deduplicated: a resolver warning appears exactly once.
    deleted_resp = {
        "target_binary": str(fixture),
        "bases": {"pie": hex(0x400000)},
        "modules": [
            {
                "path": str(fixture) + " (deleted)",
                "base": 0x400000,
                "mappings": mappings,
            }
        ],
    }
    result = find_gadgets(
        _FakeSessionManager(_FakeSession(deleted_resp)),
        session_id="sess",
        module="pie",
        preset="pop_rdi",
        verify=False,
        limit=1,
    )
    assert result["ok"] is True
    assert result["module"]["base"] == "0x400000"
    assert result["module"]["load_bias"] == "0x0"
    warnings_out = result.get("warnings", [])
    deleted_warnings = [w for w in warnings_out if "(deleted)" in w]
    assert len(deleted_warnings) == 1
    assert not any("load bias" in w for w in warnings_out)
    assert result["gadgets"][0]["addr"] == result["gadgets"][0]["offset"]
