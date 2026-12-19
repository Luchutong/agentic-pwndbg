"""Unit tests for the Capstone gadget scanner and semantic extraction."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from agentic_pwndbg.elf_reader import ElfFile
from agentic_pwndbg.server.gadgets.scanner import scan_code_blob, scan_elf

FIXTURES_DIR = Path(__file__).parent / "fixtures"
BIN_DIR = FIXTURES_DIR / "bin"


@pytest.fixture(scope="module", autouse=True)
def build_fixtures() -> None:
    subprocess.run(["make", "-C", str(FIXTURES_DIR), "all"], check=True)


def _by_asm(gadgets: list[dict], asm: str, offset: int | None = None) -> dict:
    for g in gadgets:
        if g["asm"] == asm and (offset is None or offset in g["offsets"]):
            return g
    raise AssertionError(f"gadget {asm!r} (offset={offset}) not found in {[g['asm'] for g in gadgets]}")


def test_pop_rdi_ret_semantics() -> None:
    gadgets = scan_code_blob(bytes.fromhex("5fc3"))
    g = _by_asm(gadgets, "pop rdi ; ret")
    assert g["offsets"] == [0]
    assert g["bytes"] == "5fc3"
    assert g["length"] == 2
    assert g["depth"] == 2
    assert g["terminator"] == "ret"
    assert g["stack_delta"] == 16
    assert "rdi" in g["regs_write"] and "rsp" in g["regs_write"]
    assert g["reads_memory"] is False and g["writes_memory"] is False
    assert g["has_branch"] is False
    assert "pop_final:rdi" in g["tags"]
    assert "ret" in g["tags"]
    assert g["unknown_effects"] is False


def test_ret_imm_and_branch_and_endbr() -> None:
    ret_imm = _by_asm(scan_code_blob(bytes.fromhex("c21000")), "ret 0x10")
    assert ret_imm["terminator"] == "ret_imm"
    assert ret_imm["stack_delta"] == 24  # 8 (ret) + 0x10
    assert "ret_imm" in ret_imm["tags"]

    branch = _by_asm(scan_code_blob(bytes.fromhex("7400c3")), "je 2 ; ret")
    assert branch["has_branch"] is True

    endbr = _by_asm(scan_code_blob(bytes.fromhex("f30f1efa5fc3"), depth=6), "endbr64 ; pop rdi ; ret")
    assert endbr["has_endbr64"] is True
    assert "endbr64" in endbr["tags"]
    assert "pop_final:rdi" in endbr["tags"]


def test_memory_access_and_lea_not_counted() -> None:
    write = _by_asm(scan_code_blob(bytes.fromhex("488937c3")), "mov qword ptr [rdi], rsi ; ret")
    assert write["writes_memory"] is True
    assert write["reads_memory"] is False
    assert "write_mem" in write["tags"]

    read = _by_asm(scan_code_blob(bytes.fromhex("488b07c3")), "mov rax, qword ptr [rdi] ; ret")
    assert read["reads_memory"] is True
    assert read["writes_memory"] is False
    assert "read_mem" in read["tags"]

    lea = _by_asm(scan_code_blob(bytes.fromhex("488d4710c3")), "lea rax, [rdi + 0x10] ; ret")
    assert lea["reads_memory"] is False
    assert lea["writes_memory"] is False
    assert "read_mem" not in lea["tags"]
    assert "set_reg:rax" in lea["tags"]


def test_stack_pivot_and_stack_adjust() -> None:
    leave = _by_asm(scan_code_blob(bytes.fromhex("c9c3")), "leave ; ret")
    assert leave["stack_delta"] is None
    assert "leave_ret" in leave["tags"]
    assert "stack_pivot" in leave["tags"]

    adjust = _by_asm(scan_code_blob(bytes.fromhex("4883c418c3")), "add rsp, 0x18 ; ret")
    assert adjust["stack_delta"] == 32
    assert "stack_adjust" in adjust["tags"]

    mov_rsp = _by_asm(scan_code_blob(bytes.fromhex("4889d4c3")), "mov rsp, rdx ; ret")
    assert mov_rsp["stack_delta"] is None
    assert "stack_pivot" in mov_rsp["tags"]

    xchg = _by_asm(scan_code_blob(bytes.fromhex("4894c3")), "xchg rsp, rax ; ret")
    assert xchg["stack_delta"] is None
    assert "stack_pivot" in xchg["tags"]


def test_pop_final_is_order_aware() -> None:
    after_move = scan_code_blob(bytes.fromhex("4889f75fc3"))
    assert "pop_final:rdi" in _by_asm(after_move, "mov rdi, rsi ; pop rdi ; ret")["tags"]

    overwritten = scan_code_blob(bytes.fromhex("5f4889f7c3"))
    entry = _by_asm(overwritten, "pop rdi ; mov rdi, rsi ; ret")
    assert "pop_reg:rdi" in entry["tags"]
    assert "pop_final:rdi" not in entry["tags"]


def test_terminator_validation_avoids_false_sequences() -> None:
    # `c3` inside a mov immediate is only a gadget as a standalone byte start,
    # never as part of a bogus `mov rax, 0xc3 ; ...` sequence ending at that byte.
    gadgets = scan_code_blob(bytes.fromhex("48c7c0c3000000"))
    for g in gadgets:
        if g["offsets"][0] == 0:
            assert g["asm"] == "mov rax, 0xc3"
        else:
            # Any other start must decode cleanly to a ret terminator.
            assert g["terminator"] in ("ret", "ret_imm")
    assert not any("ret" in g["asm"] and g["offsets"][0] == 0 for g in gadgets)


def test_terminator_policy_and_jop_opt_in() -> None:
    default = scan_code_blob(bytes.fromhex("0f05c3"))
    assert any(g["asm"] == "syscall" and g["terminator"] == "syscall" for g in default)
    assert any(g["asm"] == "syscall ; ret" for g in default)

    ret_only = scan_code_blob(bytes.fromhex("0f05c3"), policy=("ret",))
    assert not any(g["terminator"] == "syscall" for g in ret_only)
    assert any(g["asm"] == "syscall ; ret" for g in ret_only)

    assert scan_code_blob(bytes.fromhex("ffe0"), policy=("ret", "syscall")) == []
    jmp = _by_asm(scan_code_blob(bytes.fromhex("ffe0"), policy=("jmp",)), "jmp rax")
    assert jmp["terminator"] == "jmp"

    rex_jmp = scan_code_blob(bytes.fromhex("41ffe0"), policy=("jmp",))
    assert any(g["asm"] == "jmp r8" for g in rex_jmp)

    call = _by_asm(scan_code_blob(bytes.fromhex("ffd0"), policy=("call",)), "call rax")
    assert call["terminator"] == "call"
    assert scan_code_blob(bytes.fromhex("ffd0"), policy=("ret", "syscall")) == []


def test_dedup_groups_identical_bytes_with_offsets() -> None:
    gadgets = scan_code_blob(bytes.fromhex("5fc3905fc3"))
    entry = _by_asm(gadgets, "pop rdi ; ret")
    assert entry["offsets"] == [0, 3]


def test_fixture_gadget_blob_known_offsets() -> None:
    elf = ElfFile.from_path(BIN_DIR / "gadget_blob")
    gadgets = scan_elf(elf, depth=6)
    assert _by_asm(gadgets, "pop rdi ; ret", 0x401001)["stack_delta"] == 16
    assert _by_asm(gadgets, "pop rsi ; pop r15 ; ret", 0x401003)["stack_delta"] == 24
    assert _by_asm(gadgets, "leave ; ret", 0x40100F)["stack_delta"] is None
    assert "syscall" in _by_asm(gadgets, "syscall ; ret", 0x401011)["tags"]
    assert _by_asm(gadgets, "mov qword ptr [rdi], rsi ; ret", 0x401014)["writes_memory"] is True
    assert _by_asm(gadgets, "mov rax, qword ptr [rdi] ; ret", 0x401018)["reads_memory"] is True
    assert _by_asm(gadgets, "ret 0x10", 0x40101C)["stack_delta"] == 24
    assert _by_asm(gadgets, "endbr64 ; pop rdi ; ret", 0x40101F)["has_endbr64"] is True
    assert _by_asm(gadgets, "add rsp, 0x18 ; ret", 0x401025)["stack_delta"] == 32
    assert _by_asm(gadgets, "lea rax, [rdi + 0x10] ; ret", 0x401038)["reads_memory"] is False
    branch = _by_asm(gadgets, "cmp rdi, 1 ; jne 0x401037 ; ret", 0x401031)
    assert branch["has_branch"] is True


def test_aarch64_scanning_and_semantics() -> None:
    def scan(hx: str, **kw: object) -> list[dict]:
        return scan_code_blob(bytes.fromhex(hx), arch="aarch64", bits=64, **kw)

    ret = _by_asm(scan("c0035fd6"), "ret")
    assert ret["terminator"] == "ret"
    assert ret["stack_delta"] == 0  # AArch64 return address is in x30, not on stack

    mov = _by_asm(scan("e00301aac0035fd6"), "mov x0, x1 ; ret")
    assert "x0" in mov["regs_write"]
    assert "set_reg:x0" in mov["tags"]

    ldr = _by_asm(scan("200040f9c0035fd6"), "ldr x0, [x1] ; ret")
    assert ldr["reads_memory"] is True and ldr["writes_memory"] is False
    assert "read_mem" in ldr["tags"]

    str_g = _by_asm(scan("200000f9c0035fd6"), "str x0, [x1] ; ret")
    assert str_g["writes_memory"] is True and str_g["reads_memory"] is False
    assert "write_mem" in str_g["tags"]

    svc = scan("010000d4c0035fd6")
    assert any(g["asm"] == "svc #0" and g["terminator"] == "syscall" for g in svc)
    assert any(g["asm"] == "svc #0 ; ret" and g["terminator"] == "ret" for g in svc)
    assert any(g["asm"] == "svc #0 ; ret" and "syscall" in g["tags"] for g in svc)

    subsp = _by_asm(scan("ff4300d1c0035fd6"), "sub sp, sp, #0x10 ; ret")
    assert subsp["stack_delta"] == -16
    assert "stack_adjust" in subsp["tags"]
    addsp = _by_asm(scan("ff430091c0035fd6"), "add sp, sp, #0x10 ; ret")
    assert addsp["stack_delta"] == 16

    movsp = _by_asm(scan("1f000091c0035fd6"), "mov sp, x0 ; ret")
    assert movsp["stack_delta"] is None
    assert "stack_pivot" in movsp["tags"]

    blr = _by_asm(scan("00013fd6", policy=("call",)), "blr x8")
    assert blr["terminator"] == "call"
    br = _by_asm(scan("00011fd6", policy=("jmp",)), "br x8")
    assert br["terminator"] == "jmp"

    bti = _by_asm(scan("5f2403d5e00301aac0035fd6"), "bti c ; mov x0, x1 ; ret")
    assert bti["has_endbr64"] is True
    assert "bti" in bti["tags"]

    # ret* / br terminators are only produced when requested via policy.
    assert scan("c0035fd6", policy=("syscall",)) == []


def test_memory_indirect_call_jmp_terminators() -> None:
    csu = bytes.fromhex("4c89f24c89ee4489e741ff14df")
    assert scan_code_blob(csu, depth=6) == []  # default policy does not index indirect calls
    gadgets = scan_code_blob(csu, depth=6, policy=("ret", "syscall", "call"))
    g = _by_asm(
        gadgets,
        "mov rdx, r14 ; mov rsi, r13 ; mov edi, r12d ; call qword ptr [r15 + rbx*8]",
    )
    assert g["offsets"] == [0]
    assert g["terminator"] == "call"
    assert g["reads_memory"] is True
    assert "call" in g["tags"]
    assert g["has_branch"] is False

    jmp_mem = scan_code_blob(bytes.fromhex("ff25deadbeef"), policy=("jmp",))
    assert any(
        g["terminator"] == "jmp" and g["asm"].startswith("jmp qword ptr [rip") for g in jmp_mem
    )
    # Bare register form still works alongside memory forms.
    assert any(g["asm"] == "call rax" and g["terminator"] == "call"
               for g in scan_code_blob(bytes.fromhex("ffd0"), policy=("call",)))


def test_privileged_and_32bit_tags() -> None:
    out = _by_asm(scan_code_blob(bytes.fromhex("ef5fc3")), "out dx, eax ; pop rdi ; ret")
    assert out["has_privileged"] is True
    assert "privileged" in out["tags"]

    clean = _by_asm(scan_code_blob(bytes.fromhex("5fc3")), "pop rdi ; ret")
    assert clean["has_privileged"] is False
    assert clean["uses_32bit"] is False
    assert "privileged" not in clean["tags"]

    xchg32 = _by_asm(scan_code_blob(bytes.fromhex("94c3")), "xchg esp, eax ; ret")
    assert xchg32["uses_32bit"] is True
    assert "32bit_reg" in xchg32["tags"]

    xchg64 = _by_asm(scan_code_blob(bytes.fromhex("4894c3")), "xchg rsp, rax ; ret")
    assert xchg64["uses_32bit"] is False
    assert "32bit_reg" not in xchg64["tags"]


def test_retf_policy_and_semantics() -> None:
    # retf is not indexed under the default near-ret policy.
    assert scan_code_blob(bytes.fromhex("5fcb")) == []
    retf = _by_asm(scan_code_blob(bytes.fromhex("5fcb"), policy=("ret", "retf")), "pop rdi ; retf")
    assert retf["terminator"] == "retf"
    assert "retf" in retf["tags"]
    assert "ret" not in retf["tags"]
    assert retf["stack_delta"] is None
    retf_imm = _by_asm(
        scan_code_blob(bytes.fromhex("5fca1000"), policy=("retf",)), "pop rdi ; retf 0x10"
    )
    assert retf_imm["terminator"] == "retf"
    assert "ret" not in retf_imm["tags"]


def test_prefixed_call_is_detected_as_intermediate_branch() -> None:
    g = _by_asm(scan_code_blob(bytes.fromhex("f2ffd05fc3")), "bnd call rax ; pop rdi ; ret")
    assert g["has_branch"] is True
    # Has_branch keeps such gadgets out of default no_branches queries.
