"""Capstone-based gadget scanner (terminator-driven reverse disassembly) with semantics."""

from __future__ import annotations

import multiprocessing as mp
import os
from concurrent.futures import ProcessPoolExecutor
from typing import Any

from capstone import (
    CS_ARCH_ARM64,
    CS_ARCH_X86,
    CS_MODE_16,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    Cs,
)

from agentic_pwndbg.elf_reader import ElfFile

INDEX_FORMAT_VERSION = 3

SUPPORTED_ARCHES = ("x86_64", "x86", "aarch64")
TERMINATOR_KINDS = ("ret", "retf", "syscall", "jmp", "call")
DEFAULT_POLICY: tuple[str, ...] = ("ret", "syscall")

_PTRSIZE = {64: 8, 32: 4}
_REX_BYTES = range(0x40, 0x50)

# Registers that do not represent general-purpose state for clobber tracking.
_NON_GPR_REGS = {
    "rip",
    "eip",
    "ip",
    "rflags",
    "eflags",
    "flags",
    "ss",
    "cs",
    "ds",
    "es",
    "fs",
    "gs",
    "st0",
    "st1",
    "st2",
    "st3",
    "st4",
    "st5",
    "st6",
    "st7",
    "xzr",
    "wzr",
    "nzcv",
    "cpsr",
}

_REG_SUB_MAP: dict[str, str] = {}
for _full, _subs in {
    "rax": ("eax", "ax", "al", "ah"),
    "rbx": ("ebx", "bx", "bl", "bh"),
    "rcx": ("ecx", "cx", "cl", "ch"),
    "rdx": ("edx", "dx", "dl", "dh"),
    "rsi": ("esi", "si", "sil"),
    "rdi": ("edi", "di", "dil"),
    "rbp": ("ebp", "bp", "bpl"),
    "rsp": ("esp", "sp", "spl"),
    "rip": ("eip", "ip"),
    "rflags": ("eflags", "flags"),
}.items():
    for _sub in _subs:
        _REG_SUB_MAP[_sub] = _full
for _n in range(8, 16):
    _base = f"r{_n}"
    for _suffix in ("", "d", "w", "b"):
        _REG_SUB_MAP[f"{_base}{_suffix}"] = _base
# AArch64 register aliases (wN -> xN, lr/fp aliases, stack pointer variants).
_ARM64_REG_MAP: dict[str, str] = {}
for _n in range(0, 31):
    _ARM64_REG_MAP[f"w{_n}"] = f"x{_n}"
_ARM64_REG_MAP.update({"lr": "x30", "fp": "x29", "wsp": "sp", "ip0": "x16", "ip1": "x17"})

# Mnemonics that unconditionally leave the linear stream; they can never appear
# before the final terminator of a gadget.
_UNCONDITIONAL_STOP = {
    "ret",
    "retf",
    "retfq",
    "jmp",
    "ljmp",
    "iret",
    "iretd",
    "iretq",
    "hlt",
    "ud2",
    "int",
    "int3",
    "into",
    "sysenter",
    "sysexit",
}

_ARM64_UNCONDITIONAL_STOP = {
    "ret",
    "retaa",
    "retab",
    "br",
    "eret",
    "b",
    "brk",
    "hlt",
    "udf",
}


# Privileged / dangerous instructions: indexed and tagged so ranking can push them
# to the bottom (and agents can filter them via `constraints.semantic`).
_PRIVILEGED_MNEMONICS = {
    "in",
    "insb",
    "insw",
    "insd",
    "out",
    "outsb",
    "outsw",
    "outsd",
    "cli",
    "sti",
    "hlt",
    "lgdt",
    "lidt",
    "lldt",
    "ltr",
    "lmsw",
    "smsw",
    "rdmsr",
    "wrmsr",
    "rdpmc",
    "sysenter",
    "sysexit",
    "swapgs",
    "iret",
    "iretd",
    "iretq",
    "int",
    "int1",
    "int3",
    "into",
    "icebp",
    "ud2",
    "fnsave",
    "fnstsw",
    "frstor",
    "invlpg",
    "wbinvd",
    "invd",
    "xsetbv",
    "wrpkru",
    "vmcall",
    "vmlaunch",
    "vmresume",
    "vmxoff",
}

# 32-bit general-purpose register names (used to flag partial/32-bit width ops in long mode).
_X86_32BIT_REG_NAMES = {
    "eax",
    "ebx",
    "ecx",
    "edx",
    "esi",
    "edi",
    "ebp",
    "esp",
    "eip",
    *(f"r{n}d" for n in range(8, 16)),
    "eflags",
}


def _base_mnemonic(mnemonic: str) -> str:
    """Strip instruction prefixes Capstone renders as separate words (`bnd call`, `rep movs`)."""
    low = mnemonic.lower().strip()
    if " " in low:
        return low.split()[-1]
    return low


def _is_unconditional_stop(mnemonic: str, arch: str) -> bool:
    base = _base_mnemonic(mnemonic)
    if arch == "aarch64":
        return base in _ARM64_UNCONDITIONAL_STOP or base.startswith("ret")
    return base in _UNCONDITIONAL_STOP


# Instructions whose explicit operands do not fully describe memory effects.
_AMBIGUOUS_MEMORY_MNEMONICS = {
    "xlat",
    "xlatb",
    "maskmovq",
    "maskmovdqu",
    "cmpxchg8b",
    "cmpxchg16b",
    "fxsave",
    "fxrstor",
    "xsave",
    "xrstor",
    "stosb",
    "stosw",
    "stosd",
    "stosq",
    "movsb",
    "movsw",
    "movsd",
    "movsq",
    "lodsb",
    "lodsw",
    "lodsd",
    "lodsq",
    "scasb",
    "scasw",
    "scasd",
    "scasq",
    "cmpsb",
    "cmpsw",
    "cmpsd",
    "cmpsq",
}


def normalize_policy(terminators: list[str] | tuple[str, ...] | set[str] | None) -> tuple[str, ...]:
    """Normalize a terminator selection into a sorted tuple of policy kinds."""
    if not terminators:
        return DEFAULT_POLICY
    kinds: set[str] = set()
    for term in terminators:
        t = str(term).strip().lower()
        if t in ("", "none"):
            continue
        if t == "any":
            kinds.update(TERMINATOR_KINDS)
        elif t == "ret_imm":
            kinds.add("ret")
        elif t in TERMINATOR_KINDS:
            kinds.add(t)
        else:
            raise ValueError(
                f"Unsupported terminator kind {term!r}; expected one of {list(TERMINATOR_KINDS)} or 'any'"
            )
    if not kinds:
        return DEFAULT_POLICY
    return tuple(sorted(kinds))


def policy_key(policy: tuple[str, ...]) -> str:
    return "+".join(policy)


def normalize_reg(name: str, arch: str = "x86_64") -> str:
    lower = name.strip().lower()
    if arch == "aarch64":
        return _ARM64_REG_MAP.get(lower, lower)
    return _REG_SUB_MAP.get(lower, lower)


def _cs_arch(arch: str) -> int:
    if arch == "aarch64":
        return CS_ARCH_ARM64
    if arch in ("x86_64", "x86"):
        return CS_ARCH_X86
    raise ValueError(f"Unsupported architecture for gadget scanning: {arch!r}")


def _cs_mode(arch: str, bits: int) -> int:
    if arch == "aarch64":
        return CS_MODE_ARM
    if arch in ("x86_64", "x86"):
        if bits == 64:
            return CS_MODE_64
        if bits == 32:
            return CS_MODE_32
        return CS_MODE_16
    raise ValueError(f"Unsupported architecture for gadget scanning: {arch!r}")


def make_disassembler(arch: str, bits: int, *, detail: bool) -> Cs:
    md = Cs(_cs_arch(arch), _cs_mode(arch, bits))
    md.detail = detail
    return md


def _find_terminators_arm64(
    code: bytes,
    base_vaddr: int,
    policy: tuple[str, ...],
    endian: str = "little",
) -> list[tuple[int, int, str]]:
    """Scan 4-byte aligned AArch64 instructions for ret/svc/br/blr terminators."""
    import struct

    out: list[tuple[int, int, str]] = []
    bo = "<" if endian == "little" else ">"
    for off in range(0, len(code) - 3, 4):
        (word,) = struct.unpack_from(f"{bo}I", code, off)
        kind: str | None = None
        if "ret" in policy and (word & 0xFFFFFC1F) == 0xD65F0000:
            kind = "ret"
        elif "syscall" in policy and (word & 0xFFE0001F) == 0xD4000001:
            kind = "syscall"
        elif "jmp" in policy and (word & 0xFFFFFC1F) == 0xD61F0000:
            kind = "jmp"
        elif "call" in policy and (word & 0xFFFFFC1F) == 0xD63F0000:
            kind = "call"
        if kind is not None:
            out.append((base_vaddr + off, 4, kind))
    return out


def find_terminators(
    code: bytes,
    base_vaddr: int,
    policy: tuple[str, ...],
    *,
    arch: str = "x86_64",
    endian: str = "little",
    bits: int = 64,
) -> list[tuple[int, int, str]]:
    """Locate candidate terminator instructions: returns `[(addr, length, kind), ...]`."""
    if arch == "aarch64":
        return _find_terminators_arm64(code, base_vaddr, policy, endian=endian)
    out: list[tuple[int, int, str]] = []
    n = len(code)
    if "ret" in policy:
        for opcode, tlen in ((0xC3, 1), (0xC2, 3)):
            pos = 0
            needle = bytes([opcode])
            while True:
                idx = code.find(needle, pos)
                if idx < 0:
                    break
                pos = idx + 1
                if idx + tlen > n:
                    continue
                out.append((base_vaddr + idx, tlen, "ret_imm" if tlen == 3 else "ret"))
    if "retf" in policy:
        # Far returns (retf/retf imm16) are classified separately so they are never
        # mixed into near-`ret` results unless explicitly requested.
        for opcode, tlen in ((0xCB, 1), (0xCA, 3)):
            pos = 0
            needle = bytes([opcode])
            while True:
                idx = code.find(needle, pos)
                if idx < 0:
                    break
                pos = idx + 1
                if idx + tlen > n:
                    continue
                out.append((base_vaddr + idx, tlen, "retf"))
    if "syscall" in policy:
        pos = 0
        needle = b"\x0f\x05"
        while True:
            idx = code.find(needle, pos)
            if idx < 0:
                break
            pos = idx + 1
            out.append((base_vaddr + idx, 2, "syscall"))
    if "jmp" in policy or "call" in policy:
        # Decode every 0xFF byte with Capstone so register-indirect (`ff d0`),
        # memory-indirect (`41 ff 14 df`, `ff 15 disp32`, `ff 25 disp32`) and
        # all REX/SIB/displacement forms get their exact length.
        md = make_disassembler(arch, bits, detail=False)
        pos = 0
        seen_spans: set[tuple[int, int]] = set()
        while True:
            idx = code.find(b"\xff", pos)
            if idx < 0:
                break
            pos = idx + 1
            if idx + 1 >= n:
                break
            starts: list[int] = []
            if idx > 0 and code[idx - 1] in _REX_BYTES:
                starts.append(idx - 1)
            starts.append(idx)
            for start in starts:
                if start < 0 or start >= n:
                    continue
                window = code[start : min(n, start + 15)]
                decoded = list(md.disasm_lite(window, base_vaddr + start, count=1))
                if not decoded:
                    continue
                a, size, mn, op = decoded[0]
                mn_l = mn.lower()
                if mn_l not in ("call", "jmp") or mn_l not in policy:
                    continue
                ff_addr = base_vaddr + idx
                if not (a <= ff_addr < a + size):
                    continue
                # Only indirect forms (FF /2 call, FF /4 jmp); direct call/jmp use E8/E9.
                op_clean = str(op).strip().lower()
                if op_clean.startswith("0x") or op_clean.startswith("-0x"):
                    continue
                span = (a, size)
                if span in seen_spans:
                    continue
                seen_spans.add(span)
                out.append((a, size, mn_l))
    out.sort(key=lambda t: (t[0], t[1], t[2]))
    return out


def _operand_is_mem(op: Any) -> bool:
    # X86_OP_MEM == ARM64_OP_MEM == 3 in Capstone's public operand enums.
    return getattr(op, "type", None) == 3


def _is_jcc(mnemonic: str, arch: str = "x86_64") -> bool:
    if arch == "aarch64":
        return mnemonic.startswith("b.") or mnemonic in ("cbz", "cbnz", "tbz", "tbnz")
    if mnemonic == "jmp":
        return False
    if mnemonic.startswith("j") and len(mnemonic) > 1:
        return True
    return mnemonic.startswith("loop")


def _parse_imm(op_str: str) -> int | None:
    text = op_str.strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _extract_semantics(
    insns: list[Any],
    terminator_type: str,
    bits: int,
    arch: str = "x86_64",
) -> dict[str, Any]:
    """Compute structured semantics for one decoded gadget instruction sequence."""
    ptrsize = _PTRSIZE.get(bits, 8)
    sp_reg = "sp" if arch == "aarch64" else "rsp"
    regs_read: set[str] = set()
    regs_write: set[str] = set()
    reads_memory = False
    writes_memory = False
    unknown_effects = False
    has_branch = False
    has_endbr64 = False
    stack_pivot = False
    stack_adjust = False
    stack_unknown = False
    stack_delta: int | None = 0
    pop_regs: list[str] = []
    set_regs: set[str] = set()
    last_write_kind: dict[str, str] = {}
    tags: set[str] = set()
    has_privileged = False
    uses_32bit = False

    # Reject sequences that could never reach the final terminator.
    for insn in insns[:-1]:
        if _is_unconditional_stop(insn.mnemonic.lower(), arch):
            return {"_rejected": True}

    for idx, insn in enumerate(insns):
        mnemonic = insn.mnemonic.lower()
        op_str = " ".join(str(insn.op_str).split())
        is_last = idx == len(insns) - 1

        if idx == 0 and (mnemonic == "endbr64" or (arch == "aarch64" and mnemonic == "bti")):
            has_endbr64 = True
            tags.add(mnemonic)

        try:
            read_ids, write_ids = insn.regs_access()
        except Exception:
            read_ids, write_ids = [], []
            unknown_effects = True
        raw_read_names = [insn.reg_name(r) for r in read_ids]
        raw_write_names = [insn.reg_name(r) for r in write_ids]
        insn_read = {normalize_reg(name, arch) for name in raw_read_names}
        insn_write = {normalize_reg(name, arch) for name in raw_write_names}
        insn_read -= _NON_GPR_REGS
        insn_write -= _NON_GPR_REGS
        regs_read |= insn_read
        regs_write |= insn_write
        if arch == "x86_64" and any(
            name in _X86_32BIT_REG_NAMES for name in raw_write_names
        ):
            uses_32bit = True
        base_mn = _base_mnemonic(mnemonic)
        if base_mn in _PRIVILEGED_MNEMONICS:
            has_privileged = True
            tags.add("privileged")

        # Memory access detection (skip LEA: it computes an address without touching memory).
        if mnemonic != "lea":
            for op in getattr(insn, "operands", []) or []:
                if not _operand_is_mem(op):
                    continue
                access = int(getattr(op, "access", 0) or 0)
                if access & 0x2:  # CS_AC_WRITE
                    writes_memory = True
                elif access & 0x1:  # CS_AC_READ
                    reads_memory = True
                else:
                    unknown_effects = True
        if base_mn in _AMBIGUOUS_MEMORY_MNEMONICS:
            if base_mn.startswith(("mov", "lods", "cmps", "scas")):
                reads_memory = True
            if base_mn.startswith(("mov", "stos")):
                writes_memory = True
            unknown_effects = True

        # Stack delta modelling.
        if mnemonic == "push":
            stack_delta = None if stack_delta is None else stack_delta - ptrsize
        elif mnemonic == "pop":
            target = normalize_reg(op_str.split(",")[0].strip(), arch) if op_str else ""
            if target == sp_reg:
                stack_unknown = True
                stack_pivot = True
            elif target in _NON_GPR_REGS or not target:
                stack_unknown = True
            else:
                stack_delta = None if stack_delta is None else stack_delta + ptrsize
                pop_regs.append(target)
                last_write_kind[target] = "pop"
        elif mnemonic in ("add", "sub"):
            parts = [p.strip() for p in op_str.split(",")]
            imm: int | None = None
            matched_sp = False
            if arch == "aarch64":
                if (
                    len(parts) == 3
                    and normalize_reg(parts[0], arch) == sp_reg
                    and normalize_reg(parts[1], arch) == sp_reg
                ):
                    matched_sp = True
                    imm = _parse_imm(parts[2].lstrip("#"))
            elif len(parts) == 2 and normalize_reg(parts[0], arch) == sp_reg:
                matched_sp = True
                imm = _parse_imm(parts[1])
            if matched_sp:
                if imm is None:
                    stack_unknown = True
                    stack_adjust = True
                else:
                    delta = imm if mnemonic == "add" else -imm
                    stack_delta = None if stack_delta is None else stack_delta + delta
                    stack_adjust = True
        elif mnemonic == "leave":
            stack_unknown = True
            stack_pivot = True
        elif sp_reg in insn_write and mnemonic not in (
            "push",
            "pop",
            "add",
            "sub",
            "ret",
            "retf",
            "retfq",
            "call",
            "jmp",
            "syscall",
            "br",
            "blr",
            "svc",
        ):
            stack_unknown = True
            stack_adjust = True

        if is_last:
            if base_mn in ("ret", "retf", "retfq") or (
                arch == "aarch64" and mnemonic.startswith("ret")
            ):
                if arch == "aarch64":
                    tags.add("ret")
                elif base_mn == "ret":
                    imm = 0
                    if op_str:
                        parsed = _parse_imm(op_str)
                        if parsed is not None:
                            imm = parsed
                    stack_delta = None if stack_delta is None else stack_delta + ptrsize + imm
                    tags.add("ret_imm" if imm else "ret")
                else:
                    stack_unknown = True
                    tags.add("retf")
            elif base_mn in ("syscall", "svc"):
                tags.add("syscall")
            elif base_mn in ("jmp", "call", "br", "blr"):
                kind = "call" if base_mn in ("call", "blr") else "jmp"
                tags.add(kind)
                if arch != "aarch64":
                    stack_unknown = True
            elif base_mn == "retn":
                stack_delta = None if stack_delta is None else stack_delta + ptrsize
                tags.add("ret")
        else:
            if base_mn in ("call", "bl", "blr") or _is_jcc(base_mn, arch):
                has_branch = True
            if base_mn in ("syscall", "svc"):
                tags.add("syscall")

        if base_mn in ("mov", "xchg") and sp_reg in insn_write:
            stack_pivot = True

        for reg in sorted(insn_write):
            if reg == sp_reg:
                continue
            if mnemonic == "pop" and reg in pop_regs:
                last_write_kind[reg] = "pop"
            else:
                set_regs.add(reg)
                last_write_kind[reg] = mnemonic

    if stack_unknown:
        stack_delta = None
    if stack_pivot:
        tags.add("stack_pivot")
    if stack_adjust:
        tags.add("stack_adjust")
    if pop_regs:
        for reg in pop_regs:
            tags.add(f"pop_reg:{reg}")
        tags.add(f"pop_regs:{','.join(pop_regs)}")
    for reg in set_regs:
        tags.add(f"set_reg:{reg}")
    for reg, kind in last_write_kind.items():
        if kind == "pop":
            tags.add(f"pop_final:{reg}")
    if reads_memory:
        tags.add("read_mem")
    if writes_memory:
        tags.add("write_mem")
    if unknown_effects:
        tags.add("unknown_effects")

    non_endbr = [i.mnemonic.lower() for i in insns]
    if non_endbr and non_endbr[0] == "endbr64":
        non_endbr = non_endbr[1:]
    if arch != "aarch64" and non_endbr == ["leave", "ret"]:
        tags.add("leave_ret")
        tags.add("stack_pivot")
    if terminator_type in ("ret", "ret_imm"):
        # `ret` / `ret_imm` tags are added on the last instruction above.
        if terminator_type == "ret_imm" and "ret_imm" not in tags:
            tags.add("ret_imm")
    elif terminator_type == "syscall":
        tags.add("syscall")
    elif terminator_type == "retf":
        tags.add("retf")
    if uses_32bit:
        tags.add("32bit_reg")

    return {
        "_rejected": False,
        "asm": " ; ".join(
            f"{i.mnemonic} {i.op_str}".strip() if i.op_str else i.mnemonic for i in insns
        ),
        "depth": len(insns),
        "terminator": terminator_type,
        "stack_delta": stack_delta,
        "reads_memory": reads_memory,
        "writes_memory": writes_memory,
        "regs_read": sorted(regs_read),
        "regs_write": sorted(regs_write),
        "has_branch": has_branch,
        "has_endbr64": has_endbr64,
        "tags": sorted(tags),
        "unknown_effects": unknown_effects,
        "has_privileged": has_privileged,
        "uses_32bit": uses_32bit,
    }


def _asm_from_lite(insns_lite: list[tuple[Any, ...]]) -> str:
    parts: list[str] = []
    for _addr, _size, mnemonic, op_str in insns_lite:
        op = " ".join(str(op_str).split())
        parts.append(f"{mnemonic} {op}".strip() if op else str(mnemonic))
    return " ; ".join(parts)


def _scan_chunk(
    code: bytes,
    base_v: int,
    arch: str,
    bits: int,
    depth: int,
    terminator_chunk: list[tuple[int, int, str]],
) -> dict[tuple[str, str], dict[str, Any]]:
    """Scan a subset of terminators within one executable segment (pure, fork-safe)."""
    md_lite = make_disassembler(arch, bits, detail=False)
    md_detail = make_disassembler(arch, bits, detail=True)
    max_window = depth * (4 if arch == "aarch64" else 15)
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    code_len = len(code)
    for t_addr, tlen, ttype in terminator_chunk:
        t_off = t_addr - base_v
        end_off = t_off + tlen
        if t_off < 0 or end_off > code_len:
            continue
        if arch == "aarch64":
            lo_off = max(0, t_off - 4 * (depth - 1))
            start_offsets = range(t_off, lo_off - 1, -4)
        else:
            lo_off = max(0, t_off - max_window)
            start_offsets = range(t_off, lo_off - 1, -1)
        for s_off in start_offsets:
            start_addr = base_v + s_off
            chunk = code[s_off:end_off]
            insns_lite = list(md_lite.disasm_lite(chunk, start_addr, count=depth + 1))
            if not insns_lite or len(insns_lite) > depth:
                continue
            last_addr, last_size = insns_lite[-1][0], insns_lite[-1][1]
            if last_addr != t_addr or last_addr + last_size != base_v + end_off:
                continue
            rejected = False
            for _addr, _size, mn, _op in insns_lite[:-1]:
                if _is_unconditional_stop(mn.lower(), arch):
                    rejected = True
                    break
            if rejected:
                continue
            raw_hex = bytes(chunk).hex()
            lite_asm = _asm_from_lite(insns_lite)
            key = (lite_asm, raw_hex)
            existing = by_key.get(key)
            if existing is not None:
                existing["offsets"].append(start_addr)
                continue
            # Only decode with detail once per unique gadget sequence (per chunk).
            detail_insns = list(md_detail.disasm(chunk, start_addr))
            if not detail_insns or len(detail_insns) > depth:
                continue
            d_last = detail_insns[-1]
            if d_last.address != t_addr or d_last.address + d_last.size != base_v + end_off:
                continue
            sem = _extract_semantics(detail_insns, ttype, bits, arch)
            if sem.pop("_rejected", False):
                continue
            asm = sem.pop("asm")
            by_key[key] = {
                "offsets": [start_addr],
                "bytes": raw_hex,
                "asm": asm,
                "length": len(chunk),
                **sem,
            }
    return by_key


def _worker_segment_cache() -> dict[str, Any]:
    cache = globals().get("_SCAN_WORKER_CACHE")
    if cache is None:
        cache = {}
        globals()["_SCAN_WORKER_CACHE"] = cache
    return cache  # type: ignore[no-any-return]


def _scan_chunk_worker(
    task: tuple[str, int, int, tuple[str, ...], list[tuple[int, int, str]]],
) -> dict[tuple[str, str], dict[str, Any]]:
    path, seg_index, depth, policy, terminator_chunk = task
    cache = _worker_segment_cache()
    try:
        st = os.stat(path)
        file_key = (path, st.st_mtime_ns, st.st_size, seg_index)
    except OSError:
        file_key = (path, 0, 0, seg_index)
    seg = cache.get(file_key)
    if seg is None:
        elf = ElfFile.from_path(path)
        segments = elf.exec_segments()
        if seg_index >= len(segments):
            return {}
        exec_seg = segments[seg_index]
        seg = (exec_seg.code_bytes(elf.raw), exec_seg.vaddr, elf.arch, elf.bits)
        cache[file_key] = seg
    code, base_v, arch, bits = seg
    return _scan_chunk(code, base_v, arch, bits, depth, terminator_chunk)


def _scan_worker_count(terminator_total: int, total_bytes: int) -> int:
    raw = os.environ.get("AGENTIC_PWNDBG_SCAN_WORKERS", "").strip()
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            return 1
    if terminator_total < 4000 or total_bytes < 200_000:
        return 1
    cpu = os.cpu_count() or 1
    if cpu <= 1 or "fork" not in mp.get_all_start_methods():
        return 1
    # Cap workers to avoid excessive fork overhead / memory spikes.
    return max(1, min(8, cpu))


def scan_elf(
    elf: ElfFile,
    *,
    depth: int = 6,
    policy: tuple[str, ...] = DEFAULT_POLICY,
) -> list[dict[str, Any]]:
    """Scan executable segments of `elf` and return deduplicated gadget entries."""
    if elf.arch not in SUPPORTED_ARCHES:
        raise ValueError(
            f"Unsupported architecture {elf.arch!r} for gadget scanning; supported: {list(SUPPORTED_ARCHES)}"
        )
    depth = max(1, min(int(depth), 10))
    policy = normalize_policy(policy)

    exec_segments = [s for s in elf.exec_segments() if s.filesz > 0]
    if not exec_segments:
        return []
    segment_codes = [s.code_bytes(elf.raw) for s in exec_segments]
    segment_terms = [
        find_terminators(
            code, seg.vaddr, policy, arch=elf.arch, endian=elf.endian, bits=elf.bits
        )
        for code, seg in zip(segment_codes, exec_segments, strict=True)
    ]
    terminator_total = sum(len(t) for t in segment_terms)
    total_bytes = sum(len(c) for c in segment_codes)
    workers = _scan_worker_count(terminator_total, total_bytes)

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    if workers > 1 and elf.path:
        tasks: list[tuple[str, int, int, tuple[str, ...], list[tuple[int, int, str]]]] = []
        for seg_index, terms in enumerate(segment_terms):
            if not terms:
                continue
            n_chunks = min(workers, len(terms))
            for i in range(n_chunks):
                chunk = terms[i::n_chunks]
                if chunk:
                    tasks.append((elf.path, seg_index, depth, policy, chunk))
        try:
            ctx = mp.get_context("fork")
            with ProcessPoolExecutor(max_workers=min(workers, len(tasks)), mp_context=ctx) as ex:
                partials = list(ex.map(_scan_chunk_worker, tasks))
        except Exception:
            partials = []
            workers = 1
        if partials:
            _merge_partials(merged, partials)
    if workers == 1 or not merged:
        for code, seg, terms in zip(segment_codes, exec_segments, segment_terms, strict=True):
            if not terms:
                continue
            _merge_pairs(merged, _scan_chunk(code, seg.vaddr, elf.arch, elf.bits, depth, terms))

    result = list(merged.values())
    for entry in result:
        entry["offsets"] = sorted(set(entry["offsets"]))
    result.sort(key=lambda e: (e["offsets"][0], e["bytes"], e["asm"]))
    return result


def _merge_pairs(
    merged: dict[tuple[str, str], dict[str, Any]],
    partial: dict[tuple[str, str], dict[str, Any]],
) -> None:
    for key, entry in partial.items():
        existing = merged.get(key)
        if existing is None:
            merged[key] = entry
        else:
            existing["offsets"].extend(entry["offsets"])


def _merge_partials(
    merged: dict[tuple[str, str], dict[str, Any]],
    partials: list[dict[tuple[str, str], dict[str, Any]]],
) -> None:
    for partial in partials:
        _merge_pairs(merged, partial)


def scan_code_blob(
    code: bytes,
    base_vaddr: int = 0,
    *,
    bits: int = 64,
    arch: str = "x86_64",
    depth: int = 6,
    policy: tuple[str, ...] = DEFAULT_POLICY,
) -> list[dict[str, Any]]:
    """Convenience scanner over a raw executable byte blob (for tests/tools)."""
    import struct

    if bits == 64:
        ehdr_size, phentsize = 64, 56
        machine = 62 if arch == "x86_64" else (183 if arch == "aarch64" else 3)
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
            2,  # ET_EXEC
            machine,
            1,  # e_version
            base_vaddr,  # e_entry
            ehdr_size,  # e_phoff
            0,  # e_shoff
            0,  # e_flags
            ehdr_size,  # e_ehsize
            phentsize,  # e_phentsize
            1,  # e_phnum
            0,  # e_shentsize
            0,  # e_shnum
            0,  # e_shstrndx
        )
        code_off = ehdr_size + phentsize
        phdr = struct.pack(
            "<IIQQQQQQ",
            1,  # PT_LOAD
            5,  # R+X
            code_off,
            base_vaddr,
            base_vaddr,
            len(code),
            len(code),
            0x1000,
        )
    else:
        ehdr_size, phentsize = 52, 32
        ehdr = struct.pack(
            "<16sHHIIIIIHHHHHH",
            b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
            2,
            3,
            1,
            base_vaddr,
            ehdr_size,
            0,
            0,
            ehdr_size,
            phentsize,
            1,
            0,
            0,
            0,
        )
        code_off = ehdr_size + phentsize
        phdr = struct.pack(
            "<IIIIIIII",
            1,
            code_off,
            base_vaddr,
            base_vaddr,
            len(code),
            len(code),
            5,
            0x1000,
        )
    raw = ehdr + phdr + code
    elf = ElfFile.from_bytes(raw, path=None)
    return scan_elf(elf, depth=depth, policy=policy)
