"""Minimal pure-stdlib ELF32/ELF64 reader shared by the MCP server and GDB bridge.

This module MUST remain strictly Python standard-library only: it is imported by
the in-process GDB bridge (GDB's embedded Python), where third-party packages
such as pyelftools are not guaranteed to be installed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from itertools import chain
from pathlib import Path
from typing import Any

ELF_MAGIC = b"\x7fELF"

ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

ET_REL = 1
ET_EXEC = 2
ET_DYN = 3

PT_LOAD = 1
PT_NOTE = 4
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_SYMTAB = 2
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_DYNSYM = 11

NT_GNU_BUILD_ID = 3

SHN_UNDEF = 0
SHN_ABS = 0xFFF1

STB_GLOBAL = 1
STB_WEAK = 2

STT_FUNC = 2

_EM_386 = 3
_EM_AARCH64 = 183
_EM_X86_64 = 62

_MACHINE_ARCH = {
    _EM_X86_64: "x86_64",
    _EM_386: "x86",
    _EM_AARCH64: "aarch64",
}


class ElfError(ValueError):
    """Raised when a file is not a supported/malformed ELF image."""


@dataclass(frozen=True)
class ExecSegment:
    """Executable PT_LOAD segment in ELF virtual-address space."""

    vaddr: int
    offset: int
    filesz: int
    memsz: int
    flags: int

    def code_bytes(self, raw: bytes) -> bytes:
        return raw[self.offset : self.offset + self.filesz]


@dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    size: int
    bind: int
    type: int
    shndx: int
    source: str  # "symtab" | "dynsym"


@dataclass(frozen=True)
class Section:
    name: str
    type: int
    offset: int
    size: int
    addr: int
    link: int
    entsize: int


@dataclass(frozen=True)
class ProgramSegment:
    type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


@dataclass
class ElfFile:
    path: str | None
    raw: bytes
    bits: int  # 32 or 64
    endian: str  # "little" | "big"
    e_type: int
    e_machine: int
    segments: list[ProgramSegment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)

    # ------------------------------------------------------------------ parsing
    @classmethod
    def from_path(cls, path: str | Path) -> ElfFile:
        resolved = Path(path).expanduser()
        if not resolved.is_file():
            raise ElfError(f"ELF file not found: {path}")
        try:
            raw = resolved.read_bytes()
        except OSError as exc:
            raise ElfError(f"Cannot read ELF file {path}: {exc}") from exc
        return cls.from_bytes(raw, path=str(resolved))

    @classmethod
    def from_bytes(cls, raw: bytes, *, path: str | None = None) -> ElfFile:
        if len(raw) < 52 or raw[:4] != ELF_MAGIC:
            raise ElfError("Not an ELF file (bad magic or truncated header)")
        ei_class = raw[4]
        ei_data = raw[5]
        if ei_class not in (ELFCLASS32, ELFCLASS64):
            raise ElfError(f"Unsupported ELF class: {ei_class}")
        if ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
            raise ElfError(f"Unsupported ELF data encoding: {ei_data}")
        bits = 32 if ei_class == ELFCLASS32 else 64
        endian = "little" if ei_data == ELFDATA2LSB else "big"
        bo = "<" if endian == "little" else ">"

        if bits == 64:
            if len(raw) < 64:
                raise ElfError("Truncated ELF64 header")
            (
                e_type,
                e_machine,
                _e_version,
                _e_entry,
                e_phoff,
                e_shoff,
                _e_flags,
                _e_ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                e_shstrndx,
            ) = struct.unpack_from(f"{bo}HHIQQQIHHHHHH", raw, 16)
        else:
            if len(raw) < 52:
                raise ElfError("Truncated ELF32 header")
            (
                e_type,
                e_machine,
                _e_version,
                _e_entry,
                e_phoff,
                e_shoff,
                _e_flags,
                _e_ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                e_shstrndx,
            ) = struct.unpack_from(f"{bo}HHIIIIIHHHHHH", raw, 16)

        segments = _parse_program_headers(raw, bits, bo, e_phoff, e_phentsize, e_phnum)
        sections = _parse_section_headers(
            raw, bits, bo, e_shoff, e_shentsize, e_shnum, e_shstrndx
        )
        return cls(
            path=path,
            raw=raw,
            bits=bits,
            endian=endian,
            e_type=e_type,
            e_machine=e_machine,
            segments=segments,
            sections=sections,
        )

    # ---------------------------------------------------------------- properties
    @property
    def arch(self) -> str:
        return _MACHINE_ARCH.get(self.e_machine, f"unknown-{self.e_machine}")

    @property
    def is_pie(self) -> bool:
        return self.e_type == ET_DYN

    @property
    def is_executable(self) -> bool:
        return self.e_type in (ET_EXEC, ET_DYN)

    @property
    def build_id(self) -> str | None:
        """Return the GNU Build-ID from a program or section note."""
        notes = chain(
            ((seg.offset, seg.filesz) for seg in self.segments if seg.type == PT_NOTE),
            (
                (sec.offset, sec.size)
                for sec in self.sections
                if sec.type == SHT_NOTE and sec.name == ".note.gnu.build-id"
            ),
        )
        header = struct.Struct("<III" if self.endian == "little" else ">III")
        for offset, size in notes:
            end = offset + size
            if end > len(self.raw):
                continue
            while offset + header.size <= end:
                namesz, descsz, note_type = header.unpack_from(self.raw, offset)
                name_start = offset + header.size
                desc_start = name_start + ((namesz + 3) & ~3)
                desc_end = desc_start + descsz
                if desc_end > end:
                    break
                if (
                    note_type == NT_GNU_BUILD_ID
                    and namesz == 4
                    and descsz
                    and self.raw[name_start : name_start + namesz] == b"GNU\x00"
                ):
                    return self.raw[desc_start:desc_end].hex()
                offset = desc_start + ((descsz + 3) & ~3)
        return None

    def image_base(self) -> int | None:
        """Lowest PT_LOAD virtual address (0x400000 for a typical non-PIE executable)."""
        vaddrs = [seg.vaddr for seg in self.segments if seg.type == PT_LOAD]
        return min(vaddrs) if vaddrs else None

    def exec_segments(self) -> list[ExecSegment]:
        out: list[ExecSegment] = []
        for seg in self.segments:
            if seg.type == PT_LOAD and (seg.flags & PF_X):
                out.append(
                    ExecSegment(
                        vaddr=seg.vaddr,
                        offset=seg.offset,
                        filesz=seg.filesz,
                        memsz=seg.memsz,
                        flags=seg.flags,
                    )
                )
        out.sort(key=lambda s: s.vaddr)
        return out

    def exec_ranges(self) -> list[tuple[int, int]]:
        return [(s.vaddr, s.vaddr + s.filesz) for s in self.exec_segments() if s.filesz > 0]

    # --------------------------------------------------------------- memory access
    def vaddr_to_offset(self, vaddr: int, size: int = 1) -> int | None:
        for seg in self.segments:
            if seg.type != PT_LOAD:
                continue
            if seg.vaddr <= vaddr and vaddr + size <= seg.vaddr + seg.filesz:
                return seg.offset + (vaddr - seg.vaddr)
        return None

    def read_vaddr(self, vaddr: int, size: int) -> bytes | None:
        off = self.vaddr_to_offset(vaddr, size)
        if off is None:
            return None
        return self.raw[off : off + size]

    # ------------------------------------------------------------------- symbols
    def _symbols_from_section(self, sec: Section, strtab: bytes, source: str) -> list[Symbol]:
        if sec.entsize:
            entsize = sec.entsize
        else:
            entsize = 24 if self.bits == 64 else 16
        if entsize <= 0:
            return []
        count = sec.size // entsize
        # Cap pathological counts (corrupted files).
        count = min(count, 4_000_000)
        out: list[Symbol] = []
        bo = "<" if self.endian == "little" else ">"
        for i in range(count):
            base = sec.offset + i * entsize
            if base + entsize > len(self.raw):
                break
            if self.bits == 64:
                st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    f"{bo}IBBHQQ", self.raw, base
                )
            else:
                st_name, st_value, st_size, st_info, _st_other, st_shndx = struct.unpack_from(
                    f"{bo}IIIBBH", self.raw, base
                )
            name = _cstr(strtab, st_name)
            if not name:
                continue
            out.append(
                Symbol(
                    name=name,
                    value=st_value,
                    size=st_size,
                    bind=(st_info >> 4) & 0xF,
                    type=st_info & 0xF,
                    shndx=st_shndx,
                    source=source,
                )
            )
        return out

    def all_symbols(self) -> dict[str, list[Symbol]]:
        """Return all defined symbols from SHT_DYNSYM and SHT_SYMTAB grouped by name."""
        result: dict[str, list[Symbol]] = {}
        for sec in self.sections:
            if sec.type not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if sec.link < 0 or sec.link >= len(self.sections):
                continue
            str_sec = self.sections[sec.link]
            strtab = self.raw[str_sec.offset : str_sec.offset + str_sec.size]
            source = "symtab" if sec.type == SHT_SYMTAB else "dynsym"
            for sym in self._symbols_from_section(sec, strtab, source):
                if sym.shndx == SHN_UNDEF:
                    continue
                result.setdefault(sym.name, []).append(sym)
        return result

    def symbols(self, names: set[str] | None = None) -> dict[str, list[Symbol]]:
        syms = self.all_symbols()
        if names is None:
            return syms
        return {k: v for k, v in syms.items() if k in names}

    def resolve_symbol(self, name: str) -> Symbol | None:
        """Pick the best defined symbol matching `name`.

        Prefers defined function/global symbols; deterministic ordering avoids
        picking an UND weak reference from another module.
        """
        candidates = self.all_symbols().get(name)
        if not candidates:
            return None

        def rank(sym: Symbol) -> tuple[int, int, int, int]:
            defined = 0 if sym.shndx not in (SHN_UNDEF, SHN_ABS) else 1
            func = 0 if sym.type == STT_FUNC else 1
            bind = 0 if sym.bind == STB_GLOBAL else (1 if sym.bind == STB_WEAK else 2)
            source = 0 if sym.source == "symtab" else 1
            return (defined, func, bind, source)

        return sorted(candidates, key=rank)[0]

    # ----------------------------------------------------------------- load bias
    def load_bias_from_mappings(self, mappings: list[dict[str, Any]]) -> int | None:
        """Compute ELF load bias from session mappings `[{start, end, offset, ...}]`.

        For a mapping covering file offset `m.offset` inside a PT_LOAD segment:
            runtime_start = bias + p_vaddr + (m.offset - p_offset)
        =>  bias = m.start - p_vaddr - (m.offset - p_offset)
        """
        biases: list[int] = []
        for m in mappings:
            start = m.get("start")
            off = m.get("offset")
            if not isinstance(start, int) or not isinstance(off, int):
                continue
            if off < 0:
                continue
            for seg in self.segments:
                if seg.type != PT_LOAD:
                    continue
                if seg.offset <= off < seg.offset + max(seg.filesz, 0) or (
                    seg.filesz == 0 and off == seg.offset
                ):
                    biases.append(start - seg.vaddr - (off - seg.offset))
                    break
        if not biases:
            return None
        first = biases[0]
        # All mappings of one module share the same bias up to page granularity.
        if any(abs(b - first) > 0x1000 for b in biases[1:]):
            return None
        return first


def extract_build_id(path: str | Path) -> str | None:
    """Read a local ELF's GNU Build-ID, if available."""
    try:
        return ElfFile.from_path(path).build_id
    except (OSError, ValueError, RuntimeError):
        return None


def _parse_program_headers(
    raw: bytes,
    bits: int,
    bo: str,
    phoff: int,
    phentsize: int,
    phnum: int,
) -> list[ProgramSegment]:
    if phoff <= 0 or phnum <= 0:
        return []
    expected = 56 if bits == 64 else 32
    entsize = phentsize or expected
    if entsize < expected:
        raise ElfError("Invalid program header entry size")
    segments: list[ProgramSegment] = []
    for i in range(min(phnum, 65535)):
        base = phoff + i * entsize
        if base + expected > len(raw):
            break
        if bits == 64:
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                struct.unpack_from(f"{bo}IIQQQQQQ", raw, base)
            )
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = (
                struct.unpack_from(f"{bo}IIIIIIII", raw, base)
            )
        segments.append(
            ProgramSegment(
                type=p_type,
                flags=p_flags,
                offset=p_offset,
                vaddr=p_vaddr,
                filesz=p_filesz,
                memsz=p_memsz,
            )
        )
    return segments


def _parse_section_headers(
    raw: bytes,
    bits: int,
    bo: str,
    shoff: int,
    shentsize: int,
    shnum: int,
    shstrndx: int,
) -> list[Section]:
    if shoff <= 0:
        return []
    expected = 64 if bits == 64 else 40
    entsize = shentsize or expected
    if entsize < expected:
        raise ElfError("Invalid section header entry size")

    def _read_one(idx: int) -> tuple[int, int, int, int, int, int, int, int, int, int] | None:
        base = shoff + idx * entsize
        if base + expected > len(raw):
            return None
        if bits == 64:
            (
                sh_name,
                sh_type,
                _sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                _sh_info,
                _sh_addralign,
                sh_entsize,
            ) = struct.unpack_from(f"{bo}IIQQQQIIQQ", raw, base)
        else:
            (
                sh_name,
                sh_type,
                _sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                _sh_info,
                _sh_addralign,
                sh_entsize,
            ) = struct.unpack_from(f"{bo}IIIIIIIIII", raw, base)
        return (sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsize, 0, 0, 0)

    # Extended section count: e_shnum == 0 => real count stored in section 0 sh_size.
    if shnum == 0:
        first = _read_one(0)
        if first is not None:
            shnum = min(first[4], 65535)
    if shnum <= 0:
        return []
    shstrtab_idx = shstrndx if shstrndx < 0xFF00 else 0

    raw_headers: list[tuple[int, int, int, int, int, int, int]] = []
    for i in range(min(shnum, 65535)):
        parsed = _read_one(i)
        if parsed is None:
            break
        raw_headers.append(parsed[:7])

    strtab = b""
    if 0 <= shstrtab_idx < len(raw_headers):
        s = raw_headers[shstrtab_idx]
        strtab = raw[s[3] : s[3] + s[4]]

    sections: list[Section] = []
    for sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsize in raw_headers:
        sections.append(
            Section(
                name=_cstr(strtab, sh_name),
                type=sh_type,
                offset=sh_offset,
                size=sh_size,
                addr=sh_addr,
                link=sh_link,
                entsize=sh_entsize,
            )
        )
    return sections


def _cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")
