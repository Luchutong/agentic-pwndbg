"""Graceful plain-GDB fallback adapter when pwndbg is unavailable.

Pure Python stdlib + `gdb` module only.
"""

from __future__ import annotations

import os
import re
from typing import Any

import gdb

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def safe_gdb_execute(cmd: str) -> str:
    return gdb.execute(cmd, to_string=True)


def get_arch_info() -> dict[str, Any]:
    arch = gdb.selected_inferior().architecture()
    name = arch.name() if arch else "unknown"
    try:
        ptrsize = gdb.lookup_type("void").pointer().sizeof
    except Exception:
        ptrsize = 8 if "64" in name else 4
    endian = "little"
    try:
        out = safe_gdb_execute("show endian").lower()
        if "big" in out:
            endian = "big"
    except Exception:
        pass
    return {"arch": name, "ptrsize": ptrsize, "endian": endian}


def get_binary_profile() -> dict[str, Any]:
    info = get_arch_info()
    progspace = gdb.current_progspace()
    filename = progspace.filename if progspace else None
    entry = None
    try:
        out = safe_gdb_execute("info files")
        m = re.search(r"Entry point:\s*(0x[0-9a-fA-F]+)", out)
        if m:
            entry = m.group(1)
    except Exception:
        pass
    return {
        "binary": filename,
        "arch": info["arch"],
        "ptrsize": info["ptrsize"],
        "endian": info["endian"],
        "entry_point": entry,
        "pwndbg_loaded": False,
        "pwndbg_version": None,
        "checksec": {},
    }


def is_process_alive() -> bool:
    try:
        inf = gdb.selected_inferior()
        return inf is not None and inf.is_valid() and inf.pid > 0
    except Exception:
        return False


def get_inferior_pid() -> int | None:
    try:
        inf = gdb.selected_inferior()
        if inf is not None and inf.is_valid() and inf.pid > 0:
            return int(inf.pid)
    except Exception:
        pass
    return None


def get_registers() -> dict[str, int]:
    regs: dict[str, int] = {}
    if not is_process_alive():
        return regs
    frame = gdb.selected_frame()
    arch = frame.architecture()
    # Focus on general-purpose registers + PC/SP/flags
    preferred_x86_64 = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags",
    ]
    names = [r.name for r in arch.registers("general")]
    if "rip" in names:
        ordered = [n for n in preferred_x86_64 if n in names]
    else:
        ordered = names[:32]
    for name in ordered:
        try:
            val = frame.read_register(name)
            regs[name] = int(val.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
        except Exception:
            try:
                regs[name] = int(frame.read_register(name))
            except Exception:
                continue
    return regs


def get_pc() -> int | None:
    if not is_process_alive():
        return None
    try:
        return int(gdb.selected_frame().pc())
    except Exception:
        return None


def is_local_native_target() -> bool:
    """Return True only when the selected inferior runs on a local native target."""
    try:
        inf = gdb.selected_inferior()
        conn = getattr(inf, "connection", None)
        if conn is not None:
            ctype = getattr(conn, "type", None)
            if ctype is not None:
                return str(ctype) == "native"
    except Exception:
        pass
    return True


def get_vmmap() -> list[dict[str, Any]]:
    if not is_local_native_target():
        return []
    pid = get_inferior_pid()
    if not pid:
        return []
    maps_path = f"/proc/{pid}/maps"
    if not os.path.exists(maps_path):
        return []
    entries: list[dict[str, Any]] = []
    first_seen_base: dict[str, int] = {}
    try:
        with open(maps_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.strip().split(None, 5)
                if len(parts) < 5:
                    continue
                addr_range, perms, offset_hex = parts[0], parts[1], parts[2]
                objfile = parts[5].strip() if len(parts) >= 6 else ""
                start_s, end_s = addr_range.split("-", 1)
                start = int(start_s, 16)
                end = int(end_s, 16)
                offset = int(offset_hex, 16)
                if objfile and objfile not in first_seen_base:
                    first_seen_base[objfile] = start
                entries.append(
                    {
                        "start": start,
                        "end": end,
                        "size": end - start,
                        "perms": perms,
                        "offset": offset,
                        "objfile": objfile,
                        "base": first_seen_base.get(objfile, start),
                    }
                )
    except Exception:
        return []
    return entries


def get_bases(mappings: list[dict[str, Any]] | None = None) -> dict[str, int]:
    mappings = mappings if mappings is not None else get_vmmap()
    bases: dict[str, int] = {}
    progspace = gdb.current_progspace()
    exe_path = os.path.realpath(progspace.filename) if progspace and progspace.filename else ""
    exe_name = os.path.basename(exe_path) if exe_path else ""

    for m in mappings:
        obj = m.get("objfile") or ""
        start = m["start"]
        if not obj:
            continue
        if "pie" not in bases and exe_path:
            if obj == exe_path or (exe_name and os.path.basename(obj) == exe_name):
                bases["pie"] = start
        if "heap" not in bases and obj == "[heap]":
            bases["heap"] = start
        if "stack" not in bases and obj == "[stack]":
            bases["stack"] = start
        base_name = os.path.basename(obj)
        if "libc" not in bases and (base_name.startswith("libc.so") or base_name.startswith("libc-")):
            bases["libc"] = start
        if "ld" not in bases and (base_name.startswith("ld-linux") or base_name.startswith("ld-")):
            bases["ld"] = start
    return bases


def get_disasm(address: int | None = None, before: int = 2, after: int = 6) -> list[dict[str, Any]]:
    if not is_process_alive():
        return []
    pc = get_pc()
    target = address if address is not None else pc
    if target is None:
        return []
    arch = gdb.selected_frame().architecture()
    try:
        insns = arch.disassemble(target, count=max(1, after + 1))
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    for ins in insns:
        addr = int(ins["addr"])
        out.append(
            {
                "addr": hex(addr),
                "current": addr == pc,
                "asm": ins["asm"].strip(),
            }
        )
    return out


def get_backtrace(limit: int = 12) -> list[dict[str, Any]]:
    if not is_process_alive():
        return []
    frames: list[dict[str, Any]] = []
    try:
        frame = gdb.newest_frame()
        idx = 0
        while frame is not None and idx < limit:
            sal = frame.find_sal()
            src = None
            if sal and sal.symtab and sal.line:
                src = f"{sal.symtab.filename}:{sal.line}"
            frames.append(
                {
                    "index": idx,
                    "addr": hex(int(frame.pc())),
                    "func": frame.name() or "??",
                    "source": src,
                }
            )
            frame = frame.older()
            idx += 1
    except Exception:
        pass
    return frames


def get_source_window(context_lines: int = 3) -> dict[str, Any] | None:
    if not is_process_alive():
        return None
    try:
        sal = gdb.selected_frame().find_sal()
        if not sal or not sal.symtab or not sal.line:
            return None
        path = sal.symtab.fullname()
        if not path or not os.path.exists(path):
            return None
        line_no = int(sal.line)
        start = max(1, line_no - context_lines)
        end = line_no + context_lines
        lines: list[dict[str, Any]] = []
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, start=1):
                if i > end:
                    break
                if i >= start:
                    lines.append({"line": i, "current": i == line_no, "text": line.rstrip("\n")})
        return {"file": path, "line": line_no, "lines": lines}
    except Exception:
        return None


def read_memory(addr: int, size: int) -> bytes:
    inf = gdb.selected_inferior()
    return bytes(inf.read_memory(addr, size))


def telescope_plain(addr: int, count: int = 8) -> list[dict[str, Any]]:
    ptrsize = get_arch_info()["ptrsize"]
    endian = get_arch_info()["endian"]
    mappings = get_vmmap()
    rows: list[dict[str, Any]] = []
    try:
        raw = read_memory(addr, ptrsize * count)
    except Exception as exc:
        return [{"error": str(exc)}]
    for i in range(count):
        slot_addr = addr + i * ptrsize
        val = int.from_bytes(raw[i * ptrsize : (i + 1) * ptrsize], endian)
        label = None
        for m in mappings:
            if m["start"] <= val < m["end"]:
                obj = m["objfile"].rsplit("/", 1)[-1] if m["objfile"] else "anon"
                label = f"{obj}+{hex(val - m['base'])}"
                break
        rows.append(
            {
                "offset": f"+0x{i * ptrsize:02x}",
                "addr": hex(slot_addr),
                "val": hex(val),
                "chain": label or hex(val),
            }
        )
    return rows


def search_memory_plain(
    pattern: bytes,
    perms_filter: str | None = None,
    mapping_filter: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    mappings = get_vmmap()
    hits: list[dict[str, Any]] = []
    total = 0
    for m in mappings:
        if "r" not in m["perms"]:
            continue
        if perms_filter and any(c not in m["perms"] for c in perms_filter if c != "-"):
            continue
        if mapping_filter and mapping_filter.lower() not in (m["objfile"] or "").lower():
            continue
        # Cap per-segment read to 32 MiB to avoid pathological OOM on huge anon maps
        if m["size"] > 32 * 1024 * 1024:
            continue
        try:
            data = read_memory(m["start"], m["size"])
        except Exception:
            continue
        idx = 0
        while True:
            pos = data.find(pattern, idx)
            if pos == -1:
                break
            total += 1
            if len(hits) < limit:
                addr = m["start"] + pos
                obj = m["objfile"].rsplit("/", 1)[-1] if m["objfile"] else "anon"
                hits.append(
                    {
                        "addr": hex(addr),
                        "mapping": obj,
                        "offset": hex(addr - m["base"]),
                        "perms": m["perms"],
                    }
                )
            idx = pos + 1
    return {"total": total, "returned": len(hits), "hits": hits}
