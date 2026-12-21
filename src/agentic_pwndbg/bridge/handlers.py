"""RPC method handlers executed on GDB's main thread inside the in-process bridge."""

from __future__ import annotations

import array
import base64 as base64
import fcntl
import fnmatch as fnmatch
import os
import re as re
import shlex as shlex
import termios
import threading
import traceback
from typing import Any

import gdb

from agentic_pwndbg import protocol
from agentic_pwndbg.bridge import gdb_fallback as fb
from agentic_pwndbg.bridge import pwndbg_adapter as pwn
from agentic_pwndbg.bridge.addr import (
    expand_symbolic_tokens,
    resolve_address,
)
from agentic_pwndbg.bridge.addr import format_offset as format_offset
from agentic_pwndbg.bridge.addr import parse_module_symbol as parse_module_symbol
from agentic_pwndbg.bridge.addr import parse_symbolic_base as parse_symbolic_base
from agentic_pwndbg.bridge.delta import RegisterDeltaTracker
from agentic_pwndbg.bridge.handlers_exec import ExecHandlersMixin
from agentic_pwndbg.bridge.handlers_heap import HeapHandlersMixin
from agentic_pwndbg.bridge.handlers_inspect import InspectHandlersMixin


class AsyncWaitToken:
    """Returned by a main-thread handler when GDB executes asynchronously.

    The RPC background thread waits on `state.stop_event`, then schedules
    `finalize_fn()` on GDB's main thread to build the final response.
    """

    def __init__(self, finalize_fn: Any) -> None:
        self.finalize_fn = finalize_fn


class _AgenticStdinEmptyFunc(gdb.Function):
    """GDB convenience function `$agentic_stdin_empty()` -> 1 if slave PTY input queue is empty."""

    def __init__(self, state: BridgeState) -> None:
        super().__init__("agentic_stdin_empty")
        self._state = state

    def invoke(self) -> int:
        fd = self._state.inferior_tty_probe_fd
        if fd is None:
            return 1
        try:
            buf = array.array("i", [0])
            fcntl.ioctl(fd, termios.FIONREAD, buf)
            return 1 if buf[0] == 0 else 0
        except OSError:
            return 1


class BridgeState:
    """Mutable state scoped to a single GDB process."""

    def __init__(self) -> None:
        self.delta = RegisterDeltaTracker()
        self.last_stop_event: dict[str, Any] = {"stop_reason": "unknown"}
        self.stop_event = threading.Event()
        self.exited: bool = False
        self.exit_code: int | None = None
        self.session_mode: str = "launch"
        self.target_binary: str | None = None
        self.launched_via_loader: bool = False
        self.symbol_files_loaded: set[str] = set()
        self.user_symbol_files: list[str] = []
        self.libc_debuginfo_path: str | None = None
        self.libc_debuginfo_build_id: str | None = None
        self.libc_debuginfo_loaded_base: int | None = None
        self.main_arena_addr_expr: str | None = None
        self.discovered_main_arena: tuple[int, int] | None = None  # (libc_base, main_arena_addr)
        self.heap_snapshots: dict[str, dict[str, Any]] = {}
        self.heap_snap_seq: int = 0
        self.exec_detected: bool = False
        self.shutdown_requested: bool = False
        self.inferior_tty: str | None = None
        self.inferior_tty_probe_fd: int | None = None
        self._stdin_empty_fn: Any = None
        try:
            self._stdin_empty_fn = _AgenticStdinEmptyFunc(self)
        except Exception:
            self._stdin_empty_fn = None
        self._install_event_hooks()

    def close_tty_probe(self) -> None:
        fd = self.inferior_tty_probe_fd
        self.inferior_tty_probe_fd = None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def _install_event_hooks(self) -> None:
        gdb.events.stop.connect(self._on_stop)
        gdb.events.exited.connect(self._on_exited)
        try:
            gdb.events.new_objfile.connect(self._on_new_objfile)
        except Exception:
            pass

    def _on_new_objfile(self, event: Any) -> None:
        try:
            obj = getattr(event, "new_objfile", None)
            fname = getattr(obj, "filename", None) if obj else None
            if fname and fname in ("/bin/sh", "/usr/bin/dash", "/bin/bash", "/usr/bin/bash"):
                self.exec_detected = True
                self.delta.reset()
        except Exception:
            pass

    def _on_stop(self, event: Any) -> None:
        self.exited = False
        info: dict[str, Any] = {"stop_reason": "stopped"}
        if isinstance(event, gdb.BreakpointEvent):
            bp_ids = [bp.number for bp in getattr(event, "breakpoints", []) if bp is not None]
            info = {"stop_reason": "breakpoint", "bp_ids": bp_ids}
        elif isinstance(event, gdb.SignalEvent):
            sig = getattr(event, "stop_signal", "UNKNOWN")
            info = {"stop_reason": "signal", "signal": sig}
        else:
            info = {"stop_reason": "step_or_stop"}
        if self.exec_detected:
            info["exec_transition"] = True
            self.exec_detected = False
        self.last_stop_event = info
        self.stop_event.set()

    def _on_exited(self, event: Any) -> None:
        self.exited = True
        code = getattr(event, "exit_code", None)
        self.exit_code = int(code) if code is not None else None
        self.last_stop_event = {"stop_reason": "exited", "exit_code": self.exit_code}
        self.stop_event.set()


def _gdb_eval_int(expr: str) -> int:
    val = gdb.parse_and_eval(expr)
    try:
        return int(val.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
    except Exception:
        return int(val)


def _format_gdb_value(val: gdb.Value, max_depth: int = 2, max_elements: int = 16, depth: int = 0) -> Any:
    """Safely serialize a `gdb.Value` into JSON-friendly Python objects with depth/size caps."""
    try:
        t = val.type.strip_typedefs()
    except Exception:
        return str(val)

    code = t.code
    if code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_BOOL, gdb.TYPE_CODE_ENUM):
        try:
            if code == gdb.TYPE_CODE_BOOL:
                return bool(val)
            if code == gdb.TYPE_CODE_ENUM:
                return f"{val} ({int(val)})"
            return int(val)
        except Exception:
            return str(val)
    if code == gdb.TYPE_CODE_FLT:
        try:
            return float(val)
        except Exception:
            return str(val)
    if code == gdb.TYPE_CODE_PTR:
        try:
            addr = int(val.cast(gdb.lookup_type("unsigned long"))) & ((1 << 64) - 1)
            out: dict[str, Any] = {"ptr": hex(addr)}
            target_t = t.target().strip_typedefs()
            if addr != 0 and target_t.code == gdb.TYPE_CODE_INT and target_t.sizeof == 1:
                try:
                    out["str"] = val.string(length=128, errors="replace").split("\x00", 1)[0]
                except Exception:
                    pass
            elif addr != 0 and pwn.HAS_PWNDBG:
                ch = pwn.format_chain(addr, limit=3)
                if ch:
                    out["chain"] = ch
            return out
        except Exception:
            return str(val)
    if code == gdb.TYPE_CODE_ARRAY:
        # Check for char array (C string)
        try:
            elem_t = t.target().strip_typedefs()
            low, high = t.range()
            length = max(0, high - low + 1)
            if elem_t.code == gdb.TYPE_CODE_INT and elem_t.sizeof == 1:
                try:
                    return val.string(length=min(length, 256), errors="replace").split("\x00", 1)[0]
                except Exception:
                    pass
            if depth >= max_depth:
                return {"array_len": length, "truncated": True}
            items = [
                _format_gdb_value(val[i], max_depth=max_depth, max_elements=max_elements, depth=depth + 1)
                for i in range(low, min(high + 1, low + max_elements))
            ]
            if length > max_elements:
                return {"items": items, "total_len": length, "truncated": True}
            return items
        except Exception:
            return str(val)
    if code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        if depth >= max_depth:
            return {"type": str(t), "truncated": True}
        fields_out: dict[str, Any] = {}
        try:
            for idx, field in enumerate(t.fields()):
                if idx >= max_elements:
                    fields_out["__truncated__"] = True
                    break
                fname = field.name or f"field_{idx}"
                try:
                    fields_out[fname] = _format_gdb_value(
                        val[field], max_depth=max_depth, max_elements=max_elements, depth=depth + 1
                    )
                except Exception as exc:
                    fields_out[fname] = f"<error: {exc}>"
        except Exception:
            return str(val)
        return fields_out

    return str(val)


class BridgeDispatcher(ExecHandlersMixin, HeapHandlersMixin, InspectHandlersMixin):
    """Dispatches protocol methods against GDB and pwndbg."""

    def __init__(self, state: BridgeState) -> None:
        self.state = state
        self._methods = {
            protocol.METHOD_PING: self.handle_ping,
            protocol.METHOD_INIT_TARGET: self.handle_init_target,
            protocol.METHOD_RUN: self.handle_run,
            protocol.METHOD_RESTART: self.handle_restart,
            protocol.METHOD_BREAKPOINTS: self.handle_breakpoints,
            protocol.METHOD_TRACE: self.handle_trace,
            protocol.METHOD_HEAP_TRACE: self.handle_heap_trace,
            protocol.METHOD_CHECKPOINT: self.handle_checkpoint,
            protocol.METHOD_INSPECT_CONTEXT: self.handle_inspect_context,
            protocol.METHOD_INSPECT_MEMORY: self.handle_inspect_memory,
            protocol.METHOD_INSPECT_LAYOUT: self.handle_inspect_layout,
            protocol.METHOD_INSPECT_HEAP: self.handle_inspect_heap,
            protocol.METHOD_EVAL_BATCH: self.handle_eval_batch,
            protocol.METHOD_EXEC_RAW: self.handle_exec_raw,
            protocol.METHOD_GET_INFERIOR_PID: self.handle_get_inferior_pid,
            protocol.METHOD_GET_MODULES: self.handle_get_modules,
            protocol.METHOD_READ_MEMORY_BATCH: self.handle_read_memory_batch,
            protocol.METHOD_SHUTDOWN: self.handle_shutdown,
        }

    def dispatch(self, req: protocol.RpcRequest) -> protocol.RpcResponse | AsyncWaitToken:
        handler = self._methods.get(req.method)
        if handler is None:
            return protocol.RpcResponse.failure(
                req.id, protocol.ERR_UNKNOWN_METHOD, f"Unknown RPC method: {req.method}"
            )
        try:
            result = handler(req.params)
            if isinstance(result, AsyncWaitToken):
                return result
            return protocol.RpcResponse.success(req.id, result)
        except gdb.error as exc:
            return protocol.RpcResponse.failure(req.id, protocol.ERR_GDB_ERROR, str(exc))
        except Exception as exc:
            details: dict[str, Any] = {}
            if os.environ.get("AGENTIC_PWNDBG_DEBUG") == "1" or req.params.get("debug"):
                details["traceback"] = traceback.format_exc(limit=5)
            return protocol.RpcResponse.failure(
                req.id,
                protocol.ERR_INTERNAL,
                str(exc),
                details=details,
            )

    def handle_ping(self, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "pong": True,
            "pwndbg_loaded": pwn.HAS_PWNDBG,
            "pwndbg_version": getattr(pwn.pwndbg, "__version__", None) if pwn.HAS_PWNDBG else None,
            "pid": fb.get_inferior_pid(),
        }

    def handle_get_inferior_pid(self, params: dict[str, Any]) -> dict[str, Any]:
        return {"pid": fb.get_inferior_pid()}

    def handle_shutdown(self, params: dict[str, Any]) -> dict[str, Any]:
        self.state.shutdown_requested = True
        self.state.close_tty_probe()
        try:
            if fb.is_process_alive():
                if self.state.session_mode in ("attach", "remote", "rr_replay"):
                    gdb.execute("detach", to_string=True)
                else:
                    gdb.execute("kill", to_string=True)
        except Exception:
            pass
        return {"ok": True}

    def _get_bases(self, mappings: list[dict[str, Any]] | None = None) -> dict[str, int]:
        return pwn.get_bases(mappings, target_binary=self.state.target_binary)

    def _has_local_module_files(self) -> bool:
        return self.state.session_mode not in ("remote", "rr_replay") and (
            self.state.session_mode == "core" or fb.is_local_native_target()
        )

    def _module_path(
        self, module_key: str, mappings: list[dict[str, Any]], bases: dict[str, int]
    ) -> str | None:
        paths = dict.fromkeys(
            m["objfile"] for m in mappings if m.get("objfile") and not m["objfile"].startswith("[")
        )
        key = module_key.lower()
        if key == "libc":
            return next((path for path in paths if pwn.is_libc_path(path)), None)
        if key in ("ld", "loader"):
            return next((path for path in paths if pwn.is_loader_path(path)), None)
        if key in ("pie", "exe", "binary"):
            target = self.state.target_binary
            if target:
                for path in paths:
                    if path.removesuffix(" (deleted)") == target:
                        return path
                if self._has_local_module_files():
                    for path in paths:
                        if os.path.realpath(path.removesuffix(" (deleted)")) == target:
                            return path
            for m in mappings:
                if m.get("objfile") in paths and m.get("base", m["start"]) == bases.get("pie"):
                    return m["objfile"]
            if target:
                return next(
                    (path for path in paths if os.path.basename(path.removesuffix(" (deleted)")) == os.path.basename(target)),
                    None,
                )
            return None

        candidates = [(path, os.path.basename(path.removesuffix(" (deleted)")).lower()) for path in paths]
        match = min(
            ((path, name) for path, name in candidates if key in name),
            key=lambda item: (item[1] != key, not item[1].startswith(key)),
            default=None,
        )
        return match[0] if match is not None else None

    def _discover_main_arena_live(
        self,
        mappings: list[dict[str, Any]],
        bases: dict[str, int],
        *,
        bounds: tuple[int, int] | None = None,
    ) -> int | None:
        """Resolve `main_arena` from cache, explicit override, or live symbol-free heuristic."""
        libc_base = bases.get("libc")

        def _in_bounds(addr: int) -> bool:
            return bounds is None or (bounds[0] <= addr < bounds[1])

        discovered = self.state.discovered_main_arena
        if (
            discovered is not None
            and (libc_base is None or discovered[0] == libc_base)
            and _in_bounds(discovered[1])
        ):
            return discovered[1]

        configured = self.state.main_arena_addr_expr
        if configured is not None:
            try:
                addr = resolve_address(
                    configured,
                    bases,
                    _gdb_eval_int,
                    symbol_resolver=lambda module, name: (
                        self._resolve_module_symbol(module, name, mappings, bases)
                        if name != "main_arena"
                        else None
                    ),
                )
            except (gdb.error, TypeError, ValueError):
                addr = None
            if addr is not None and _in_bounds(addr):
                return addr

        if not fb.is_process_alive():
            return None
        libc_path = self._module_path("libc", mappings, bases)
        if not libc_path or pwn.is_deleted_mapping(libc_path):
            return None
        heap_region = pwn._find_heap_region(mappings)
        if heap_region is None:
            return None
        try:
            from agentic_pwndbg.bridge import heap_nosym as nosym

            arch_info = fb.get_arch_info()
            ptrsize = int(arch_info["ptrsize"])
            endian = str(arch_info["endian"])
            glibc_ver = pwn._detect_glibc_version()
            rw_segs, malloc_hook_addr = pwn._libc_rw_segments_and_malloc_hook()
            walked = nosym.walk_heap_chunks(
                pwn._read_mem_bytes,
                heap_region[0],
                heap_region[1],
                limit=256,
                offset=0,
                ptrsize=ptrsize,
                endian=endian,
                vma_starts=heap_region[2],
            )
            top_entry = next((c for c in reversed(walked["chunks"]) if c.get("is_top_chunk")), None)
            top_chunk_int = int(top_entry["addr"], 16) if top_entry and top_entry.get("addr") else None
            located = nosym.locate_main_arena_nosym(
                pwn._read_mem_bytes,
                heap_region[0],
                heap_region[1],
                rw_segments=rw_segs,
                glibc_version=glibc_ver,
                malloc_hook_addr=malloc_hook_addr,
                top_chunk_addr=top_chunk_int,
                ptrsize=ptrsize,
                endian=endian,
            )
            if located is None and top_chunk_int is not None:
                located = nosym.locate_main_arena_nosym(
                    pwn._read_mem_bytes,
                    heap_region[0],
                    heap_region[1],
                    rw_segments=rw_segs,
                    glibc_version=glibc_ver,
                    malloc_hook_addr=malloc_hook_addr,
                    top_chunk_addr=None,
                    ptrsize=ptrsize,
                    endian=endian,
                )
            if located is not None:
                found = int(located["main_arena_int"])
                if _in_bounds(found):
                    if libc_base is not None:
                        self.state.discovered_main_arena = (libc_base, found)
                    return found
        except Exception:
            pass
        return None

    def _discover_tcache_struct_live(self, mappings: list[dict[str, Any]]) -> int | None:
        """Resolve live `tcache_perthread_struct` address on `[heap]` without requiring TLS symbols."""
        if not fb.is_process_alive():
            return None
        heap_region = pwn._find_heap_region(mappings)
        if heap_region is None:
            return None
        try:
            from agentic_pwndbg.bridge import heap_nosym as nosym

            arch_info = fb.get_arch_info()
            ptrsize = int(arch_info["ptrsize"])
            endian = str(arch_info["endian"])
            glibc_ver = pwn._detect_glibc_version()
            if not nosym.has_tcache_support(glibc_ver):
                return None
            tcache_chunk = pwn._resolve_tcache_chunk_addr(heap_region, ptrsize)
            if tcache_chunk is not None:
                return tcache_chunk + 2 * ptrsize
            layout = nosym.detect_tcache_struct(
                pwn._read_mem_bytes,
                heap_region[0],
                heap_region[1],
                glibc_version=glibc_ver,
                ptrsize=ptrsize,
                endian=endian,
                vma_starts=heap_region[2],
            )
            if layout is not None and layout.get("struct_addr") is not None:
                return int(layout["struct_addr"])
        except Exception:
            pass
        return None

    def _resolve_module_symbol(
        self, module_key: str, symbol_name: str, mappings: list[dict[str, Any]], bases: dict[str, int]
    ) -> int | None:
        if module_key.lower() == "heap" and symbol_name == "tcache":
            return self._discover_tcache_struct_live(mappings)

        path = self._module_path(module_key, mappings, bases)
        if path is None:
            return None

        return pwn.resolve_module_symbol(
            module_key,
            symbol_name,
            path,
            mappings,
            local=self._has_local_module_files(),
            debug_path=self.state.libc_debuginfo_path,
            build_id=self.state.libc_debuginfo_build_id,
            main_arena_fallback=lambda start, end: self._discover_main_arena_live(
                mappings, bases, bounds=(start, end)
            ),
            tcache_fallback=lambda: self._discover_tcache_struct_live(mappings),
        )

    def _resolve_addr(
        self,
        expr: str | int,
        mappings: list[dict[str, Any]] | None = None,
        bases: dict[str, int] | None = None,
    ) -> int:
        mappings = pwn.get_vmmap() if mappings is None else mappings
        bases = self._get_bases(mappings) if bases is None else bases
        return resolve_address(
            expr,
            bases,
            _gdb_eval_int,
            symbol_resolver=lambda module, name: self._resolve_module_symbol(module, name, mappings, bases),
        )

    def _expand_addr_expr(
        self, expr: str, mappings: list[dict[str, Any]], bases: dict[str, int]
    ) -> str:
        return expand_symbolic_tokens(
            expr,
            bases,
            lambda module, name: self._resolve_module_symbol(module, name, mappings, bases),
        )

    @staticmethod
    def _nearest_symbol(addr: int) -> str | None:
        try:
            output = fb.strip_ansi(gdb.execute(f"info symbol {hex(addr)}", to_string=True)).strip()
        except gdb.error:
            return None
        if "\n" not in output and " in section " in output:
            return output.split(" in section ", 1)[0] or None
        return None
