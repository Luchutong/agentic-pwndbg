"""Heap tracing, inspection, and session snapshots."""

from __future__ import annotations

import fnmatch
import re
from typing import TYPE_CHECKING, Any

import gdb

from agentic_pwndbg.bridge import gdb_fallback as fb
from agentic_pwndbg.bridge import pwndbg_adapter as pwn
from agentic_pwndbg.bridge.addr import format_offset

if TYPE_CHECKING:
    from agentic_pwndbg.bridge.handlers import AsyncWaitToken


class HeapHandlersMixin:
    """Heap tracing, inspection, and session snapshots."""

    def handle_heap_trace(self, params: dict[str, Any]) -> dict[str, Any] | AsyncWaitToken:
        """Trace malloc/calloc/realloc/free calls with sizes, returned pointers, callers, and tcache counts."""
        from agentic_pwndbg.bridge import handlers

        max_events = max(1, min(int(params.get("max_events") or 50), 500))
        start_action = str(params.get("start_action") or "continue")
        skip_loader = bool(params.get("skip_loader", True))
        caller_filter = params.get("caller_filter")
        ops_req = params.get("ops") or ["malloc", "calloc", "realloc", "free"]
        ops = [str(o) for o in ops_req if str(o) in ("malloc", "calloc", "realloc", "free")]
        if not ops:
            raise ValueError("'ops' must include at least one of malloc, calloc, realloc, free")

        events: list[dict[str, Any]] = []
        created_bps: list[gdb.Breakpoint] = []
        finish_bps: list[gdb.FinishBreakpoint] = []
        skipped_loader = 0
        skipped_by_filter = 0
        ptrsize = int(fb.get_arch_info()["ptrsize"])
        endian = str(fb.get_arch_info()["endian"])

        def _is_loader_obj(objfile: str) -> bool:
            bname = objfile.rsplit("/", 1)[-1].lower()
            return bname.startswith(("ld-linux", "ld-"))

        def _is_libc_obj(objfile: str) -> bool:
            bname = objfile.rsplit("/", 1)[-1].lower()
            return bname.startswith(("libc.so", "libc-"))

        def _objfile_for_pc(pc_val: int | None, mappings: list[dict[str, Any]]) -> str:
            if pc_val is None:
                return ""
            for m in mappings:
                if m["start"] <= pc_val < m["end"]:
                    return str(m.get("objfile") or "")
            return ""

        def _addr_in_mappings(val: int, mappings: list[dict[str, Any]]) -> bool:
            for m in mappings:
                if m["start"] <= val < m["end"]:
                    return True
            return False

        def _is_plausible_alloc_size(val: int | None, mappings: list[dict[str, Any]]) -> bool:
            if val is None or val < 0 or val >= (1 << 36):
                return False
            if val >= 0x10000 and _addr_in_mappings(val, mappings):
                return False
            return True

        def _build_caller_matcher(pattern: Any) -> Any:
            if pattern is None:
                return None
            pat = str(pattern).strip()
            if not pat:
                return None
            pat_low = pat.lower()
            has_glob = ("*" in pat or "?" in pat) and not any(
                tok in pat for tok in (".*", ".+", "^", "$", "(", ")", "[", "]", "|", "\\")
            )
            regex_obj = None
            if not has_glob:
                try:
                    regex_obj = re.compile(pat, re.IGNORECASE)
                except re.error:
                    regex_obj = None

            def _match(caller_str: str | None, caller_obj: str) -> bool:
                cands = [caller_str or ""]
                if caller_obj:
                    cands.append(caller_obj)
                    bname = caller_obj.rsplit("/", 1)[-1]
                    if bname and bname != caller_obj:
                        cands.append(bname)
                for cand in cands:
                    cand_low = cand.lower()
                    if pat_low in cand_low:
                        return True
                    if has_glob and fnmatch.fnmatchcase(cand_low, pat_low):
                        return True
                    if regex_obj is not None and regex_obj.search(cand) is not None:
                        return True
                return False

            return _match

        caller_matcher = _build_caller_matcher(caller_filter)

        def _read_arg(idx: int) -> int | None:
            regs = fb.get_registers()
            # x86_64 SysV ABI: rdi, rsi, rdx; aarch64: x0, x1, x2
            if "rdi" in regs:
                names = ("rdi", "rsi", "rdx")
            else:
                names = ("x0", "x1", "x2")
            return regs.get(names[idx]) if idx < len(names) else None

        def _read_ret() -> int | None:
            regs = fb.get_registers()
            if "rax" in regs:
                return regs.get("rax")
            return regs.get("x0")

        def _read_sp() -> int | None:
            regs = fb.get_registers()
            for reg_name in ("rsp", "esp", "sp"):
                if reg_name in regs:
                    return regs.get(reg_name)
            return None

        active_calls: set[tuple[int, str, int | None, int | None]] = set()

        def _make_call_key(op_name: str, frame: Any) -> tuple[int, str, int | None, int | None] | None:
            try:
                th = gdb.selected_thread()
                tid = int(th.num) if th is not None else 0
                older = frame.older()
                older_pc = int(older.pc()) if older is not None else None
                return (tid, op_name, older_pc, _read_sp())
            except Exception:
                return None

        _REENTRY_NAMES: dict[str, tuple[str, ...]] = {
            "free": (
                "tcache_free_init",
                "free",
                "__libc_free",
                "__GI___libc_free",
                "cfree",
                "free_sized",
                "free_aligned_sized",
                "_int_free",
                "_int_free_chunk",
            ),
            "malloc": ("malloc", "__libc_malloc", "__GI___libc_malloc", "__libc_malloc2", "_int_malloc"),
            "calloc": ("calloc", "__libc_calloc", "__GI___libc_calloc", "__libc_calloc2"),
            "realloc": ("realloc", "__libc_realloc", "__GI___libc_realloc"),
        }

        def _is_internal_reentry(
            op_name: str,
            frame: Any,
            cur_obj: str,
            mappings: list[dict[str, Any]],
        ) -> bool:
            if not _is_libc_obj(cur_obj):
                return False
            reentry_names = _REENTRY_NAMES.get(op_name, ())
            try:
                older = frame.older()
                for _ in range(2):
                    if older is None:
                        break
                    older_obj = _objfile_for_pc(int(older.pc()), mappings)
                    older_name = (older.name() or "").strip()
                    if _is_libc_obj(older_obj) and (
                        older_name in reentry_names
                        or (op_name == "free" and older_name.startswith("tcache_free"))
                    ):
                        return True
                    older = older.older()
            except Exception:
                return False
            return False

        def _caller_info(mappings: list[dict[str, Any]]) -> tuple[str | None, str]:
            try:
                f = gdb.selected_frame().older()
                if f is None:
                    return None, ""
                pc = int(f.pc())
                bases = self._get_bases(mappings)
                loc = format_offset(pc, bases, mappings)
                name = f.name()
                summary = f"{loc} ({name})" if name else loc
                return summary, _objfile_for_pc(pc, mappings)
            except Exception:
                return None, ""

        cached_glibc_ver: str | None = None
        cached_has_tcache: bool | None = None
        cached_libc_key: tuple[str, ...] | None = None

        def _resolve_glibc_tcache(mappings: list[dict[str, Any]] | None = None) -> tuple[str | None, bool]:
            nonlocal cached_glibc_ver, cached_has_tcache, cached_libc_key
            libc_key = tuple(
                sorted(
                    {
                        str(m.get("objfile") or "")
                        for m in (mappings or [])
                        if (m.get("objfile") or "").rsplit("/", 1)[-1].lower().startswith(("libc.so", "libc-"))
                    }
                )
            )
            if cached_has_tcache is not None and (cached_glibc_ver is not None or libc_key == cached_libc_key):
                return cached_glibc_ver, cached_has_tcache
            from agentic_pwndbg.bridge import heap_nosym as nosym

            ver = pwn._detect_glibc_version()
            if ver is None and mappings:
                for m in mappings:
                    obj = m.get("objfile") or ""
                    base = obj.rsplit("/", 1)[-1]
                    if base.lower().startswith(("libc.so", "libc-")):
                        mv = re.search(r"libc-(\d+\.\d+(?:[-.\w]+)?)", base)
                        if mv:
                            ver = mv.group(1)
                            break
            has_tc = nosym.has_tcache_support(ver)
            if ver is not None or libc_key:
                cached_glibc_ver = ver
                cached_has_tcache = has_tc
                cached_libc_key = libc_key
            return ver, has_tc

        def _tcache_idx_for_size(
            chunk_size: int | None, mappings: list[dict[str, Any]] | None = None
        ) -> int | None:
            _, has_tc = _resolve_glibc_tcache(mappings)
            if not has_tc:
                return None
            if chunk_size is None or chunk_size < 2 * ptrsize:
                return None
            step = 2 * ptrsize
            idx = (chunk_size - 2 * step) // step
            return idx if 0 <= idx < 64 else None

        def _tcache_count_for_idx(idx: int | None) -> int | None:
            """Read live tcache count directly via `/proc/<pid>/maps` + `fb.read_memory` (safe inside Breakpoint.stop)."""
            if idx is None:
                return None
            try:
                from agentic_pwndbg.bridge import heap_nosym as nosym

                mappings = fb.get_vmmap()
                glibc_ver, has_tc = _resolve_glibc_tcache(mappings)
                if not has_tc:
                    return None
                hr = pwn._find_heap_region(mappings)
                if hr is None:
                    return None
                tc = nosym.inspect_tcache(
                    fb.read_memory,
                    hr[0],
                    hr[1],
                    glibc_version=glibc_ver,
                    ptrsize=ptrsize,
                    endian=endian,
                    include_empty=True,
                    vma_starts=hr[2],
                )
                if tc.get("found"):
                    for b in tc.get("bins", []):
                        if b.get("idx") == idx:
                            cnt = b.get("count")
                            return int(cnt) if cnt is not None else None
                else:
                    # glibc >= 2.42 lazily initializes tcache on the first free(); before that,
                    # tcache points to __tcache_dummy.inactive which holds 0 entries in every bin.
                    ver_tuple = nosym.parse_glibc_minor(glibc_ver)
                    if ver_tuple is not None and ver_tuple >= (2, 42):
                        return 0
            except Exception:
                pass
            return None

        class _AllocFinishBp(gdb.FinishBreakpoint):
            def __init__(
                self,
                record: dict[str, Any],
                *,
                read_ptmalloc_meta: bool = True,
                call_key: tuple[int, str, int | None, int | None] | None = None,
            ) -> None:
                super().__init__(gdb.selected_frame(), internal=True)
                self.record = record
                self.read_ptmalloc_meta = read_ptmalloc_meta
                self.call_key = call_key

            def out_of_scope(self) -> None:
                if self.call_key is not None:
                    active_calls.discard(self.call_key)

            def stop(self) -> bool:
                if self.call_key is not None:
                    active_calls.discard(self.call_key)
                ret = _read_ret()
                self.record["ptr"] = hex(ret) if ret is not None else None
                if self.read_ptmalloc_meta and ret and ret > 0x1000:
                    try:
                        hdr = fb.read_memory(ret - ptrsize, ptrsize)
                        csize = int.from_bytes(hdr, endian) & ~7
                        self.record["chunk_size"] = hex(csize)
                        tidx = _tcache_idx_for_size(csize)
                        if tidx is not None:
                            self.record["tcache_idx"] = tidx
                            tcnt = _tcache_count_for_idx(tidx)
                            if tcnt is not None:
                                self.record["tcache_count_after"] = tcnt
                    except Exception:
                        pass
                return len(events) >= max_events

        class _FreeFinishBp(gdb.FinishBreakpoint):
            def __init__(
                self,
                record: dict[str, Any],
                tidx: int | None,
                *,
                call_key: tuple[int, str, int | None, int | None] | None = None,
            ) -> None:
                super().__init__(gdb.selected_frame(), internal=True)
                self.record = record
                self.tidx = tidx
                self.call_key = call_key

            def out_of_scope(self) -> None:
                if self.call_key is not None:
                    active_calls.discard(self.call_key)

            def stop(self) -> bool:
                if self.call_key is not None:
                    active_calls.discard(self.call_key)
                if self.tidx is not None:
                    tcnt = _tcache_count_for_idx(self.tidx)
                    if tcnt is not None:
                        self.record["tcache_count_after"] = tcnt
                return len(events) >= max_events

        class _HeapOpBp(gdb.Breakpoint):
            def __init__(self, spec: str, op_name: str) -> None:
                super().__init__(spec, type=gdb.BP_BREAKPOINT, internal=True)
                self.op_name = op_name

            def stop(self) -> bool:
                nonlocal skipped_loader, skipped_by_filter
                # Skip PLT stubs and inlined frames before enforcing max_events so an
                # in-flight call's finish breakpoint can still complete and populate metadata.
                cur_frame = None
                cur_name = ""
                try:
                    cur_frame = gdb.selected_frame()
                    inline_type = getattr(gdb, "INLINE_FRAME", None)
                    if inline_type is not None and cur_frame.type() == inline_type:
                        return False
                    cur_name = cur_frame.name() or ""
                    if cur_name.endswith(("@plt", "@plt.sec")):
                        return False
                    cur_pc = int(cur_frame.pc())
                except Exception:
                    cur_pc = None

                mappings = fb.get_vmmap()
                cur_obj = _objfile_for_pc(cur_pc, mappings)
                cur_is_loader = bool(cur_obj and _is_loader_obj(cur_obj))
                if skip_loader and cur_is_loader:
                    skipped_loader += 1
                    return False

                # Skip internal glibc re-entry (e.g., glibc >= 2.42 tcache_free_init -> __libc_free)
                # both when stacked normally and when tail-call optimized onto the same caller frame.
                call_key = _make_call_key(self.op_name, cur_frame) if cur_frame is not None else None
                if call_key is not None and call_key in active_calls:
                    return False
                if cur_frame is not None and _is_internal_reentry(self.op_name, cur_frame, cur_obj, mappings):
                    return False

                if len(events) >= max_events:
                    return True

                caller_str, caller_obj = _caller_info(mappings)
                caller_is_loader = bool(caller_obj and _is_loader_obj(caller_obj))
                if skip_loader and caller_is_loader:
                    skipped_loader += 1
                    return False
                if caller_matcher is not None and not caller_matcher(caller_str, caller_obj):
                    skipped_by_filter += 1
                    return False

                is_loader_event = cur_is_loader or caller_is_loader
                rec: dict[str, Any] = {
                    "seq": len(events) + 1,
                    "op": self.op_name,
                    "caller": caller_str,
                }
                if is_loader_event:
                    rec["loader_internal"] = True
                    if cur_is_loader and (
                        cur_name.startswith("__minimal_") or "rtld" in cur_name.lower()
                    ):
                        rec["allocator"] = "rtld_minimal"

                if not cur_is_loader:
                    _resolve_glibc_tcache(mappings)

                installed_finish_bp = False
                if self.op_name == "malloc":
                    sz = _read_arg(0)
                    if cur_is_loader:
                        if _is_plausible_alloc_size(sz, mappings):
                            rec["size"] = hex(sz)
                        else:
                            rec["args_note"] = "rtld internal allocator (size omitted: non-standard ABI/prologue)"
                    else:
                        rec["size"] = hex(sz) if sz is not None else None
                    events.append(rec)
                    try:
                        finish_bps.append(
                            _AllocFinishBp(
                                rec, read_ptmalloc_meta=not cur_is_loader, call_key=call_key
                            )
                        )
                        installed_finish_bp = True
                        if call_key is not None:
                            active_calls.add(call_key)
                    except Exception:
                        pass
                elif self.op_name == "calloc":
                    nmemb = _read_arg(0)
                    elem_sz = _read_arg(1)
                    if cur_is_loader:
                        if (
                            _is_plausible_alloc_size(nmemb, mappings)
                            and _is_plausible_alloc_size(elem_sz, mappings)
                            and nmemb is not None
                            and elem_sz is not None
                            and nmemb * elem_sz < (1 << 36)
                        ):
                            rec["nmemb"] = nmemb
                            rec["elem_size"] = hex(elem_sz)
                            rec["size"] = hex(nmemb * elem_sz)
                        else:
                            rec["args_note"] = "rtld internal allocator (args omitted: non-standard ABI/prologue)"
                    else:
                        nm = nmemb or 0
                        es = elem_sz or 0
                        rec["nmemb"] = nm
                        rec["elem_size"] = hex(es)
                        if nm < (1 << 40) and es < (1 << 40):
                            rec["size"] = hex(nm * es)
                    events.append(rec)
                    try:
                        finish_bps.append(
                            _AllocFinishBp(
                                rec, read_ptmalloc_meta=not cur_is_loader, call_key=call_key
                            )
                        )
                        installed_finish_bp = True
                        if call_key is not None:
                            active_calls.add(call_key)
                    except Exception:
                        pass
                elif self.op_name == "realloc":
                    old_ptr = _read_arg(0)
                    sz = _read_arg(1)
                    rec["old_ptr"] = hex(old_ptr) if old_ptr is not None else None
                    if cur_is_loader:
                        if _is_plausible_alloc_size(sz, mappings):
                            rec["size"] = hex(sz)
                        else:
                            rec["args_note"] = "rtld internal allocator (size omitted: non-standard ABI/prologue)"
                    else:
                        rec["size"] = hex(sz) if sz is not None else None
                    events.append(rec)
                    try:
                        finish_bps.append(
                            _AllocFinishBp(
                                rec, read_ptmalloc_meta=not cur_is_loader, call_key=call_key
                            )
                        )
                        installed_finish_bp = True
                        if call_key is not None:
                            active_calls.add(call_key)
                    except Exception:
                        pass
                elif self.op_name == "free":
                    ptr = _read_arg(0)
                    rec["ptr"] = hex(ptr) if ptr is not None else None
                    tidx = None
                    if not cur_is_loader and ptr and ptr > 0x1000:
                        try:
                            hdr = fb.read_memory(ptr - ptrsize, ptrsize)
                            csize = int.from_bytes(hdr, endian) & ~7
                            rec["chunk_size"] = hex(csize)
                            tidx = _tcache_idx_for_size(csize, mappings)
                            if tidx is not None:
                                rec["tcache_idx"] = tidx
                        except Exception:
                            pass
                    events.append(rec)
                    if not cur_is_loader:
                        try:
                            finish_bps.append(_FreeFinishBp(rec, tidx, call_key=call_key))
                            installed_finish_bp = True
                            if call_key is not None:
                                active_calls.add(call_key)
                        except Exception:
                            pass
                return len(events) >= max_events and not installed_finish_bp

        def _cleanup_and_build() -> dict[str, Any]:
            for bp in created_bps + list(finish_bps):
                try:
                    if bp.is_valid():
                        bp.delete()
                except Exception:
                    pass
            alive = fb.is_process_alive()
            last_stop = self.state.last_stop_event
            raw_stop_reason = last_stop.get("stop_reason", "stopped")
            reason = "max_events_reached" if len(events) >= max_events else raw_stop_reason
            glibc_ver_out, has_tcache_out = _resolve_glibc_tcache(fb.get_vmmap() if alive else None)
            res: dict[str, Any] = {
                "event_count": len(events),
                "max_events": max_events,
                "stopped_reason": reason,
                "stop_reason": raw_stop_reason,
                "alive": alive,
                "inferior_pid": fb.get_inferior_pid(),
                "skip_loader": skip_loader,
                "has_tcache": has_tcache_out,
                "events": events,
            }
            if glibc_ver_out:
                res["glibc_version"] = glibc_ver_out
            if alive and reason == "signal":
                sig = last_stop.get("signal")
                if sig:
                    res["signal"] = sig
                if sig in (None, "SIGINT"):
                    waiting_hint = pwn.detect_stdin_block_hint()
                    if waiting_hint:
                        res["waiting"] = "stdin"
                        res["paused_reason"] = "waiting_stdin"
                        res["waiting_mechanism"] = "sigint_fallback"
            if skipped_loader > 0:
                res["skipped_loader"] = skipped_loader
            if caller_filter:
                res["caller_filter"] = str(caller_filter)
                res["skipped_by_filter"] = skipped_by_filter
            return res

        try:
            live = fb.is_process_alive()
            mappings_now = fb.get_vmmap() if (live and start_action != "run") else []
            for op in ops:
                spec = op
                if live and start_action != "run":
                    # Pin exact `*addr` for verified allocator entry points (preserving ABI regs on local,
                    # remote, and custom-allocator targets), but fall back to symbolic `op` when `&op`
                    # resolves to a PLT stub or dynamic loader (`ld.so`) before libc loads.
                    try:
                        addr = handlers._gdb_eval_int(f"&{op}")
                        if addr > 0x1000:
                            obj = _objfile_for_pc(addr, mappings_now)
                            sym_info = ""
                            try:
                                sym_info = fb.strip_ansi(gdb.execute(f"info symbol {hex(addr)}", to_string=True))
                            except Exception:
                                pass
                            sym_low = sym_info.lower()
                            is_plt = "@plt" in sym_low or "section .plt" in sym_low
                            is_ld = _is_loader_obj(obj) or "ld-linux" in sym_low
                            if not is_plt and not is_ld and "no symbol matches" not in sym_low:
                                spec = f"*{hex(addr)}"
                    except Exception:
                        spec = op
                created_bps.append(_HeapOpBp(spec, op))

            self.state.exited = False
            self.state.last_stop_event = {"stop_reason": "running"}
            self.state.stop_event.clear()

            if start_action == "run" or not live:
                if live:
                    try:
                        gdb.execute("kill", to_string=True)
                    except Exception:
                        pass
                    self.state.stop_event.clear()
                self.state.delta.reset()
                gdb.execute("run", to_string=True)
            else:
                gdb.execute("continue", to_string=True)
        except Exception:
            for bp in created_bps:
                try:
                    bp.delete()
                except Exception:
                    pass
            raise

        if self.state.stop_event.is_set():
            return _cleanup_and_build()
        return handlers.AsyncWaitToken(_cleanup_and_build)

    def handle_inspect_heap(self, params: dict[str, Any]) -> dict[str, Any]:
        view = str(params.get("view") or "summary")
        mappings = pwn.get_vmmap()
        bases = self._get_bases(mappings)

        self._maybe_load_libc_debuginfo(mappings)

        addr_expr = params.get("address")
        addr: int | None = None
        if addr_expr is not None:
            addr = self._resolve_addr(addr_expr, mappings, bases)

        libc_base = bases.get("libc")
        main_arena_expr = params.get("main_arena_addr")
        main_arena_addr: int | None = None
        if main_arena_expr is not None:
            main_arena_addr = self._resolve_addr(main_arena_expr, mappings, bases)
            # Persist caller-supplied main_arena_addr for subsequent inspect_heap calls
            self.state.main_arena_addr_expr = str(main_arena_expr)
            if libc_base is not None:
                self.state.discovered_main_arena = (libc_base, main_arena_addr)
        elif self.state.main_arena_addr_expr is not None:
            try:
                main_arena_addr = self._resolve_addr(self.state.main_arena_addr_expr, mappings, bases)
            except Exception:
                main_arena_addr = None
        elif (
            self.state.discovered_main_arena is not None
            and libc_base is not None
            and self.state.discovered_main_arena[0] == libc_base
        ):
            main_arena_addr = self.state.discovered_main_arena[1]

        heap_start_val = (
            self._resolve_addr(params["heap_start"], mappings, bases)
            if params.get("heap_start") is not None
            else None
        )
        heap_end_val = (
            self._resolve_addr(params["heap_end"], mappings, bases)
            if params.get("heap_end") is not None
            else None
        )

        if view == "diff":
            from agentic_pwndbg.bridge import heap_nosym as nosym

            diff_from = params.get("diff_from") or params.get("checkpoint")
            if not diff_from or str(diff_from) not in self.state.heap_snapshots:
                return {
                    "supported": True,
                    "error": f"Unknown heap snapshot id: {diff_from!r}",
                    "available_snapshots": sorted(self.state.heap_snapshots.keys()),
                    "hint": "Call inspect_heap(view='chunks' or 'tcache', save_snapshot=true) first.",
                }
            old_snap = self.state.heap_snapshots[str(diff_from)]
            cur_chunks = pwn.inspect_heap(view="chunks", limit=512, offset=0)
            cur_tcache = pwn.inspect_heap(view="tcache", include_empty=False)
            new_snap = {
                "chunks": cur_chunks.get("chunks", []),
                "tcache": cur_tcache.get("tcache", {}),
            }
            diff_res = nosym.diff_heap_snapshots(old_snap, new_snap)
            out: dict[str, Any] = {
                "supported": True,
                "view": "diff",
                "diff_from": str(diff_from),
                **diff_res,
            }
            snap_req = params.get("save_snapshot")
            if snap_req is True or isinstance(snap_req, str):
                snap_id = self._save_heap_snapshot(snap_req, new_snap)
                out["snapshot_id"] = snap_id
            return out

        res = pwn.inspect_heap(
            view=view,
            address=addr,
            bin_types=params.get("bin_types"),
            limit=max(1, min(int(params.get("limit") or 32), 256)),
            offset=max(0, int(params.get("offset") or 0)),
            main_arena_addr=main_arena_addr,
            symbol_files=params.get("symbol_files"),
            heap_start=heap_start_val,
            heap_end=heap_end_val,
            include_empty=bool(params.get("include_empty", False)),
            table_count=int(params.get("table_count") or 16),
            stride=int(params["stride"]) if params.get("stride") is not None else None,
            field_offset=int(params.get("field_offset") or 0),
        )

        if libc_base is not None and isinstance(res.get("main_arena"), str):
            try:
                self.state.discovered_main_arena = (libc_base, int(res["main_arena"], 16))
            except Exception:
                pass

        snap_req = params.get("save_snapshot")
        if (snap_req is True or isinstance(snap_req, str)) and res.get("initialized", True) and not res.get("error"):
            snap_chunks = res.get("chunks") if view == "chunks" else pwn.inspect_heap(view="chunks", limit=512).get("chunks", [])
            snap_tcache = res.get("tcache") if view == "tcache" else pwn.inspect_heap(view="tcache").get("tcache", {})
            snap_id = self._save_heap_snapshot(
                snap_req,
                {"chunks": snap_chunks or [], "tcache": snap_tcache or {}},
            )
            res["snapshot_id"] = snap_id
        return res

    def _save_heap_snapshot(self, label: Any, snap: dict[str, Any]) -> str:
        if isinstance(label, str) and label.strip():
            snap_id = label.strip()
        else:
            self.state.heap_snap_seq += 1
            snap_id = f"heap_{self.state.heap_snap_seq}"
        self.state.heap_snapshots[snap_id] = snap
        return snap_id
