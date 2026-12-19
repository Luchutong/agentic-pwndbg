"""Execute debugger scenarios and resolve their payloads and variables."""

from __future__ import annotations

import base64
import re
import struct
from typing import TYPE_CHECKING, Any

from agentic_pwndbg import protocol
from agentic_pwndbg.server.attach_sync import fire_driver_release

if TYPE_CHECKING:
    from agentic_pwndbg.server.manager import SessionManager
    from agentic_pwndbg.server.session import GdbSession


def eval_data_expr(expr: str, scenario_vars: dict[str, Any]) -> bytes:
    """Evaluate a concise Python data expression for scenario `send` steps (supports p64/p32/u64/u32/vars)."""

    def p64(val: int) -> bytes:
        return struct.pack("<Q", int(val) & 0xFFFFFFFFFFFFFFFF)

    def p32(val: int) -> bytes:
        return struct.pack("<I", int(val) & 0xFFFFFFFF)

    def u64(data: bytes) -> int:
        return struct.unpack("<Q", bytes(data).ljust(8, b"\x00")[:8])[0]

    def u32(data: bytes) -> int:
        return struct.unpack("<I", bytes(data).ljust(4, b"\x00")[:4])[0]

    env: dict[str, Any] = {
        "__builtins__": {
            "bytes": bytes,
            "bytearray": bytearray,
            "int": int,
            "str": str,
            "len": len,
            "hex": hex,
            "range": range,
        },
        "p64": p64,
        "p32": p32,
        "pack64": p64,
        "pack32": p32,
        "u64": u64,
        "u32": u32,
        "b64": base64.b64encode,
        "unb64": base64.b64decode,
        "vars": scenario_vars,
    }
    env.update(scenario_vars)
    result = eval(expr, env, env)  # noqa: S307
    if isinstance(result, (bytes, bytearray)):
        return bytes(result)
    if isinstance(result, str):
        return result.encode("utf-8")
    raise TypeError(f"data_expr must evaluate to bytes or str, got {type(result).__name__}")


def normalize_extract_rules(spec: Any) -> list[tuple[str, dict[str, Any]]]:
    """Accept dict-of-rules, single `{name, ...}` dict, or list of `{name, ...}` dicts."""
    if isinstance(spec, list):
        rules: list[tuple[str, dict[str, Any]]] = []
        for idx, item in enumerate(spec):
            if not isinstance(item, dict) or not item.get("name"):
                raise ValueError(
                    f"extract list item #{idx} must be an object with a 'name' field, e.g. {{'name': 'leak', 'regex': '...'}}"
                )
            rules.append((str(item["name"]), item))
        return rules
    if isinstance(spec, dict):
        if "name" in spec and isinstance(spec["name"], str):
            return [(spec["name"], spec)]
        rules = []
        for k, v in spec.items():
            if not isinstance(v, dict):
                raise ValueError(
                    f"extract entry {k!r} must be a rule object (e.g. {{'{k}': {{'regex': '...', 'group': 1, 'type': 'str'}}}}) "
                    "or use single-rule form {{'name': 'var', 'regex': '...'}}"
                )
            rules.append((str(k), v))
        return rules
    raise ValueError(
        "Invalid 'extract' spec: expected {'var_name': {rule}}, {'name': 'var_name', ...}, or [{'name': 'var_name', ...}]"
    )


def extract_scenario_vars(
    spec: Any,
    step_result: dict[str, Any],
    scenario_vars: dict[str, Any],
) -> dict[str, Any]:
    """Extract variables from a step's lossless stdout (`stdout_b64`) or eval results into `scenario_vars`."""
    extracted: dict[str, Any] = {}
    raw_bytes = b""
    if step_result.get("stdout_b64"):
        try:
            raw_bytes = base64.b64decode(step_result["stdout_b64"])
        except Exception:
            raw_bytes = b""

    for var_name, rule in normalize_extract_rules(spec):
        dtype = str(rule.get("type") or "str")
        raw_val: bytes | str | None = None

        if "regex" in rule:
            pat = re.compile(str(rule["regex"]).encode("utf-8"), re.DOTALL)
            m = pat.search(raw_bytes)
            if not m:
                raise ValueError(f"extract '{var_name}': regex {rule['regex']!r} did not match stdout")
            grp = int(rule.get("group", 1))
            raw_val = m.group(grp)
        elif "slice" in rule:
            sl = rule["slice"]
            if not isinstance(sl, list) or len(sl) != 2:
                raise ValueError(f"extract '{var_name}': slice must be [start, end]")
            raw_val = raw_bytes[int(sl[0]) : int(sl[1])]
        elif "eval_expr" in rule:
            ev_map = step_result.get("results") or {}
            ev_entry = ev_map.get(str(rule["eval_expr"])) or {}
            if not ev_entry.get("ok"):
                raise ValueError(f"extract '{var_name}': eval_expr {rule['eval_expr']!r} failed")
            val_out = ev_entry.get("int", ev_entry.get("value"))
            scenario_vars[var_name] = val_out
            extracted[var_name] = val_out
            continue
        else:
            raw_val = raw_bytes

        if isinstance(raw_val, bytes):
            if dtype == "u64_le":
                val_out = struct.unpack("<Q", raw_val.ljust(8, b"\x00")[:8])[0]
            elif dtype == "u32_le":
                val_out = struct.unpack("<I", raw_val.ljust(4, b"\x00")[:4])[0]
            elif dtype == "hex_int":
                val_out = int(raw_val.decode("utf-8", errors="ignore").strip(), 16)
            elif dtype == "int":
                val_out = int(raw_val.decode("utf-8", errors="ignore").strip(), 0)
            elif dtype == "bytes":
                val_out = raw_val
            else:
                val_out = raw_val.decode("utf-8", errors="replace")
        else:
            val_out = raw_val

        scenario_vars[var_name] = val_out
        extracted[var_name] = hex(val_out) if isinstance(val_out, int) and dtype in ("u64_le", "u32_le", "hex_int") else val_out
    return extracted


def resolve_send_payload(
    step: dict[str, Any], scenario_vars: dict[str, Any], *, allow_text_alias: bool = True
) -> tuple[str | None, str]:
    """Resolve unified data aliases (`data_expr` / `data_b64_expr` / `data` / `write_data` / `send_data` / `text`)."""
    expr = step.get("data_expr") or step.get("data_b64_expr")
    if expr is not None:
        raw = eval_data_expr(str(expr), scenario_vars)
        return base64.b64encode(raw).decode("ascii"), "base64"
    keys = ("data", "write_data", "send_data", "text") if allow_text_alias else ("data", "write_data", "send_data")
    for key in keys:
        if key in step and step[key] is not None:
            return str(step[key]), str(step.get("encoding") or "utf-8")
    return None, str(step.get("encoding") or "utf-8")


def run_scenario(
    manager: SessionManager,
    session_id: str,
    steps: list[dict[str, Any]],
    *,
    stop_on_error: bool = True,
    initial_vars: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a sequence of debugging, I/O, variable extraction, and assertion steps server-side."""
    if not isinstance(steps, list) or not steps:
        return {
            "ok": False,
            "error": {
                "code": protocol.ERR_INVALID_REQUEST,
                "stage": "scenario",
                "message": "'steps' must be a non-empty list of step objects",
                "recoverable": True,
            },
        }

    scenario_vars: dict[str, Any] = dict(initial_vars or {})
    step_outputs: dict[int, bytes] = {}
    last_output_step: tuple[int, bytes] | None = None
    scenario_state: dict[str, Any] = {"pending_pty_input": False}
    results: list[dict[str, Any]] = []
    all_ok = True

    for idx, raw_step in enumerate(steps):
        if not isinstance(raw_step, dict) or not raw_step.get("op"):
            results.append(
                {
                    "step": idx,
                    "ok": False,
                    "error": {"code": protocol.ERR_INVALID_REQUEST, "message": "Step missing 'op' field"},
                }
            )
            all_ok = False
            if stop_on_error:
                break
            continue

        op = str(raw_step["op"])
        try:
            session = manager.get_session(session_id)
            res = manager._exec_scenario_step(
                session,
                session_id,
                op,
                raw_step,
                scenario_vars,
                step_outputs=step_outputs,
                last_output_step=last_output_step,
                scenario_state=scenario_state,
            )
            if res.get("stdout_b64"):
                try:
                    step_bytes = base64.b64decode(res["stdout_b64"])
                except Exception:
                    step_bytes = b""
                if step_bytes:
                    step_outputs[idx] = step_bytes
                    last_output_step = (idx, step_bytes)
            if raw_step.get("extract") and res.get("ok", True):
                extracted = extract_scenario_vars(raw_step["extract"], res, scenario_vars)
                res["extracted"] = extracted
        except Exception as exc:
            err_code = (
                protocol.ERR_INVALID_REQUEST
                if isinstance(exc, ValueError)
                else protocol.ERR_INTERNAL
            )
            res = {
                "ok": False,
                "error": {
                    "code": err_code,
                    "stage": f"scenario_step_{idx}:{op}",
                    "message": str(exc),
                    "recoverable": True,
                },
            }

        step_ok = bool(res.get("ok", True))
        results.append({"step": idx, "op": op, **res})
        if not step_ok:
            all_ok = False
            if stop_on_error:
                break

    serializable_vars = {
        k: (v.hex() if isinstance(v, (bytes, bytearray)) else v)
        for k, v in scenario_vars.items()
    }
    return {
        "ok": all_ok,
        "session_id": session_id,
        "steps_executed": len(results),
        "steps_total": len(steps),
        "vars": serializable_vars,
        "results": results,
    }


def exec_scenario_step(
    manager: SessionManager,
    session: GdbSession,
    session_id: str,
    op: str,
    step: dict[str, Any],
    scenario_vars: dict[str, Any],
    *,
    step_outputs: dict[int, bytes] | None = None,
    last_output_step: tuple[int, bytes] | None = None,
    scenario_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    state = scenario_state if scenario_state is not None else {"pending_pty_input": False}
    if op in (
        "run",
        "start",
        "starti",
        "continue",
        "continue_until_stdin",
        "step_in",
        "step_over",
        "stepi",
        "nexti",
        "finish",
        "nextcall",
        "nextret",
        "nextsyscall",
    ):
        state["pending_pty_input"] = False
        return session.call(
            protocol.METHOD_RUN,
            {
                "action": op,
                "until": step.get("until") or step.get("until_pc") or step.get("until_breakpoint"),
                "until_stdin": bool(step.get("until_stdin", False)),
                "count": int(step.get("count") or 1),
                "profile": str(step.get("profile") or "minimal"),
                "full_regs": bool(step.get("full_regs", False)),
                "include": step.get("include"),
                "verbose_on_wait": bool(step.get("verbose_on_wait", False)),
            },
            timeout_ms=int(step.get("timeout_ms") or 10000),
            interrupt_on_timeout=True,
            until_output=step.get("until_output"),
            until_output_regex=step.get("until_output_regex"),
            until_output_b64=step.get("until_output_b64"),
            until_idle_ms=int(step["until_idle_ms"]) if step.get("until_idle_ms") is not None else None,
            release_driver=step.get("release_driver"),
        )
    if op == "release_driver":
        spec = step.get("release_driver")
        if not isinstance(spec, dict):
            spec = {key: value for key, value in step.items() if key not in ("op", "extract")}
        return fire_driver_release(spec, driver=session.driver)
    if op == "driver_send":
        payload, encoding = manager._resolve_send_payload(step, scenario_vars)
        return fire_driver_release(
            {"stdin": payload, "encoding": encoding, "append_newline": step.get("append_newline", False)},
            driver=session.driver,
        )
    if op == "restart":
        state["pending_pty_input"] = False
        return manager.restart_session(
            session_id,
            start_action=str(step.get("start_action") or "run"),
            clear_breakpoints=bool(step.get("clear_breakpoints", False)),
            profile=str(step.get("profile") or "minimal"),
            timeout_ms=int(step.get("timeout_ms") or 10000),
            release_driver=step.get("release_driver"),
        )
    if op == "breakpoint":
        specs = step.get("specs")
        if specs is None and step.get("location"):
            specs = [
                {
                    "location": step["location"],
                    "kind": step.get("kind", "breakpoint"),
                    "condition": step.get("condition"),
                    "temporary": bool(step.get("temporary", False)),
                }
            ]
        return session.call(
            protocol.METHOD_BREAKPOINTS,
            {
                "action": str(step.get("action") or "add"),
                "specs": specs or [],
                "ids": step.get("ids") or [],
                "enabled": bool(step.get("enabled", True)),
            },
        )
    if op == "send":
        payload, enc = manager._resolve_send_payload(step, scenario_vars, allow_text_alias=True)
        if payload is None:
            raise ValueError("'send' step requires 'data', 'text', 'write_data', 'send_data', or 'data_expr'")
        has_inline_wait = any(
            step.get(k) is not None
            for k in ("until_output", "until_output_regex", "until_idle_ms", "expect_text", "expect_regex", "expect_b64")
        )
        step_ac = step.get("auto_continue")
        explicit_false = step_ac is False or (
            isinstance(step_ac, str) and step_ac.strip().lower() in ("false", "0", "no")
        )
        explicit_true = step_ac is True or (
            isinstance(step_ac, str) and step_ac.strip().lower() in ("true", "1", "yes")
        )
        if not explicit_false and (explicit_true or has_inline_wait):
            state["pending_pty_input"] = False
            return manager.io_interact(
                session_id,
                data=payload,
                encoding=enc,
                append_newline=bool(step.get("append_newline", False)),
                expect_text=step.get("until_output") or step.get("expect_text"),
                expect_regex=step.get("until_output_regex") or step.get("expect_regex"),
                expect_b64=step.get("expect_b64"),
                expect_timeout_ms=int(step.get("timeout_ms") or step.get("expect_timeout_ms") or 5000),
                auto_continue=True,
                until_idle_ms=int(step["until_idle_ms"]) if step.get("until_idle_ms") is not None else None,
                continue_timeout_ms=int(step.get("timeout_ms") or 5000),
            )
        written = session.io.write(
            payload,
            encoding=enc,  # type: ignore[arg-type]
            append_newline=bool(step.get("append_newline", False)),
        )
        state["pending_pty_input"] = True
        return {
            "ok": True,
            "bytes_written": written,
            "inferior_state": session.inferior_state,
            "paused_reason": session.last_paused_reason,
            "needs_continue": session.inferior_state == "paused",
        }
    if op in ("expect", "expect_and_send"):
        exp_text = step.get("expect_text")
        if exp_text is None:
            exp_text = step.get("text") if step.get("text") is not None else step.get("contains")
        exp_regex = step.get("expect_regex") if step.get("expect_regex") is not None else step.get("regex")
        exp_b64 = step.get("expect_b64") if step.get("expect_b64") is not None else step.get("b64")
        if exp_text is None and exp_regex is None and exp_b64 is None:
            raise ValueError(
                f"'{op}' step requires 'expect_text' (or 'text'/'contains'), "
                "'expect_regex' (or 'regex'), or 'expect_b64' (or 'b64')"
            )
        payload, enc = (
            manager._resolve_send_payload(step, scenario_vars, allow_text_alias=False)
            if op == "expect_and_send"
            else (None, "utf-8")
        )
        if op == "expect_and_send" and payload is None:
            raise ValueError(
                "'expect_and_send' step requires 'data', 'write_data', 'send_data', or 'data_expr'"
            )
        step_ac = step.get("auto_continue", "auto")
        effective_ac: bool | str = step_ac
        if step_ac == "auto" and session.inferior_state == "paused":
            if state.get("pending_pty_input") or session.last_paused_reason == "waiting_stdin":
                effective_ac = True

        # Wait for expected output first (continuing if needed); never send payload before prompt arrives!
        exp_res = manager.io_interact(
            session_id,
            data=None,
            expect_text=exp_text,
            expect_regex=exp_regex,
            expect_b64=exp_b64,
            expect_timeout_ms=int(step.get("timeout_ms") or step.get("expect_timeout_ms") or 3000),
            max_bytes=int(step.get("max_bytes") or 65536),
            auto_continue=effective_ac,
        )
        if exp_res.get("auto_continued"):
            state["pending_pty_input"] = False
        if op == "expect_and_send" and exp_res.get("ok") and payload is not None:
            written = session.io.write(
                payload,
                encoding=enc,  # type: ignore[arg-type]
                append_newline=bool(step.get("append_newline", False)),
            )
            exp_res["bytes_written"] = written
            state["pending_pty_input"] = True
        return exp_res
    if op == "read_io":
        delta = session.io.read_delta(
            timeout_ms=int(step.get("timeout_ms") or 100),
            max_bytes=int(step.get("max_bytes") or 8192),
        )
        return {"ok": True, **delta}
    if op == "assert_output":
        step_outputs = step_outputs or {}
        source = "pty_delta"
        raw = b""
        extra_io: dict[str, Any] = {}

        if step.get("step") is not None:
            target_idx = int(step["step"])
            raw = step_outputs.get(target_idx, b"")
            source = f"step_{target_idx}"
        else:
            step_ac = step.get("auto_continue")
            should_ac = step_ac is True or (
                isinstance(step_ac, str) and step_ac.strip().lower() in ("true", "1", "yes")
            )
            if should_ac:
                cont = session.call(
                    protocol.METHOD_RUN,
                    {"action": "continue", "profile": "minimal"},
                    timeout_ms=int(step.get("timeout_ms") or 3000),
                    interrupt_on_timeout=True,
                    until_output=step.get("contains"),
                    until_output_regex=step.get("regex"),
                    until_idle_ms=int(step["until_idle_ms"]) if step.get("until_idle_ms") is not None else 150,
                    release_driver=step.get("release_driver"),
                )
                raw = base64.b64decode(cont["stdout_b64"]) if cont.get("stdout_b64") else b""
                source = "auto_continue"
                extra_io = {
                    "stdout_b64": cont.get("stdout_b64", ""),
                    "stdout_text_preview": cont.get("stdout_text_preview", ""),
                }
            else:
                delta = session.io.read_delta(
                    timeout_ms=int(step.get("timeout_ms") or 100),
                    max_bytes=int(step.get("max_bytes") or 16384),
                )
                raw = base64.b64decode(delta["stdout_b64"]) if delta.get("stdout_b64") else b""
                extra_io = delta
                if not raw and last_output_step is not None:
                    source = f"step_{last_output_step[0]}"
                    raw = last_output_step[1]
                    extra_io = {
                        "stdout_b64": base64.b64encode(raw).decode("ascii"),
                        "stdout_len": len(raw),
                    }

        passed = True
        if step.get("contains") is not None:
            passed = str(step["contains"]).encode("utf-8") in raw
        elif step.get("regex") is not None:
            passed = bool(re.search(str(step["regex"]).encode("utf-8"), raw, re.DOTALL))
        return {"ok": passed, "assertion": "assert_output", "source": source, "passed": passed, **extra_io}
    if op == "assert_expr":
        expr = str(step.get("expression") or step.get("expr") or "").strip()
        if not expr:
            raise ValueError("'assert_expr' requires 'expression'")
        # Substitute known scalar `scenario_vars` cleanly, and support pure-Python var expressions directly
        has_gdb_syntax = bool(
            re.search(r"[\$&]|->|\b(u64|u32|i64|ptr_at|cstr|bytes_at|sym)\s*\(", expr)
        )
        if not has_gdb_syntax and scenario_vars:
            try:
                py_env = {
                    "__builtins__": {"int": int, "len": len, "str": str, "bool": bool, "hex": hex},
                    **scenario_vars,
                }
                py_val = eval(expr, py_env, py_env)  # noqa: S307
                if "equals" in step:
                    expected = step["equals"]
                    if isinstance(expected, str) and expected.startswith("0x"):
                        expected = int(expected, 16)
                    passed = py_val == expected
                else:
                    passed = bool(py_val)
                return {
                    "ok": passed,
                    "assertion": "assert_expr",
                    "source": "scenario_vars",
                    "passed": passed,
                    "actual": {"ok": True, "value": py_val},
                }
            except Exception:
                pass

        # Substitute integer scenario_vars into GDB expression (word-boundary safe)
        gdb_expr = expr
        for vname, vval in scenario_vars.items():
            if isinstance(vval, int):
                gdb_expr = re.sub(rf"\b{re.escape(vname)}\b", hex(vval), gdb_expr)

        ev = session.call(protocol.METHOD_EVAL_BATCH, {"expressions": [gdb_expr]})
        item = (ev.get("results") or {}).get(gdb_expr) or {}
        actual = item.get("int", item.get("value"))
        if "equals" in step:
            expected = step["equals"]
            if isinstance(expected, str) and expected.startswith("0x"):
                expected = int(expected, 16)
            passed = bool(item.get("ok")) and actual == expected
        else:
            passed = bool(item.get("ok")) and bool(actual)
        return {"ok": passed, "assertion": "assert_expr", "source": "gdb", "passed": passed, "actual": item}
    if op == "assert_mem":
        addr = step.get("address")
        expected_hex = (
            step.get("equals_hex") if step.get("equals_hex") is not None else step.get("expected_hex")
        )
        if not addr or not expected_hex:
            raise ValueError("'assert_mem' requires 'address' and 'equals_hex'")
        clean_hex = re.sub(r"\s+", "", str(expected_hex).removeprefix("0x"))
        nbytes = len(bytes.fromhex(clean_hex))
        mem = session.call(
            protocol.METHOD_INSPECT_MEMORY,
            {"mode": "hexdump", "address": addr, "size": nbytes},
        )
        actual_hex = "".join(line["hex"].replace(" ", "") for line in mem.get("lines", []))
        passed = actual_hex.lower() == clean_hex.lower()
        return {
            "ok": passed,
            "assertion": "assert_mem",
            "passed": passed,
            "expected_hex": clean_hex.lower(),
            "actual_hex": actual_hex.lower(),
        }
    if op == "inspect_context":
        return session.call(
            protocol.METHOD_INSPECT_CONTEXT,
            {
                "full_regs": bool(step.get("full_regs", False)),
                "disasm_lines": int(step.get("disasm_lines") or 8),
                "bt_limit": int(step.get("bt_limit") or 12),
                "source_lines": int(step.get("source_lines") or 3),
                "include_stack": bool(step.get("include_stack", False)),
                "stack_count": int(step.get("stack_count") or 8),
                "include": step.get("include"),
            },
        )
    if op == "inspect_memory":
        return session.call(
            protocol.METHOD_INSPECT_MEMORY,
            {
                "mode": str(step.get("mode") or "telescope"),
                "address": step.get("address"),
                "count": int(step.get("count") or 8),
                "size": int(step.get("size") or 64),
                "pattern": step.get("pattern"),
                "pattern_type": str(step.get("pattern_type") or "string"),
                "perms": step.get("perms"),
                "mapping": step.get("mapping"),
                "limit": int(step.get("limit") or 50),
            },
        )
    if op == "inspect_layout":
        return session.call(
            protocol.METHOD_INSPECT_LAYOUT,
            {
                "view": str(step.get("view") or "bases"),
                "filter": step.get("filter"),
                "perms": step.get("perms"),
                "addresses": step.get("addresses") or [],
                "limit": int(step.get("limit") or 60),
            },
        )
    if op == "inspect_heap":
        return session.call(
            protocol.METHOD_INSPECT_HEAP,
            {
                "view": str(step.get("view") or "summary"),
                "address": step.get("address"),
                "bin_types": step.get("bin_types"),
                "limit": int(step.get("limit") or 32),
                "offset": int(step.get("offset") or 0),
                "main_arena_addr": step.get("main_arena_addr"),
                "symbol_files": step.get("symbol_files"),
                "heap_start": step.get("heap_start"),
                "heap_end": step.get("heap_end"),
                "save_snapshot": step.get("save_snapshot"),
                "diff_from": step.get("diff_from"),
                "table_count": int(step.get("table_count") or 16),
                "stride": step.get("stride"),
                "field_offset": int(step.get("field_offset") or 0),
            },
        )
    if op == "heap_trace":
        return session.call(
            protocol.METHOD_HEAP_TRACE,
            {
                "max_events": int(step.get("max_events") or 50),
                "start_action": str(step.get("start_action") or "continue"),
                "ops": step.get("ops") or ["malloc", "calloc", "realloc", "free"],
                "skip_loader": bool(step.get("skip_loader", True)),
                "caller_filter": step.get("caller_filter"),
            },
            timeout_ms=int(step.get("timeout_ms") or 10000),
            interrupt_on_timeout=True,
            release_driver=step.get("release_driver"),
        )
    if op == "eval_batch":
        return session.call(
            protocol.METHOD_EVAL_BATCH,
            {
                "expressions": step.get("expressions") or [],
                "frame": int(step.get("frame") or 0),
                "max_depth": int(step.get("max_depth") or 2),
                "max_elements": int(step.get("max_elements") or 16),
            },
        )
    if op == "exec_raw":
        return session.call(
            protocol.METHOD_EXEC_RAW,
            {"command": step.get("command"), "python_code": step.get("python_code")},
        )
    raise ValueError(f"Unsupported scenario op: {op!r}")

