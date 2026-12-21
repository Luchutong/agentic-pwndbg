"""PTY interactions with expect matching and optional inferior continuation."""

from __future__ import annotations

import base64
import re
import time
from collections.abc import Callable
from typing import Any

from agentic_pwndbg import protocol
from agentic_pwndbg.server.inferior_io import format_escaped_preview
from agentic_pwndbg.server.session import GdbSession


def validate_expect_patterns(
    *,
    expect_text: str | None = None,
    expect_regex: str | None = None,
    expect_b64: str | None = None,
) -> None:
    if expect_text is not None and expect_text == "":
        raise ValueError("'expect_text' must be a non-empty string")
    if expect_regex is not None:
        if expect_regex == "":
            raise ValueError("'expect_regex' must be a non-empty regular expression")
        try:
            compiled = re.compile(expect_regex.encode("utf-8"), re.DOTALL)
        except re.error as exc:
            raise ValueError(f"Invalid 'expect_regex': {exc}") from exc
        if compiled.search(b"") is not None:
            raise ValueError("'expect_regex' must not match an empty string")
    if expect_b64 is not None:
        try:
            decoded = base64.b64decode(expect_b64, validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in 'expect_b64': {exc}") from exc
        if not decoded:
            raise ValueError("'expect_b64' must decode to at least 1 byte")


def output_matches_expect(
    raw_bytes: bytes,
    *,
    expect_text: str | None = None,
    expect_regex: str | None = None,
    expect_b64: str | None = None,
) -> bool:
    if not raw_bytes:
        return False
    if expect_text and expect_text.encode("utf-8") in raw_bytes:
        return True
    if expect_b64 is not None:
        try:
            decoded = base64.b64decode(expect_b64, validate=True)
            if decoded and decoded in raw_bytes:
                return True
        except Exception:
            pass
    if expect_regex:
        m = re.search(expect_regex.encode("utf-8"), raw_bytes, re.DOTALL)
        if m is not None and m.end() > m.start():
            return True
    return False


def io_interact(
    session: GdbSession,
    *,
    data: str | None = None,
    encoding: str = "utf-8",
    append_newline: bool = False,
    expect_text: str | None = None,
    expect_regex: str | None = None,
    expect_b64: str | None = None,
    expect_timeout_ms: int = 3000,
    read_timeout_ms: int = 100,
    max_bytes: int = 8192,
    auto_continue: bool | str = "auto",
    until_idle_ms: int | None = None,
    continue_timeout_ms: int = 5000,
    raw_mode: bool | None = None,
    _validate_patterns: Callable[..., None] = validate_expect_patterns,
    _matches_expect: Callable[..., bool] = output_matches_expect,
) -> dict[str, Any]:
    """Unified PTY interaction with `auto_continue='auto'|True|False` and structured pause diagnostics."""
    has_expect = any(x is not None for x in (expect_text, expect_regex, expect_b64))
    if has_expect:
        _validate_patterns(
            expect_text=expect_text,
            expect_regex=expect_regex,
            expect_b64=expect_b64,
        )

    if isinstance(auto_continue, str):
        norm_ac = auto_continue.strip().lower()
        if norm_ac == "auto":
            ac_mode: str = "auto"
        elif norm_ac in ("true", "1", "yes"):
            ac_mode = "true"
        elif norm_ac in ("false", "0", "no"):
            ac_mode = "false"
        else:
            raise ValueError(
                f"Unsupported auto_continue value: {auto_continue!r} (expected 'auto', true, or false)"
            )
    else:
        ac_mode = "true" if auto_continue else "false"

    if raw_mode is not None:
        session.io.set_raw(raw_mode)

    should_continue = False
    if ac_mode == "true":
        should_continue = True
    elif ac_mode == "auto" and session.inferior_state == "paused":
        if session.last_paused_reason == "waiting_stdin" and (data is not None or has_expect):
            should_continue = True
        elif session.last_paused_reason not in (None, "waiting_stdin") and (
            data is not None or has_expect
        ):
            # Do not silently blow past a user breakpoint or crash signal; return structured error
            return {
                "ok": False,
                "bytes_written": 0,
                "inferior_state": session.inferior_state,
                "paused_reason": session.last_paused_reason,
                "needs_continue": True,
                "error": {
                    "code": protocol.ERR_NEEDS_CONTINUE,
                    "stage": "debug_io",
                    "message": (
                        f"Inferior is paused ({session.last_paused_reason}); refusing to silently "
                        "continue under auto_continue='auto'. Pass auto_continue=true or call "
                        "`debug_run(action='continue')`."
                    ),
                    "recoverable": True,
                },
            }

    # Auto-continue workflow: write -> continue with zero-SIGINT syscall_entry preference
    if should_continue:
        written = 0
        if data is not None:
            written = session.io.write(
                data, encoding=encoding, append_newline=append_newline  # type: ignore[arg-type]
            )
        start_t = time.monotonic()
        total_timeout_ms = (
            expect_timeout_ms if has_expect else max(expect_timeout_ms, continue_timeout_ms)
        )
        run_res = session.call(
            protocol.METHOD_RUN,
            {
                "action": "continue",
                "until_stdin": True,
                "profile": "minimal",
            },
            timeout_ms=total_timeout_ms,
            interrupt_on_timeout=True,
            until_output=expect_text,
            until_output_regex=expect_regex,
            until_output_b64=expect_b64,
            until_idle_ms=until_idle_ms or (150 if not has_expect else None),
            io_drain_max_bytes=max(8192, max_bytes),
            prefer_syscall_stop_grace_ms=80,
        )
        run_res["bytes_written"] = written
        run_res["auto_continued"] = True
        matched_raw = bool(run_res.pop("_expect_matched_raw", False))
        if has_expect:
            raw_out = b""
            if run_res.get("stdout_b64"):
                try:
                    raw_out = base64.b64decode(run_res["stdout_b64"])
                except Exception:
                    raw_out = b""
            matched = (
                matched_raw
                or run_res.get("until_matched")
                in ("until_output", "until_output_regex", "until_output_b64")
                or _matches_expect(
                    raw_out,
                    expect_text=expect_text,
                    expect_regex=expect_regex,
                    expect_b64=expect_b64,
                )
            )
            # Safeguard: if inferior hit read(0) BEFORE expected output arrived (e.g. worker thread
            # or wrong prompt), finish waiting the remaining expect_timeout_ms without until_stdin.
            if (
                not matched
                and run_res.get("paused_reason") == "waiting_stdin"
                and run_res.get("waiting_mechanism") == "syscall_entry"
            ):
                remaining_ms = int(expect_timeout_ms - (time.monotonic() - start_t) * 1000)
                if remaining_ms > 50:
                    first_offset = run_res.get("stdout_offset")
                    first_truncated = bool(run_res.get("stdout_truncated", False))
                    cont_res = session.call(
                        protocol.METHOD_RUN,
                        {"action": "continue", "until_stdin": False, "profile": "minimal"},
                        timeout_ms=remaining_ms,
                        interrupt_on_timeout=True,
                        until_output=expect_text,
                        until_output_regex=expect_regex,
                        until_output_b64=expect_b64,
                        until_idle_ms=until_idle_ms,
                        io_drain_max_bytes=max(8192, max_bytes),
                        prior_stdout=raw_out,
                        apply_budget=False,
                    )
                    cont_matched_raw = bool(cont_res.pop("_expect_matched_raw", False))
                    cont_out = b""
                    if cont_res.get("stdout_b64"):
                        try:
                            cont_out = base64.b64decode(cont_res["stdout_b64"])
                        except Exception:
                            cont_out = b""
                    combined = raw_out + cont_out
                    matched = (
                        cont_matched_raw
                        or cont_res.get("until_matched")
                        in ("until_output", "until_output_regex", "until_output_b64")
                        or _matches_expect(
                            combined,
                            expect_text=expect_text,
                            expect_regex=expect_regex,
                            expect_b64=expect_b64,
                        )
                    )
                    run_res = cont_res
                    run_res["bytes_written"] = written
                    run_res["auto_continued"] = True
                    if combined:
                        run_res["stdout_b64"] = base64.b64encode(combined).decode("ascii")
                        run_res["stdout_hex"] = combined.hex()
                        run_res["stdout_len"] = len(combined)
                        run_res["stdout_truncated"] = first_truncated or bool(
                            cont_res.get("stdout_truncated", False)
                        )
                        if first_offset is not None and raw_out:
                            run_res["stdout_offset"] = first_offset
                        preview = format_escaped_preview(combined)
                        run_res["stdout_text_preview"] = preview
                        run_res["inferior_stdout_delta"] = preview
                    run_res = session._finalize(run_res, protocol.METHOD_RUN, apply_budget=True)
            run_res["matched"] = bool(matched)
            if not matched:
                run_res["ok"] = False
                was_timed_out = bool(run_res.get("timed_out"))
                stop_reason = run_res.get("stop_reason")
                sig = run_res.get("signal")
                alive = run_res.get("alive")
                err_obj: dict[str, Any] = {"stage": "debug_io", "recoverable": True}
                run_res["timed_out"] = False
                if (
                    not was_timed_out
                    and stop_reason == "signal"
                    and sig
                    and not run_res.get("until_matched")
                ):
                    err_obj.update(
                        code=protocol.ERR_SIGNAL,
                        signal=sig,
                        message=f"Inferior stopped on signal {sig} before expected output was observed.",
                    )
                    if sig == "SIGABRT":
                        err_obj["abort"] = True
                elif not was_timed_out and (stop_reason == "exited" or alive is False):
                    exit_code = run_res.get("exit_code")
                    err_obj.update(
                        code=protocol.ERR_EXITED,
                        exit_code=exit_code,
                        message=f"Inferior exited (code={exit_code}) before expected output was observed.",
                    )
                elif not was_timed_out and stop_reason == "breakpoint":
                    err_obj.update(
                        code=protocol.ERR_BREAKPOINT,
                        bp_ids=run_res.get("bp_ids"),
                        message="Inferior hit a breakpoint before expected output was observed.",
                    )
                else:
                    run_res["timed_out"] = True
                    err_obj.update(
                        code=protocol.ERR_TIMEOUT,
                        message="Expected output pattern was not observed before inferior stopped or timed out.",
                    )
                run_res.setdefault("error", err_obj)
        return run_res

    if has_expect:
        exp = session.io.expect(
            expect_text=expect_text,
            expect_regex=expect_regex,
            expect_b64=expect_b64,
            timeout_ms=expect_timeout_ms,
            max_bytes=max(max_bytes, 65536),
        )
        written = 0
        if exp.get("matched") and data is not None:
            written = session.io.write(
                data, encoding=encoding, append_newline=append_newline  # type: ignore[arg-type]
            )
        matched = bool(exp.get("matched", False))
        out: dict[str, Any] = {
            "ok": matched,
            "bytes_written": written,
            "inferior_state": session.inferior_state,
            "paused_reason": session.last_paused_reason,
            "needs_continue": session.inferior_state == "paused",
            **exp,
        }
        if not matched:
            out["timed_out"] = True
            if session.inferior_state == "paused":
                out["error"] = {
                    "code": protocol.ERR_NEEDS_CONTINUE,
                    "stage": "debug_io",
                    "message": (
                        f"Inferior is paused ({session.last_paused_reason or 'paused'}) while waiting for expected output. "
                        "Pass auto_continue=true (or 'auto' when waiting_stdin) or call debug_run(action='continue')."
                    ),
                    "recoverable": True,
                }
                out["hint"] = (
                    "Inferior is currently paused (e.g. stopped on breakpoint or SIGINT at read()). "
                    "Pass `auto_continue=true` or call `debug_run(action='continue')` so the target can produce/consume I/O."
                )
        return out

    written = 0
    if data is not None:
        written = session.io.write(
            data, encoding=encoding, append_newline=append_newline  # type: ignore[arg-type]
        )
    delta = session.io.read_delta(timeout_ms=read_timeout_ms, max_bytes=max_bytes)
    out = {
        "ok": True,
        "bytes_written": written,
        "inferior_state": session.inferior_state,
        "paused_reason": session.last_paused_reason,
        "needs_continue": session.inferior_state == "paused",
        **delta,
    }
    if written > 0 and delta.get("bytes_read", 0) == 0 and session.inferior_state == "paused":
        out["hint"] = (
            "Bytes were queued into the PTY while the inferior is paused; "
            "call `debug_run(action='continue')` or pass `auto_continue=true` to let the target read them."
        )
    return out

