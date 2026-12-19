"""Pydantic tool inputs and backward-compatible coercions."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field


def _coerce_auto_continue(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("auto", "true", "false"):
            return low
        if low in ("1", "yes"):
            return "true"
        if low in ("0", "no"):
            return "false"
    return value


def _coerce_auto_run(value: Any) -> Any:
    if isinstance(value, bool):
        return "until_stdin" if value else "false"
    if value is None:
        return "false"
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return "until_stdin"
        if low in ("false", "0", "no", "none", "off", ""):
            return "false"
        if low in ("until_stdin", "run", "start", "starti"):
            return low
    return value


def _coerce_save_snapshot(value: Any) -> Any:
    if isinstance(value, bool):
        return "" if value else None
    return value


def _coerce_address(value: Any) -> Any:
    if isinstance(value, int) and not isinstance(value, bool):
        return hex(value)
    return value


def _coerce_scalar_str(value: Any) -> Any:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return value


AutoContinueOption = Annotated[
    Literal["auto", "true", "false"],
    BeforeValidator(_coerce_auto_continue),
]

AutoRunOption = Annotated[
    Literal["false", "until_stdin", "run", "start", "starti"],
    BeforeValidator(_coerce_auto_run),
]

SaveSnapshotOption = Annotated[
    str | None,
    BeforeValidator(_coerce_save_snapshot),
]


class DriverRelease(BaseModel):
    """Release the driver when GDB resumes."""

    model_config = ConfigDict(extra="allow")

    stdin: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = Field(
        default=None, description="Driver stdin (alias stdin_data)."
    )
    encoding: Literal["utf-8", "hex", "base64"] | None = None
    append_newline: bool | None = None
    signal_pid: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = Field(
        default=None, description="PID or 'driver'."
    )
    signal: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = None
    touch_file: str | None = None
    write_file: str | None = None
    fifo_path: str | None = None
    content: str | None = None
    delay_ms: int | None = None

    def to_payload(self) -> dict[str, Any]:
        raw = self.model_dump(exclude_none=True)
        sig_pid = raw.get("signal_pid")
        if isinstance(sig_pid, str) and sig_pid != "driver" and sig_pid.isascii() and sig_pid.isdecimal():
            raw["signal_pid"] = int(sig_pid)
        sig_val = raw.get("signal")
        if isinstance(sig_val, str) and sig_val.isascii() and sig_val.isdecimal():
            raw["signal"] = int(sig_val)
        return raw


class ScenarioStep(BaseModel):
    """One operation in a debug scenario."""

    model_config = ConfigDict(extra="allow")

    op: str | None = None
    data: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = None
    text: Annotated[str | None, BeforeValidator(_coerce_scalar_str)] = Field(
        default=None, description="Send payload or expected substring."
    )
    data_expr: str | None = Field(default=None, description="Python expression with p64/p32/u64/u32.")
    encoding: Literal["utf-8", "hex", "base64"] | None = None
    append_newline: bool | None = None
    expect_text: str | None = None
    expect_regex: str | None = None
    expect_b64: str | None = None
    auto_continue: AutoContinueOption | None = None
    timeout_ms: int | None = None
    max_bytes: int | None = None
    until: str | None = None
    until_stdin: bool | None = None
    until_output: str | None = None
    until_output_regex: str | None = None
    until_idle_ms: int | None = None
    start_action: str | None = None
    location: str | None = None
    action: str | None = None
    specs: list[dict[str, Any]] | None = None
    expressions: list[str] | None = None
    view: str | None = None
    mode: str | None = None
    address: Annotated[str | None, BeforeValidator(_coerce_address)] = None
    contains: str | None = None
    regex: str | None = None
    expression: str | None = None
    expr: str | None = None
    equals_hex: str | None = None
    expected_hex: str | None = None
    extract: Any = Field(default=None, description="Variable rule(s) with name, regex, group, type.")
    command: str | None = None
    release_driver: DriverRelease | None = None


def compact_input_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Use JSON Schema type arrays for nullable primitive and collection types."""
    compact = schema.copy()
    for key in ("$defs", "properties"):
        if key in compact:
            compact[key] = {
                name: compact_input_schema(child) for name, child in compact[key].items()
            }
    for key in ("items", "additionalProperties"):
        if isinstance(compact.get(key), dict):
            compact[key] = compact_input_schema(compact[key])

    if "anyOf" in compact:
        variants = [compact_input_schema(child) for child in compact["anyOf"]]
        compact["anyOf"] = variants
        # items and additionalProperties only constrain instances of their respective
        # collection types. Keep enum and reference unions in their original form.
        if len(variants) == 2 and variants[1] == {"type": "null"}:
            typed = variants[0]
            if (
                isinstance(typed.get("type"), str)
                and typed.keys() <= {"type", "items", "additionalProperties"}
                and typed.keys().isdisjoint(compact)
            ):
                del compact["anyOf"]
                compact.update(typed, type=[typed["type"], "null"])
    if "default" in compact and compact["default"] is None:
        del compact["default"]
    if compact.get("additionalProperties") is True and "properties" not in compact:
        del compact["additionalProperties"]
    return compact
