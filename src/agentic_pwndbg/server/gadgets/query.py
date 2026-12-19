"""Gadget query engine: presets, templates, constraint funnel, sorting and pagination."""

from __future__ import annotations

import ast
import re
import time
from typing import Any

from agentic_pwndbg.server.gadgets.resolver import module_address

PRESETS = (
    "pop_rdi",
    "pop_rsi",
    "pop_rdx",
    "pop_rax",
    "pop_rcx",
    "pop_rbp",
    "leave_ret",
    "syscall",
    "pivot",
    "write_mem",
    "ret2csu",
)
_POP_PRESET_REGS = {
    "pop_rdi": "rdi",
    "pop_rsi": "rsi",
    "pop_rdx": "rdx",
    "pop_rax": "rax",
    "pop_rcx": "rcx",
    "pop_rbp": "rbp",
}

CONSTRAINT_KEYS = (
    "avoid_bytes",
    "max_insns",
    "min_insns",
    "no_branches",
    "writes_memory",
    "reads_memory",
    "must_not_clobber",
    "stack_delta",
    "require_endbr64",
    "allow_syscall",
    "semantic",
)

TERMINATORS = ("ret", "retf", "syscall", "jmp", "call", "any")

_REGISTER_NAMES = {
    "rax",
    "rbx",
    "rcx",
    "rdx",
    "rsi",
    "rdi",
    "rbp",
    "rsp",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
    "rip",
    "rflags",
    "flags",
    "eflags",
    "sp",
    "xzr",
}
for _n in range(0, 31):
    _REGISTER_NAMES.add(f"x{_n}")
_REG_ALIASES = {
    "eax": "rax",
    "ax": "rax",
    "al": "rax",
    "ah": "rax",
    "ebx": "rbx",
    "bx": "rbx",
    "bl": "rbx",
    "bh": "rbx",
    "ecx": "rcx",
    "cx": "rcx",
    "cl": "rcx",
    "ch": "rcx",
    "edx": "rdx",
    "dx": "rdx",
    "dl": "rdx",
    "dh": "rdx",
    "esi": "rsi",
    "si": "rsi",
    "sil": "rsi",
    "edi": "rdi",
    "di": "rdi",
    "dil": "rdi",
    "ebp": "rbp",
    "bp": "rbp",
    "bpl": "rbp",
    "esp": "rsp",
    "sp": "rsp",
    "spl": "rsp",
    "eip": "rip",
    "ip": "rip",
    "lr": "x30",
    "fp": "x29",
    "wsp": "sp",
    "ip0": "x16",
    "ip1": "x17",
}
for _n in range(8, 16):
    for _suffix in ("d", "w", "b"):
        _REG_ALIASES[f"r{_n}{_suffix}"] = f"r{_n}"
for _n in range(0, 31):
    _REG_ALIASES[f"w{_n}"] = f"x{_n}"

_TERM_KIND = {
    "ret": "ret",
    "ret_imm": "ret",
    "retf": "retf",
    "syscall": "syscall",
    "jmp": "jmp",
    "call": "call",
}


def normalize_asm(text: str) -> str:
    parts = [" ".join(part.strip().lower().split()) for part in str(text).split(";")]
    return " ; ".join(part for part in parts if part)


def _strip_endbr(asm: str) -> str:
    low = asm.lower()
    for prefix in ("endbr64 ; ", "bti c ; ", "bti ; "):
        if low.startswith(prefix):
            return asm[len(prefix) :]
    if low in ("endbr64", "bti c", "bti"):
        return ""
    return asm


_SEMANTIC_ENV_KEYS = {
    "asm",
    "bytes",
    "depth",
    "length",
    "stack_delta",
    "reads_memory",
    "writes_memory",
    "regs_read",
    "regs_write",
    "tags",
    "has_branch",
    "has_endbr64",
    "unknown_effects",
    "has_privileged",
    "uses_32bit",
    "terminator",
    "offset",
}

_SEMANTIC_ALLOWED_NODES = (
    ast.Expression,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.UnaryOp,
    ast.Not,
    ast.UAdd,
    ast.USub,
    ast.Compare,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.BinOp,
    ast.Add,
    ast.Sub,
    ast.Name,
    ast.Load,
    ast.Constant,
    ast.List,
    ast.Tuple,
    ast.Set,
)


class SemanticTimeoutError(Exception):
    """Raised when a semantic filter exceeds its time budget."""


class SemanticFilter:
    """Safe, bounded boolean expression filter over indexed gadget fields.

    Supports boolean/comparison/membership expressions such as
    `writes_memory and 'rdi' in regs_write` without function calls, attribute
    access or arbitrary code execution.
    """

    def __init__(self, expression: str) -> None:
        expr = str(expression).strip()
        if not expr:
            raise ValueError("constraints.semantic must be a non-empty expression")
        if len(expr) > 512:
            raise ValueError("constraints.semantic is too long (max 512 characters)")
        try:
            tree = ast.parse(expr, mode="eval")
        except SyntaxError as exc:
            raise ValueError(f"Invalid constraints.semantic expression: {exc.msg}") from exc
        node_count = 0
        for child in ast.walk(tree):
            node_count += 1
            if not isinstance(child, _SEMANTIC_ALLOWED_NODES):
                raise ValueError(
                    "Unsupported syntax in constraints.semantic "
                    f"({type(child).__name__}); only boolean/comparison/membership expressions "
                    "over gadget fields are allowed (no calls/attributes/subscripts)."
                )
            if isinstance(child, ast.Name) and child.id not in _SEMANTIC_ENV_KEYS:
                raise ValueError(
                    f"Unknown field {child.id!r} in constraints.semantic; available fields: "
                    f"{sorted(_SEMANTIC_ENV_KEYS)}"
                )
            if isinstance(child, ast.Constant) and not isinstance(
                child.value, (str, int, bool, type(None))
            ):
                raise ValueError(
                    "constraints.semantic only supports str/int/bool/None constants"
                )
        if node_count > 128:
            raise ValueError("constraints.semantic is too complex (max 128 AST nodes)")
        self.expression = expr
        self._tree = tree

    def matches(self, entry: dict[str, Any], deadline: float | None) -> bool:
        offsets = entry.get("offsets") or [0]
        env: dict[str, Any] = {
            "asm": entry.get("asm", ""),
            "bytes": entry.get("bytes", ""),
            "depth": int(entry.get("depth") or 0),
            "length": int(entry.get("length") or 0),
            "stack_delta": entry.get("stack_delta"),
            "reads_memory": bool(entry.get("reads_memory")),
            "writes_memory": bool(entry.get("writes_memory")),
            "regs_read": list(entry.get("regs_read") or []),
            "regs_write": list(entry.get("regs_write") or []),
            "tags": list(entry.get("tags") or []),
            "has_branch": bool(entry.get("has_branch")),
            "has_endbr64": bool(entry.get("has_endbr64")),
            "unknown_effects": bool(entry.get("unknown_effects")),
            "has_privileged": bool(entry.get("has_privileged")),
            "uses_32bit": bool(entry.get("uses_32bit")),
            "terminator": entry.get("terminator"),
            "offset": int(offsets[0]),
        }
        steps = 0

        def ev(node: ast.AST) -> Any:
            nonlocal steps
            steps += 1
            if deadline is not None and steps % 64 == 0 and time.monotonic() > deadline:
                raise SemanticTimeoutError
            if isinstance(node, ast.Expression):
                return ev(node.body)
            if isinstance(node, ast.BoolOp):
                if isinstance(node.op, ast.And):
                    for value in node.values:
                        if not ev(value):
                            return False
                    return True
                for value in node.values:
                    if ev(value):
                        return True
                return False
            if isinstance(node, ast.UnaryOp):
                operand = ev(node.operand)
                if isinstance(node.op, ast.Not):
                    return not operand
                if isinstance(node.op, ast.USub):
                    return -operand
                return +operand
            if isinstance(node, ast.Compare):
                left = ev(node.left)
                for op, comparator in zip(node.ops, node.comparators, strict=True):
                    right = ev(comparator)
                    if isinstance(op, ast.Eq):
                        ok = left == right
                    elif isinstance(op, ast.NotEq):
                        ok = left != right
                    elif isinstance(op, ast.Lt):
                        ok = left < right
                    elif isinstance(op, ast.LtE):
                        ok = left <= right
                    elif isinstance(op, ast.Gt):
                        ok = left > right
                    elif isinstance(op, ast.GtE):
                        ok = left >= right
                    elif isinstance(op, ast.In):
                        ok = left in right
                    elif isinstance(op, ast.NotIn):
                        ok = left not in right
                    else:
                        ok = False
                    if not ok:
                        return False
                    left = right
                return True
            if isinstance(node, ast.BinOp):
                left = ev(node.left)
                right = ev(node.right)
                if isinstance(node.op, ast.Add):
                    return left + right
                return left - right
            if isinstance(node, ast.Name):
                return env[node.id]
            if isinstance(node, ast.Constant):
                return node.value
            if isinstance(node, ast.List):
                return [ev(item) for item in node.elts]
            if isinstance(node, ast.Tuple):
                return tuple(ev(item) for item in node.elts)
            if isinstance(node, ast.Set):
                return {ev(item) for item in node.elts}
            raise ValueError(f"Unsupported semantic AST node: {type(node).__name__}")

        try:
            return bool(ev(self._tree))
        except TypeError as exc:
            raise ValueError(f"constraints.semantic type error: {exc}") from exc


def _normalize_reg_name(name: str) -> str:
    lower = str(name).strip().lower()
    lower = _REG_ALIASES.get(lower, lower)
    if lower not in _REGISTER_NAMES:
        raise ValueError(
            f"Unknown register {name!r} in must_not_clobber; expected one of "
            f"{sorted(r for r in _REGISTER_NAMES if r.startswith('r') and len(r) <= 3)}"
        )
    return lower


def _parse_byte_token(token: Any) -> int:
    if isinstance(token, bool):
        raise ValueError(f"Invalid avoid_bytes value: {token!r}")
    if isinstance(token, int):
        if 0 <= token <= 255:
            return token
        raise ValueError(f"avoid_bytes value out of range (0..255): {token!r}")
    text = str(token).strip().lower()
    if text.startswith("0x"):
        try:
            value = int(text, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid hex byte in avoid_bytes: {token!r}") from exc
    else:
        try:
            value = int(text, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid byte in avoid_bytes: {token!r}") from exc
    if not 0 <= value <= 255:
        raise ValueError(f"avoid_bytes value out of range (0..255): {token!r}")
    return value


def validate_constraints(raw: Any) -> dict[str, Any]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("'constraints' must be an object/dict")
    unknown = sorted(set(raw.keys()) - set(CONSTRAINT_KEYS))
    if unknown:
        raise ValueError(
            f"Unknown constraints field(s): {unknown}; supported fields: {list(CONSTRAINT_KEYS)}"
        )

    out: dict[str, Any] = {
        "avoid_bytes": None,
        "max_insns": None,
        "min_insns": 1,
        "no_branches": True,
        "writes_memory": None,
        "reads_memory": None,
        "must_not_clobber": [],
        "stack_delta": None,
        "require_endbr64": False,
        "allow_syscall": False,
        "semantic": None,
    }

    if raw.get("avoid_bytes") is not None:
        items = raw["avoid_bytes"]
        if not isinstance(items, (list, tuple)):
            raise ValueError("constraints.avoid_bytes must be a list of hex byte strings (e.g. ['0x0a'])")
        out["avoid_bytes"] = [_parse_byte_token(x) for x in items]

    if raw.get("min_insns") is not None:
        val = raw["min_insns"]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise ValueError("constraints.min_insns must be an integer >= 1")
        out["min_insns"] = val
    if raw.get("max_insns") is not None:
        val = raw["max_insns"]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise ValueError("constraints.max_insns must be an integer >= 1")
        out["max_insns"] = val

    for key in ("no_branches", "require_endbr64", "allow_syscall"):
        if raw.get(key) is not None:
            val = raw[key]
            if not isinstance(val, bool):
                raise ValueError(f"constraints.{key} must be a boolean")
            out[key] = val
    for key in ("writes_memory", "reads_memory"):
        if raw.get(key) is not None:
            val = raw[key]
            if not isinstance(val, bool):
                raise ValueError(
                    f"constraints.{key} must be a boolean or null (false = forbid, true = require)"
                )
            out[key] = val

    if raw.get("must_not_clobber") is not None:
        items = raw["must_not_clobber"]
        if not isinstance(items, (list, tuple)):
            raise ValueError("constraints.must_not_clobber must be a list of register names")
        out["must_not_clobber"] = sorted({_normalize_reg_name(r) for r in items})

    if raw.get("semantic") is not None:
        expr = raw["semantic"]
        if not isinstance(expr, str):
            raise ValueError("constraints.semantic must be a string expression")
        semantic_filter = SemanticFilter(expr)
        out["semantic"] = semantic_filter.expression
        out["_semantic_filter"] = semantic_filter

    if raw.get("stack_delta") is not None:
        sd = raw["stack_delta"]
        if not isinstance(sd, dict):
            raise ValueError("constraints.stack_delta must be an object like {'min': 0, 'max': 32}")
        unknown_sd = sorted(set(sd.keys()) - {"min", "max"})
        if unknown_sd:
            raise ValueError(f"Unknown constraints.stack_delta field(s): {unknown_sd}; supported: ['min', 'max']")
        parsed: dict[str, int | None] = {"min": None, "max": None}
        for bound in ("min", "max"):
            val = sd.get(bound)
            if val is None:
                continue
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError(f"constraints.stack_delta.{bound} must be an integer")
            parsed[bound] = val
        if parsed["min"] is not None and parsed["max"] is not None and parsed["min"] > parsed["max"]:
            raise ValueError("constraints.stack_delta.min must be <= stack_delta.max")
        out["stack_delta"] = parsed

    return out


def build_spec(
    *,
    preset: str | None,
    asm: str | None,
    regex: str | None,
    depth: int,
    terminator: str,
    constraints: Any,
    unique: bool,
    limit: int,
    offset: int,
    detailed: bool,
    verify: bool,
    semantic_timeout_ms: int = 250,
) -> dict[str, Any]:
    """Validate and normalize all query parameters into a spec dictionary."""
    preset_val = preset.strip().lower() if isinstance(preset, str) and preset.strip() else None
    if preset_val is not None and preset_val not in PRESETS:
        raise ValueError(f"Unsupported preset {preset!r}; supported presets: {list(PRESETS)}")

    asm_val = normalize_asm(asm) if isinstance(asm, str) and asm.strip() else None
    asm_stripped = _strip_endbr(asm_val) if asm_val else None

    regex_obj: re.Pattern[str] | None = None
    regex_text: str | None = None
    if isinstance(regex, str) and regex.strip():
        regex_text = regex
        if len(regex) > 256:
            raise ValueError("regex is too long (max 256 characters)")
        try:
            regex_obj = re.compile(regex, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Invalid regex {regex!r}: {exc}") from exc

    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 10:
        raise ValueError("depth must be an integer between 1 and 10")
    if preset_val == "ret2csu" and depth < 8:
        # Classic __libc_csu_init pop chain is 8 instructions; auto-raise the window.
        depth = 8
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer between 1 and 100")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    for flag_name, flag_val in (
        ("unique", unique),
        ("detailed", detailed),
        ("verify", verify),
    ):
        if not isinstance(flag_val, bool):
            raise ValueError(f"{flag_name} must be a boolean")
    if (
        isinstance(semantic_timeout_ms, bool)
        or not isinstance(semantic_timeout_ms, int)
        or not 10 <= semantic_timeout_ms <= 5000
    ):
        raise ValueError("semantic_timeout_ms must be an integer between 10 and 5000")

    term_raw = str(terminator or "ret").strip().lower()
    if term_raw not in TERMINATORS:
        raise ValueError(f"Unsupported terminator {terminator!r}; expected one of {list(TERMINATORS)}")
    if term_raw == "any":
        allowed_terms = {"ret", "retf", "syscall", "jmp", "call"}
    elif term_raw == "ret":
        allowed_terms = {"ret"}
    else:
        allowed_terms = {term_raw}
    if preset_val == "syscall":
        allowed_terms.add("syscall")
    if preset_val == "ret2csu" and term_raw == "ret":
        # Default/`ret` query for ret2csu includes both the call gadget and the pop chain;
        # an explicit terminator='call' restricts results to the call gadget only.
        allowed_terms.add("call")

    policy_set = {"ret", "syscall"}
    if "call" in allowed_terms:
        policy_set.add("call")
    if "jmp" in allowed_terms:
        policy_set.add("jmp")
    if "retf" in allowed_terms:
        policy_set.add("retf")
    policy = tuple(sorted(policy_set))

    c = validate_constraints(constraints)
    max_insns = depth if c["max_insns"] is None else min(depth, c["max_insns"])
    if c["min_insns"] > max_insns:
        # Valid request that simply cannot match anything; keep values for hint generation.
        pass
    c["max_insns"] = max_insns
    asm_mentions_syscall = bool(asm_val and "syscall" in asm_val.lower())
    regex_mentions_syscall = bool(regex_text and "syscall" in regex_text.lower())
    c["_effective_allow_syscall"] = bool(
        c["allow_syscall"]
        or preset_val == "syscall"
        or "syscall" in allowed_terms
        or asm_mentions_syscall
        or regex_mentions_syscall
    )

    return {
        "preset": preset_val,
        "asm": asm_val,
        "asm_stripped": asm_stripped,
        "regex": regex_obj,
        "regex_text": regex_text,
        "depth": depth,
        "terminator": term_raw,
        "allowed_terminators": sorted(allowed_terms),
        "policy": policy,
        "constraints": c,
        "unique": unique,
        "limit": limit,
        "offset": offset,
        "detailed": detailed,
        "verify": verify,
        "semantic_timeout_ms": semantic_timeout_ms,
    }


def _public_constraints(c: dict[str, Any]) -> dict[str, Any]:
    """Return a JSON-serializable echo of normalized constraints."""
    out = {k: v for k, v in c.items() if not k.startswith("_")}
    sd = out.get("stack_delta")
    if sd is not None:
        out["stack_delta"] = {k: v for k, v in sd.items() if v is not None}
    return out


_SYSCALL_PRESET_NOTE = (
    " Note: preset='syscall' only matches gadgets whose entry instruction is syscall/svc "
    "(optionally after endbr64/bti) with a single syscall; for prefixed or multi-syscall "
    "variants omit preset and use terminator='syscall' or regex/asm."
)


def _entry_term_kind(entry: dict[str, Any]) -> str:
    return _TERM_KIND.get(str(entry.get("terminator")), str(entry.get("terminator")))


def _preset_matches(entry: dict[str, Any], preset: str) -> bool:
    tags = set(entry.get("tags") or [])
    term_kind = _entry_term_kind(entry)
    asm = str(entry.get("asm", "")).lower()
    if preset in _POP_PRESET_REGS:
        reg = _POP_PRESET_REGS[preset]
        return (
            f"pop_final:{reg}" in tags
            and term_kind == "ret"
            and not bool(entry.get("has_branch"))
        )
    if preset == "leave_ret":
        return "leave_ret" in tags
    if preset == "syscall":
        if "syscall" not in tags or term_kind not in ("ret", "syscall"):
            return False
        # Preset-level noise guard: the syscall/svc must be the entry instruction
        # (optionally preceded by endbr64/bti) and occur exactly once. Prefixed
        # variants such as `imul ax, ax ; syscall` stay available via
        # terminator='syscall' (without preset) or regex/asm.
        norm = _strip_endbr(normalize_asm(asm))
        parts = [p.strip() for p in norm.split(" ; ")]
        if not parts:
            return False
        first = parts[0]
        is_syscall = first == "syscall" or first.startswith("svc")
        if not is_syscall:
            return False
        return sum(1 for p in parts if p == "syscall" or p.startswith("svc")) == 1
    if preset == "pivot":
        return "stack_pivot" in tags and term_kind == "ret"
    if preset == "write_mem":
        return bool(entry.get("writes_memory")) and term_kind == "ret"
    if preset == "ret2csu":
        if term_kind == "call":
            if "call qword ptr [" not in asm:
                return False
            first = (
                "mov rdx, r15" in asm and "mov rsi, r14" in asm and "mov edi, r13d" in asm
            )
            second = (
                "mov rdx, r14" in asm and "mov rsi, r13" in asm and "mov edi, r12d" in asm
            )
            return first or second
        if term_kind == "ret":
            # Classic __libc_csu_init pop chain (optionally preceded by `add rsp, 8`).
            parts = [p.strip() for p in asm.split(";")]
            pops = [p for p in parts if p.startswith("pop ")]
            needed = {"pop rbx", "pop rbp", "pop r12", "pop r13", "pop r14", "pop r15"}
            return needed.issubset(set(pops)) and parts and parts[-1] == "ret"
        return False
    return False


def _matches_candidate(entry: dict[str, Any], spec: dict[str, Any]) -> bool:
    if _entry_term_kind(entry) not in spec["allowed_terminators"]:
        return False
    if spec["preset"] and not _preset_matches(entry, spec["preset"]):
        return False
    if spec["asm"]:
        entry_norm = normalize_asm(str(entry.get("asm", "")))
        if spec["asm"].startswith("endbr64"):
            if entry_norm != spec["asm"]:
                return False
        elif _strip_endbr(entry_norm) != spec["asm_stripped"]:
            return False
    if spec["regex"] is not None:
        entry_norm = normalize_asm(str(entry.get("asm", "")))
        if spec["regex"].search(_strip_endbr(entry_norm)) is None:
            return False
    return True


def _constraint_failure(
    entry: dict[str, Any],
    c: dict[str, Any],
    *,
    deadline: float | None = None,
    timeout_ms: int = 250,
) -> str | None:
    avoid = c["avoid_bytes"]
    if avoid is not None and avoid:
        raw = bytes.fromhex(str(entry.get("bytes", "")))
        avoid_set = set(avoid)
        if any(b in avoid_set for b in raw):
            return "excluded_bad_bytes"

    depth = int(entry.get("depth") or 0)
    if depth > c["max_insns"] or depth < c["min_insns"]:
        return "excluded_insns"

    if c["no_branches"] and entry.get("has_branch"):
        return "excluded_branch"

    unknown = bool(entry.get("unknown_effects"))
    reads_mem = bool(entry.get("reads_memory"))
    writes_mem = bool(entry.get("writes_memory"))
    req_reads = c["reads_memory"]
    req_writes = c["writes_memory"]
    if req_reads is not None:
        if req_reads is False and (reads_mem or unknown):
            return "excluded_memory"
        if req_reads is True and not reads_mem:
            return "excluded_memory"
    if req_writes is not None:
        if req_writes is False and (writes_mem or unknown):
            return "excluded_memory"
        if req_writes is True and not writes_mem:
            return "excluded_memory"

    if c["must_not_clobber"]:
        clobber = set(c["must_not_clobber"])
        written = set(entry.get("regs_write") or [])
        if unknown or (clobber & written):
            return "excluded_clobber"

    if c["stack_delta"] is not None:
        sd = entry.get("stack_delta")
        if sd is None:
            return "excluded_stack"
        lo = c["stack_delta"].get("min")
        hi = c["stack_delta"].get("max")
        if lo is not None and int(sd) < lo:
            return "excluded_stack"
        if hi is not None and int(sd) > hi:
            return "excluded_stack"

    if c["require_endbr64"] and not entry.get("has_endbr64"):
        return "excluded_endbr"

    if not c["_effective_allow_syscall"] and "syscall" in set(entry.get("tags") or []):
        return "excluded_syscall"

    semantic_filter = c.get("_semantic_filter")
    if semantic_filter is not None:
        if deadline is not None and time.monotonic() > deadline:
            raise ValueError(
                f"constraints.semantic exceeded semantic_timeout_ms={timeout_ms}ms; "
                "simplify the expression or increase semantic_timeout_ms."
            )
        try:
            if not semantic_filter.matches(entry, deadline):
                return "excluded_semantic"
        except SemanticTimeoutError:
            raise ValueError(
                f"constraints.semantic exceeded semantic_timeout_ms={timeout_ms}ms; "
                "simplify the expression or increase semantic_timeout_ms."
            ) from None
    return None


def _sort_key(
    entry: dict[str, Any],
    avoid_provided: bool,
    spec: dict[str, Any] | None = None,
) -> tuple[Any, ...]:
    """Cleanliness-first ordering.

    1. bad bytes (0x00/0x0a) soft penalty when no avoid_bytes given
    2. terminator kind: near `ret` < `ret_imm` < syscall/jmp/call < `retf`
    3. syscall preset: `syscall ; ret` / `syscall` before prefixed noise
    4. no privileged instructions
    5. no memory access / unknown effects
    6. no intermediate branches
    7. no stack_pivot (unless the query itself is `pivot`)
    8. no 32-bit partial-register ops (e.g. 32-bit `esp` pivots on x86_64)
    9. numeric stack delta (ret_imm/pivot None ranked later unless expected)
    10. depth, stack_delta magnitude, offset, asm (stable pagination)
    """
    preset = (spec or {}).get("preset")
    tags = set(entry.get("tags") or [])
    raw = bytes.fromhex(str(entry.get("bytes", "")))
    soft_bad = 0 if avoid_provided else (1 if (0x00 in raw or 0x0A in raw) else 0)
    term = str(entry.get("terminator") or "")
    if term == "ret":
        term_rank = 0
    elif term == "ret_imm":
        term_rank = 1
    elif term == "retf":
        term_rank = 4
    else:
        term_rank = 2

    syscall_rank = 0
    if preset == "syscall":
        norm = _strip_endbr(normalize_asm(str(entry.get("asm", ""))))
        if norm == "syscall ; ret":
            syscall_rank = 0
        elif norm == "syscall":
            syscall_rank = 1
        elif norm.startswith("syscall"):
            syscall_rank = 2
        else:
            syscall_rank = 3

    privileged = 1 if (entry.get("has_privileged") or "privileged" in tags) else 0
    has_mem = 1 if (entry.get("reads_memory") or entry.get("writes_memory")) else 0
    unknown = 1 if entry.get("unknown_effects") else 0
    branch = 1 if entry.get("has_branch") else 0
    pivot = 1 if ("stack_pivot" in tags and preset != "pivot") else 0
    uses32 = 1 if entry.get("uses_32bit") else 0
    sd = entry.get("stack_delta")
    sd_none = 0 if (sd is not None or preset == "pivot") else 1
    sd_key = 0 if sd is None else abs(int(sd))
    offsets = entry.get("offsets") or [0]
    return (
        soft_bad,
        syscall_rank,
        term_rank,
        privileged,
        has_mem,
        unknown,
        branch,
        pivot,
        uses32,
        sd_none,
        int(entry.get("depth") or 0),
        sd_key,
        int(offsets[0]),
        str(entry.get("asm", "")),
    )


def _format_row(
    entry: dict[str, Any],
    offset: int,
    module: Any,
    *,
    detailed: bool,
    unique: bool,
) -> dict[str, Any]:
    label = getattr(module, "name", None) or "module"
    row: dict[str, Any] = {
        "id": f"{label}+0x{offset:x}",
        "module": label,
        "offset": hex(offset),
    }
    addr = module_address(module, offset)
    if addr is not None:
        row["addr"] = hex(addr)
    row["asm"] = entry["asm"]
    row["bytes"] = entry["bytes"]
    row["terminator"] = entry.get("terminator")
    row["stack_delta"] = entry.get("stack_delta")
    row["tags"] = list(entry.get("tags") or [])
    if detailed:
        offsets = list(entry.get("offsets") or [offset])
        others = [o for o in offsets if o != offset]
        if not unique:
            others = offsets
        row.update(
            {
                "length": int(entry.get("length") or 0),
                "depth": int(entry.get("depth") or 0),
                "terminator": entry.get("terminator"),
                "reads_memory": bool(entry.get("reads_memory")),
                "writes_memory": bool(entry.get("writes_memory")),
                "regs_read": list(entry.get("regs_read") or []),
                "regs_write": list(entry.get("regs_write") or []),
                "has_branch": bool(entry.get("has_branch")),
                "has_endbr64": bool(entry.get("has_endbr64")),
                "unknown_effects": bool(entry.get("unknown_effects")),
                "has_privileged": bool(entry.get("has_privileged")),
                "uses_32bit": bool(entry.get("uses_32bit")),
                "also_at_count": len(others),
                "also_at": [hex(o) for o in others[:5]],
            }
        )
    return row


def execute(gadgets: list[dict[str, Any]], spec: dict[str, Any], module: Any) -> dict[str, Any]:
    """Run the query against indexed gadgets; returns rows, stats, hint and query echo."""
    c = spec["constraints"]
    stats: dict[str, int] = {
        "indexed_total": len(gadgets),
        "matched_before_constraints": 0,
        "excluded_bad_bytes": 0,
        "excluded_insns": 0,
        "excluded_branch": 0,
        "excluded_memory": 0,
        "excluded_clobber": 0,
        "excluded_stack": 0,
        "excluded_endbr": 0,
        "excluded_syscall": 0,
        "excluded_semantic": 0,
        "unique_bytes": 0,
        "unique_asm": 0,
        "excluded_verify": 0,
    }
    matched: list[dict[str, Any]] = []
    timeout_ms = int(spec.get("semantic_timeout_ms", 250))
    deadline = (
        time.monotonic() + timeout_ms / 1000.0
        if c.get("_semantic_filter") is not None
        else None
    )
    for entry in gadgets:
        if not _matches_candidate(entry, spec):
            continue
        stats["matched_before_constraints"] += 1
        failure = _constraint_failure(entry, c, deadline=deadline, timeout_ms=timeout_ms)
        if failure is not None:
            stats[failure] += 1
            continue
        matched.append(entry)

    stats["unique_bytes"] = len({str(e.get("bytes", "")) for e in matched})
    stats["unique_asm"] = len({str(e.get("asm", "")) for e in matched})

    avoid_provided = c["avoid_bytes"] is not None
    matched.sort(key=lambda e: _sort_key(e, avoid_provided, spec))

    items: list[tuple[dict[str, Any], int]] = []
    for entry in matched:
        offsets = list(entry.get("offsets") or [])
        if not offsets:
            continue
        if spec["unique"]:
            items.append((entry, int(offsets[0])))
        else:
            for off in sorted(int(o) for o in offsets):
                items.append((entry, off))

    total_matched = len(items)
    page = items[spec["offset"] : spec["offset"] + spec["limit"]]
    has_more = spec["offset"] + spec["limit"] < total_matched
    rows = [
        _format_row(entry, off, module, detailed=spec["detailed"], unique=spec["unique"])
        for entry, off in page
    ]

    hint: str | None = None
    if total_matched == 0:
        if stats["matched_before_constraints"] == 0:
            hint = (
                "No gadget matched the requested preset/template/terminator; try relaxing "
                "preset/asm/regex, terminator='any', or verify the module selection."
            )
        else:
            excluded = {
                k: v
                for k, v in stats.items()
                if k.startswith("excluded_") and v > 0 and k != "excluded_verify"
            }
            if excluded:
                name, count = max(excluded.items(), key=lambda kv: kv[1])
                friendly = name.removeprefix("excluded_")
                total = stats["matched_before_constraints"]
                if friendly == "syscall":
                    hint = (
                        f"All {total} matched gadgets were filtered out because they contain "
                        f"`syscall` (largest filter: syscall={count}); set "
                        "constraints.allow_syscall=true (or use preset='syscall' / "
                        "terminator='syscall') to include them."
                    )
                elif friendly == "insns":
                    hint = (
                        f"All {total} matched gadgets were filtered by instruction-count limits "
                        f"(depth={spec['depth']}, min_insns={c['min_insns']}, "
                        f"max_insns={c['max_insns']}); try increasing depth or relaxing insn limits."
                    )
                elif friendly == "stack":
                    hint = (
                        f"All {total} matched gadgets were filtered by constraints.stack_delta "
                        f"(largest filter: stack={count}). Note gadgets with variable/unknown "
                        "stack effect (stack_delta=None, e.g. leave;ret, mov/xchg rsp, retf) are "
                        "excluded conservatively; relax stack_delta to include them."
                    )
                elif friendly == "semantic":
                    hint = (
                        f"All {total} matched gadgets were filtered by constraints.semantic "
                        f"(largest filter: semantic={count}); simplify or relax the expression."
                    )
                else:
                    hint = (
                        f"All {total} matched gadgets were filtered out "
                        f"(largest filter: {friendly}={count}); try relaxing that constraint or "
                        "use a different preset."
                    )
        if spec.get("preset") == "syscall" and hint is not None:
            hint += _SYSCALL_PRESET_NOTE
    elif spec["offset"] >= total_matched:
        hint = (
            f"offset={spec['offset']} is beyond total_matched={total_matched}; use a smaller offset."
        )

    query_echo = {
        "preset": spec["preset"],
        "asm": spec["asm"],
        "regex": spec["regex_text"],
        "depth": spec["depth"],
        "terminator": spec["terminator"],
        "constraints": _public_constraints(c),
        "unique": spec["unique"],
        "limit": spec["limit"],
        "offset": spec["offset"],
        "detailed": spec["detailed"],
        "verify": spec["verify"],
        "semantic_timeout_ms": spec["semantic_timeout_ms"],
    }
    return {
        "rows": rows,
        "total_matched": total_matched,
        "has_more": has_more,
        "stats": stats,
        "hint": hint,
        "query": query_echo,
    }
