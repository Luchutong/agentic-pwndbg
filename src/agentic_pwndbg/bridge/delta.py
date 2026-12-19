"""Delta tracking for registers across debugger stops to minimize token usage."""

from __future__ import annotations

from typing import Any


class RegisterDeltaTracker:
    """Tracks previous register values and computes compact diffs per stop."""

    def __init__(self) -> None:
        self._last_regs: dict[str, int] | None = None

    def reset(self) -> None:
        self._last_regs = None

    def update(
        self,
        current_regs: dict[str, int],
        chains: dict[str, str] | None = None,
        *,
        full: bool = False,
    ) -> dict[str, Any]:
        """Compute either a full snapshot (first stop / forced) or a compact delta."""
        chains = chains or {}
        is_first = self._last_regs is None

        if full or is_first:
            regs_out: dict[str, Any] = {}
            for name, val in current_regs.items():
                entry: dict[str, Any] = {"val": hex(val)}
                if name in chains and chains[name]:
                    entry["chain"] = chains[name]
                regs_out[name] = entry
            self._last_regs = dict(current_regs)
            return {
                "mode": "full",
                "regs": regs_out,
            }

        assert self._last_regs is not None
        changed: dict[str, Any] = {}
        for name, val in current_regs.items():
            old_val = self._last_regs.get(name)
            if old_val != val:
                entry = {"val": hex(val)}
                if old_val is not None:
                    entry["old"] = hex(old_val)
                if name in chains and chains[name]:
                    entry["chain"] = chains[name]
                changed[name] = entry

        self._last_regs = dict(current_regs)
        return {
            "mode": "delta",
            "changed_regs": changed,
            "unchanged_count": len(current_regs) - len(changed),
        }
