"""Structured ROP gadget search: module resolver, scanner, cache, query engine, builder API."""

from agentic_pwndbg.server.gadgets.api import (
    GADGET_SCHEMA_VERSION,
    Gadget,
    GadgetIndex,
    GadgetSearchResult,
    open_gadget_index,
)
from agentic_pwndbg.server.gadgets.service import find_gadgets

__all__ = [
    "GADGET_SCHEMA_VERSION",
    "Gadget",
    "GadgetIndex",
    "GadgetSearchResult",
    "find_gadgets",
    "open_gadget_index",
]
