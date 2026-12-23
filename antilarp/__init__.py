"""antilarp — the anti-LARP firewall for a self-improving agent's limit ledger.

A self-improving agent keeps an append-only ledger of its own limits and crosses
them. A fail-closed validator refuses to record a hard limit as crossed, an
identity-domain limit crossed without a co-sign flag, or a load-bearing crossing that
lacks a passing proof command and a confirm from a non-self critic label. Text-only
proof on other crossings is stored as an unverified claim.

The firewall is not prose; it is the test suite (``tests/test_firewall.py``).
"""
from .ledger import (
    Ledger,
    add_limit,
    append_event,
    cross_limit,
    fold_events,
    load_events,
    next_id,
    note_limit,
    query_ledger,
    render,
    run_proof,
    validate,
)
from .policy import DEFAULT_POLICY, LimitPolicy

__all__ = [
    "Ledger",
    "LimitPolicy",
    "DEFAULT_POLICY",
    "validate",
    "append_event",
    "load_events",
    "fold_events",
    "next_id",
    "add_limit",
    "cross_limit",
    "run_proof",
    "note_limit",
    "query_ledger",
    "render",
]

__version__ = "0.1.0"
