"""What an error answer of Seigo says, read from its problem (RFC 9457) and not from
the HTTP status alone.

A 409 can be a call that is still running, a key that was used for another call or a
session that was rolled back. Only ``outcome`` says whether the effect may have
happened. sdk/ts/src/problem.mjs has the same rules."""
from __future__ import annotations

from typing import Any, Dict, Mapping

OUTCOMES = frozenset({"done", "failed", "refused", "awaiting_approval", "uncertain", "retry"})

# For older servers, whose errors do not have an outcome on every route.
_UNCERTAIN = frozenset({"uncertain_outcome", "blocked_blind_replay", "dispatch_lease_lost", "lease_lost", "answer_too_large",
                        "broker_origin_error", "broker_secret_error"})
_IN_FLIGHT = frozenset({"operation_in_flight", "resource_conflict", "previous_occurrence_open"})
_SETTLED = frozenset({"REPORTED_SUCCESS", "VERIFIED", "FAILED", "RECONCILED"})


def code_of(data: Mapping[str, Any]) -> str:
    """The stable code of an error, or an empty string."""
    for name in ("code", "error"):
        value = data.get(name)
        if isinstance(value, str) and value:
            return value
    return ""


def outcome_of(data: Mapping[str, Any]) -> str:
    """The outcome of a problem, or an empty string if it has none of the six."""
    value = data.get("outcome")
    return value if isinstance(value, str) and value in OUTCOMES else ""


def classify(status: int, data: Mapping[str, Any]) -> str:
    """The kind of an answer of Seigo's own: ``approval``, ``uncertain``, ``in_flight``,
    ``circuit``, ``denied``, ``refused``, ``failed``, ``other``, or an empty string if it
    is no error."""
    code, outcome = code_of(data), outcome_of(data)
    if data.get("state") == "UNCERTAIN" or outcome == "uncertain" or data.get("blocked_blind_replay") or code in _UNCERTAIN:
        return "uncertain"
    if outcome == "awaiting_approval" or data.get("approval_required") or code == "approval_required":
        return "approval"
    if status < 400:
        return ""
    if code in _IN_FLIGHT:
        return "in_flight"
    if outcome == "retry":
        return "circuit" if status == 503 else "other"
    if outcome == "failed":
        return "failed"
    if outcome == "refused":
        return "denied" if status == 403 else "refused"
    if outcome == "done":
        return "other"
    # A server without outcomes, or a proxy in between.
    if code == "policy_denied" or status == 403:
        return "denied"
    if code == "circuit_breaker_open" or status == 503:
        return "circuit"
    if status in (502, 504):  # whoever wrote it, the call can have arrived
        return "uncertain"
    return "other"


def classify_proxy(status: int, headers: Mapping[str, str], data: Dict[str, Any]) -> str:
    """classify for an answer of /proxy/, which can also be the target's: then it is
    ``other`` for an error and an empty string for a success. X-Seigo-Status, which a
    target cannot set, marks an answer of Seigo's own."""
    known = {name.lower(): value for name, value in headers.items()}
    if "x-seigo-status" not in known and known.get("x-seigo-state") in _SETTLED:
        if not (code_of(data) and data.get("run_id")):  # an old server marks its own like this
            return "other" if status >= 400 else ""
    return classify(status, data)
