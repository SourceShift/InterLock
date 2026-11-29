"""Argument guard: refuse a call, or a result, that does not fit its tool contract.

A tool contract (see :mod:`interlock.contracts`) states the shape a tool's
arguments and its result must have, in a closed subset of JSON Schema: a
``refund_id`` that must look like ``RF-`` and eight digits, an ``amount``
between 0 and 500, no field the tool does not take, a result of at most a
hundred rows. A model that hallucinates an argument, and a tool that returns
the wrong shape, both fail the contract before anything acts on them.

The call-phase rule checks a call's arguments against the action's ``input``
schema; built with ``phase="result"`` it checks the result against ``output``
- an MCP result's ``structuredContent`` when it carries one, else the value
the tool returned. The contract is the one :func:`interlock.contracts.lookup`
finds for the action: the evaluating policy's, else one registered in code.
A server's own declared contract is enforced by the MCP session that listed
it, so this rule leaves it alone.

A contract only refuses. No contract for the action, and a value that fits,
both return None. A violation returns the contract's ``on_violation``
verdict: a BLOCK (the default) or an ESCALATE naming the first offending
argument, with a reason listing up to five violations by path and rule, never
by value. ``on_violation: "modify"`` drops the fields ``additionalProperties:
false`` does not allow and keeps the call (call phase only): a field nested
in an argument by rewriting that argument, a top-level argument only where
the interception site can remove one (``enforce_tool_call`` and the MCP
session can; ``@guard`` merges a rewrite into the call, so there it is
refused instead). Every other violation under ``modify`` blocks. The rule
never raises: a value it cannot check is refused.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from .. import contracts
from ..enforce import Decision
from ..event import SensorEvent
from ..policy.engine import Rule

POLICY_ID = "tool_contract"

#: Most violations a reason lists; the rest are counted.
MAX_LISTED = 5


def tool_contract_guard(phase: str = "call") -> Rule:
    """Build a Rule that refuses a call (or, with ``phase="result"``, a
    result) that does not fit the action's contract.

    The call-phase rule validates ``event.args`` against the contract's
    ``input``; the result-phase rule validates the tool's result (its
    ``structuredContent`` when it is an MCP result) against ``output``. No
    contract, no schema for this phase, or a conforming value: None. A
    violation: the contract's ``on_violation`` verdict, with ``policy_id``
    ``"tool_contract"`` and ``attributed_to`` the first offending argument.
    Never raises.
    """
    if phase not in ("call", "result"):
        raise ValueError("phase must be 'call' or 'result', got {!r}".format(phase))

    def rule(event: SensorEvent) -> Optional[Decision]:
        try:
            return judge(event, phase)
        except Exception:  # a bug here must refuse, never allow
            return Decision.block(
                "{}: the contract could not be checked, denied fail-closed".format(POLICY_ID),
                policy_id=POLICY_ID)

    rule.phase = phase  # type: ignore[attr-defined]
    return rule


def judge(event: Any, phase: str, *, layers: Tuple[str, ...] = ("policy", "api"),
          origin: Optional[str] = None,
          policy: Optional[Mapping[str, Any]] = None) -> Optional[Decision]:
    """The decision of the contract in force for ``event`` in ``phase``, or None.

    Only a contract from one of ``layers`` is judged: the guard judges the
    operator's (``"policy"``, ``"api"``), the MCP session the server's.
    ``origin`` and ``policy`` are passed to :func:`interlock.contracts.lookup`;
    ``origin`` defaults to the event's ``__origin__`` label.
    """
    if getattr(event, "phase", "call") != phase:
        return None
    labels = getattr(event, "labels", None)
    labels = labels if isinstance(labels, dict) else {}
    if origin is None:
        label = labels.get("__origin__")
        origin = label if isinstance(label, str) else None
    contract = contracts.lookup(getattr(event, "action", None), origin=origin, policy=policy)
    if contract is None or contract.layer not in layers:
        return None
    if phase == "call":
        if contract.input is None:
            return None
        value: Any = getattr(event, "args", None)
    else:
        if contract.output is None:
            return None
        value = _result_of(event)
        if value is contracts.SKIP:
            return None
    found = contract._found(phase, value)
    if not found:
        return None
    note = ""
    if contract.on_violation == "modify" and phase == "call":
        site = contracts._site_of(event)
        rewrite, note = _drop_unknown(
            contract, value, found, can_drop=site is not None and site.can_drop)
        if rewrite is not None:
            return rewrite
    reason = _reason(found) + note
    attributed = _attribute(found, phase)
    if contract.on_violation == "escalate":
        return Decision.escalate(reason, policy_id=POLICY_ID, attributed_to=attributed)
    return Decision.block(reason, policy_id=POLICY_ID, attributed_to=attributed)


def _result_of(event: Any) -> Any:
    """What the output contract checks: the tool's own return value when the
    result path passed it (see :func:`interlock.contracts.site`), else the
    payload the event carries - a hook adapter's or the sidecar's."""
    site = contracts._site_of(event)
    if site is not None and site.result is not contracts._ABSENT:
        return contracts.result_value(site.result)
    payload = getattr(event, "args", None)
    if isinstance(payload, dict):
        structured = payload.get("structuredContent", payload.get("structured_content"))
        if isinstance(structured, dict):
            return structured
        if payload.get("isError") is True or payload.get("is_error") is True:
            return contracts.SKIP
        if set(payload) == {"result"}:  # a non-dict return value, as result_payload wraps it
            return payload["result"]
    return payload


def _reason(found: List[Any], prefix: str = "") -> str:
    shown = "; ".join(f.violation.message for f in found[:MAX_LISTED])
    more = len(found) - MAX_LISTED
    tail = " (+{} more)".format(more) if more > 0 else ""
    return "{}: {}{}{}".format(POLICY_ID, prefix, shown, tail)


def _attribute(found: List[Any], phase: str) -> Optional[str]:
    """The first offending argument's name (a result's top-level key, or
    ``"result"`` for the result as a whole), never a value."""
    for item in found:
        if item.trail and isinstance(item.trail[0], str):
            return contracts._segment(item.trail[0])
    return "result" if phase == "result" else None


def _drop_unknown(contract: Any, args: Any, found: List[Any], *,
                  can_drop: bool) -> Tuple[Optional[Decision], str]:
    """The MODIFY that drops every field the contract does not allow, or
    ``(None, note)`` when that is not all that is wrong, or is not a rewrite
    this call can take; ``note`` then says why for the refusal's reason."""
    if not isinstance(args, dict) or any(
            f.violation.keyword != "additionalProperties" or not f.trail
            or not isinstance(f.trail[0], str) for f in found):
        return None, ""
    top = [f.trail[0] for f in found if len(f.trail) == 1]
    if top and not can_drop:
        return None, (" (this call site merges a rewrite into the call and cannot drop "
                      "a top-level argument, so it is refused)")
    nested: Dict[str, List[Tuple[Any, ...]]] = {}
    for f in found:
        if len(f.trail) > 1:
            nested.setdefault(f.trail[0], []).append(f.trail[1:])
    rewritten: Dict[str, Any] = {name: _prune(args[name], paths) for name, paths in nested.items()
                                 if name in args}
    cleaned = {k: v for k, v in args.items() if k not in top}
    cleaned.update(rewritten)
    if contract._found("call", cleaned):
        return None, ""  # dropping the fields is not enough: refuse instead
    modified: Dict[str, Any] = dict(rewritten)
    if top:
        modified[contracts.DROP_ARGS] = list(dict.fromkeys(top))
    names = ", ".join(f.violation.path for f in found[:MAX_LISTED])
    more = len(found) - MAX_LISTED
    return Decision.modify(
        modified,
        reason="{}: dropped field(s) the contract does not allow: {}{}".format(
            POLICY_ID, names, " (+{} more)".format(more) if more > 0 else ""),
        policy_id=POLICY_ID,
        attributed_to=contracts._segment(found[0].trail[0]),
    ), ""


def _prune(value: Any, paths: List[Tuple[Any, ...]]) -> Any:
    """A copy of ``value`` without the fields ``paths`` lead to. Only the
    containers along a path are copied; the caller's value is never changed."""
    drop = {p[0] for p in paths if len(p) == 1}
    deeper: Dict[Any, List[Tuple[Any, ...]]] = {}
    for p in paths:
        if len(p) > 1:
            deeper.setdefault(p[0], []).append(p[1:])
    if isinstance(value, Mapping):
        out = {k: v for k, v in value.items() if k not in drop}
        for key, sub in deeper.items():
            if key in out:
                out[key] = _prune(out[key], sub)
        return out
    if isinstance(value, (list, tuple)):
        items = list(value)
        for index, sub in deeper.items():
            if isinstance(index, int) and 0 <= index < len(items):
                items[index] = _prune(items[index], sub)
        return type(value)(items) if isinstance(value, tuple) else items
    return value
