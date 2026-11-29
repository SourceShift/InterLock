"""M1 keystone: intercept MCP tool calls in-process, block before effect.

An agent that talks to MCP servers makes every tool call through an MCP client
session: ``session.call_tool(name, arguments)``. :func:`guard_mcp_session` wraps
that one method so each outbound call is turned into a :class:`SensorEvent`, run
through the policy engine, and blocked or modified BEFORE it reaches the server.
No gateway, no proxy, no per-tool decorator. This is what makes interlock a
runtime guard rather than an opt-in helper: it sees the action the agent
actually takes, at the point the action happens.

It is dependency-free on purpose. It duck-types on ``.call_tool`` and never
imports the MCP SDK, so it wraps any client exposing that method and is testable
with a fake session. The real ``mcp`` package drops in unchanged.

:func:`enforce_tool_call` is the transport-agnostic core: give it a tool name and
an arguments dict and it returns the arguments to actually use (rewritten by a
MODIFY verdict) or raises :class:`Blocked`. A LangChain / model-SDK adapter in a
later milestone funnels through the same function.
"""
from __future__ import annotations

import asyncio
import functools
import secrets
import logging
import threading
import time
from collections import OrderedDict
from dataclasses import replace
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from .. import contracts as _contracts
from .. import facts as _facts
from .. import vocabulary as _vocabulary
from .._runtime import get_engine
from ..context import current_parent_principal, current_principal, current_span
from ..credentials import scrub, substitute_call
from ..enforce import Blocked, Decision, Verdict
from ..event import TRUST_LABELS as TRUST_LABELS  # re-exported for integrations
from ..event import (
    SensorEvent,
    new_call_id,
    result_payload,
    strip_trust_labels,
)
from ..flow import (
    MAX_PENDING_CALLS,
    _scope_key,
    get_tracker,
    normalise_origins,
    origin_for_principal,
    origin_for_tool,
)
from ..policy.engine import PolicyEngine
from ..taint import tainted_labels
from ._settle import record_failure, settle

_log = logging.getLogger("interlock")

#: How many containers (dicts, lists, tuples) of one call's arguments, and how
#: deep, are copied when they are remembered; past either, the rest is held
#: as it is, so an enormous argument cannot make a call expensive.
_COPY_NODES = 4096
_COPY_DEPTH = 32


def _held(value: Any, budget: list, depth: int = 0) -> Any:
    """A copy of ``value``'s JSON containers, so a tool that edits its input in
    place cannot change what its result is compared with. Leaves - and any
    object that is not a dict, list or tuple - are held as they are."""
    if budget[0] <= 0 or depth >= _COPY_DEPTH:
        return value
    if isinstance(value, dict):
        budget[0] -= 1
        return {key: _held(item, budget, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        budget[0] -= 1
        items = [_held(item, budget, depth + 1) for item in value]
        return items if isinstance(value, list) else tuple(items)
    return value


class _CallMemory:
    """The arguments of permitted calls, held until each one's result is decided.

    The sibling of :meth:`interlock.flow.FlowTracker.remember_call`, with its
    bounds: keyed by span and ``call_id``, at most
    :data:`~interlock.flow.MAX_PENDING_CALLS` calls, the oldest evicted first,
    and an entry released when the result is decided, when the tool raises or
    when the result is withheld. A call with no ``call_id`` is not held, so
    its result's ``{"call": ...}`` reference is unresolved and escalates.
    The sites hold nothing until a rule that reads its call is compiled (see
    :func:`interlock.facts.call_arguments_held`).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: "OrderedDict[Tuple[str, str], Dict[str, Any]]" = OrderedDict()

    def remember(self, call_id: Any, arguments: Any, *, span_id: Optional[str] = None) -> None:
        if not isinstance(call_id, str) or not call_id or not isinstance(arguments, dict):
            return
        held = _held(arguments, [_COPY_NODES])
        key = (_scope_key(span_id), call_id)
        with self._lock:
            self._calls[key] = held
            self._calls.move_to_end(key)
            while len(self._calls) > MAX_PENDING_CALLS:
                self._calls.popitem(last=False)

    def take(self, call_id: Any, *, span_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not isinstance(call_id, str) or not call_id:
            return None
        with self._lock:
            return self._calls.pop((_scope_key(span_id), call_id), None)

    def __len__(self) -> int:
        return len(self._calls)

    def clear(self) -> None:
        with self._lock:
            self._calls.clear()


#: The process's call memory, shared by every interception site.
_call_memory = _CallMemory()


def _rewritten(arguments: Mapping[str, Any], modified: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """``arguments`` with a MODIFY rewrite applied, as the tool receives them."""
    out = dict(arguments)
    if modified:
        rewrite = dict(modified)
        dropped = rewrite.pop(_contracts.DROP_ARGS, None)
        out.update(rewrite)
        if isinstance(dropped, (list, tuple)):
            for name in dropped:
                if isinstance(name, str):
                    out.pop(name, None)
    return out


def enforce_tool_call(
    action: str,
    arguments: Optional[Dict[str, Any]],
    *,
    engine: Optional[PolicyEngine] = None,
    enforcement: str = "blocking",
    principal: Optional[str] = None,
    call_id: Optional[str] = None,
    labels: Optional[Mapping[str, Any]] = None,
    origins: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Decide on one tool call and enforce the verdict before it runs.

    Returns the arguments to actually use: unchanged on ALLOW, rewritten on
    MODIFY (``modified_args`` merged in, and any top-level argument a tool
    contract's rewrite drops removed). Raises :class:`Blocked` on BLOCK under
    the default ``enforcement="blocking"``. An ESCALATE proceeds only if the
    installed approver approves this exact call, else raises
    :class:`NotApproved`. Under ``enforcement="monitor"`` it records the
    would-be decision and never intervenes.

    ``call_id`` links this call's receipt to its result's: pass the same value
    to :func:`enforce_tool_result` (the guarded wrappers do this for you).

    ``labels`` are trust facts set by the integration that knows them (see
    :attr:`interlock.event.SensorEvent.labels`), never read from ``arguments``.
    Any :data:`TRUST_LABELS` key in ``arguments`` is stripped before the event
    is built, so a caller that forwards model-produced arguments cannot forge
    one.

    ``origins`` optionally names where each argument's value came from
    (argument path -> one label or a list, e.g. ``{"body":
    "tool:fetch_url"}``). It is merged with the process
    :class:`~interlock.flow.FlowTracker`'s view, so an integration that knows a
    value's source can say so without waiting for a tool result to record it.
    Once the call is permitted, those origins are held under ``call_id``, and
    the result recorded for the same ``call_id`` is labelled ``derived:`` for
    each of them (see :mod:`interlock.flow`). With no ``call_id`` there is
    nothing to link, and the result inherits nothing.
    """
    # Arguments are model-influenced: a reserved trust key in them is never a
    # fact. Strip first, then take a copy - the event gets its own dict, so a
    # rule that edits event.args in place cannot change what the tool receives.
    args: Dict[str, Any] = strip_trust_labels(arguments)
    span_id = current_span()
    seen = get_tracker().origins_for(args, span_id=span_id)
    for key, origin_labels in normalise_origins(origins).items():
        merged = tuple(dict.fromkeys(seen.get(key, ()) + origin_labels))
        seen[key] = merged
    event = SensorEvent(
        action=action,
        args=dict(args),
        principal=principal or current_principal(),
        span_id=span_id,
        parent_principal=current_parent_principal(),
        call_id=call_id,
        labels=dict(labels or {}),
        origins=seen,
    )
    active = engine or get_engine()
    started = time.perf_counter()
    # This site removes an argument a contract's rewrite drops (below), so the
    # contract guard may drop one here rather than refuse the call.
    with _contracts.site(event.args, can_drop=True):
        decision = active.evaluate(event)
    elapsed_us = int((time.perf_counter() - started) * 1_000_000)
    # The receipt digests the arguments the caller passed, not the rewritten
    # ones.
    outcome = settle(event, decision, engine=active, enforcement=enforcement,
                     elapsed_us=elapsed_us, site="mcp ")
    if outcome.verdict == Verdict.MODIFY:
        args = _rewritten(args, outcome.modified_args)
    # The call is permitted: what its arguments carried, its result inherits.
    # A refused call raised above, so it never holds a slot.
    get_tracker().remember_call(call_id, event.origins, span_id=span_id)
    # And what it was called with, for a result rule that reads its call:
    # the arguments the tool receives, before any placeholder is resolved.
    if _facts.call_arguments_held():
        _call_memory.remember(call_id, args, span_id=span_id)
    # Placeholders become secrets only now, after the decision is final.
    return substitute_call(event, args, enforcement=enforcement)


def enforce_tool_result(
    action: str,
    result: Any,
    *,
    engine: Optional[PolicyEngine] = None,
    enforcement: str = "blocking",
    principal: Optional[str] = None,
    call_id: Optional[str] = None,
    labels: Optional[Mapping[str, Any]] = None,
) -> Any:
    """Decide on one tool result and enforce the verdict before it is returned.

    Transport-agnostic core of the result path, the twin of
    :func:`enforce_tool_call`. The result payload is observed as a
    ``phase="result"`` SensorEvent shaped by :func:`interlock.event.result_payload`:
    a dict result is carried as itself, any other shape rides under the
    ``"result"`` key, and an MCP ``CallToolResult`` has its text content joined
    into ``"result"`` so result rules can read it.

    Returns the value the caller actually receives: the original result on
    ALLOW, ``decision.modified_result`` on MODIFY (the whole return value is
    replaced - ``modified_args`` rewrites the request, not the response).
    Under ``enforcement="monitor"`` the would-be decision is recorded and the
    original result passes through untouched.

    BLOCK on the result path does NOT un-run the tool: the call already
    happened and its side effects stand. It raises :class:`Blocked` in place
    of delivering the payload, so the caller sees the policy refusal, never
    what the tool said.
    """
    return _enforce_result(action, result, engine, enforcement, principal, None,
                           call_id=call_id, labels=labels)


def _enforce_result(
    action: str,
    result: Any,
    engine: Optional[PolicyEngine],
    enforcement: str,
    principal: Optional[str],
    default_policy_id: Optional[str],
    *,
    call_id: Optional[str] = None,
    labels: Optional[Mapping[str, Any]] = None,
) -> Any:
    """The body of :func:`enforce_tool_result`; ``default_policy_id`` labels a
    decision that names no policy (``@guard(policy_id=...)`` passes its own)."""
    # A secret the tool echoed back never reaches a result rule or the caller.
    result = scrub(result)
    span_id = current_span()
    # Released before the decision, so a withheld result frees its call's slot
    # too; the labels are only applied below, to a delivered result.
    inherited = get_tracker().take_call(call_id, span_id=span_id)
    called = _call_memory.take(call_id, span_id=span_id)
    payload = strip_trust_labels(result_payload(result))
    event = SensorEvent(
        action=action,
        # A result payload is model-influenced too: a reserved key in it is
        # data the server echoed, not a trust fact.
        args=payload,
        principal=principal or current_principal(),
        span_id=span_id,
        parent_principal=current_parent_principal(),
        phase="result",
        call_id=call_id,
        labels=dict(labels or {}),
        # A result may itself carry data another tool produced (a summariser
        # repeating a fetched page). Recording that edge here is what keeps
        # provenance alive across a chain rather than only one hop.
        origins=get_tracker().origins_for(payload, span_id=span_id),
    )
    active = engine or get_engine()
    started = time.perf_counter()
    # An output contract describes the value the tool returned, which the
    # payload shape cannot always show (a list of strings is joined into one).
    # A result rule's ``{"call": ...}`` reads the arguments this call was made
    # with; with none remembered it is unresolved, and escalates.
    with _contracts.site(event.args, result=result), _facts.call_arguments(call_id, called):
        decision = active.evaluate(event)
    elapsed_us = int((time.perf_counter() - started) * 1_000_000)
    if default_policy_id and decision.verdict != Verdict.ALLOW and not decision.policy_id:
        decision = replace(decision, policy_id=default_policy_id)
    outcome = settle(event, decision, engine=active, enforcement=enforcement,
                     elapsed_us=elapsed_us, site="mcp result ")
    delivered = result
    if outcome.verdict == Verdict.MODIFY and outcome.modified_result is not None:
        delivered = outcome.modified_result
    # Only what the caller will actually receive becomes provenance. A blocked
    # result never reached the model, so it cannot be copied into a later call.
    labels_out = [origin_for_tool(action)]
    principal_label = origin_for_principal(event.principal)
    if principal_label is not None:
        labels_out.append(principal_label)
    # A result that carried an injected instruction is untrusted as a whole:
    # its label rides on the delivered text, so a later call copying it into an
    # egress field is refused by a ``block_origins`` policy. The inbound
    # payload is what is scanned - a sanitizer may have removed the line.
    labels_out = tainted_labels(labels_out, result_payload(delivered), payload)
    # A rewrite of labelled arguments (a summary of a fetched page) shares no
    # text with them; the call's own memory is what carries the origin over.
    labels_out.extend(inherited)
    get_tracker().record(result_payload(delivered), labels_out, span_id=span_id)
    return delivered


# ``TRUST_LABELS`` and ``strip_trust_labels`` live in :mod:`interlock.event`,
# where every boundary can import them without a cycle; they are re-exported
# here because this module is where integrations have always found them.


def guard_mcp_session(
    session: Any,
    *,
    engine: Optional[PolicyEngine] = None,
    enforcement: str = "blocking",
    principal: Optional[str] = None,
    origin: Optional[str] = None,
    schemas: Optional[Mapping[str, str]] = None,
    original: Optional[Callable[..., Any]] = None,
    contracts: str = "block",
) -> Any:
    """Wrap an MCP client session so every ``call_tool`` is guarded in-process.

    Call once on a freshly created session. Works whether ``call_tool`` is sync
    or async. Returns the same session for convenience::

        session = guard_mcp_session(await make_client_session(), origin="github")
        await session.call_tool("write_file", {"path": "/etc/passwd"})  # Blocked

    ``engine`` defaults to the process engine set by :func:`interlock.install`.

    ``original`` is the unguarded ``call_tool`` to delegate to. It exists for
    :func:`interlock.attach`, which patches the session *class*: the class
    method is then the wrapper itself, so ``session.call_tool`` would recurse
    into it. Passing the bound original to the instance wrapper breaks that
    cycle. A call with a session whose ``call_tool`` already carries this
    guard's marker returns it unchanged - wrapping twice would enforce twice
    and write two receipts for one call.

    ``origin`` names the server this session talks to, and ``schemas`` maps a
    tool name to the schema string that server declared for it. They become the
    ``__origin__`` and ``__schema__`` entries of the event's trusted
    :attr:`~interlock.event.SensorEvent.labels` mapping, which the MCP trust
    detectors read (``mcp_trust_registry``, ``mcp_capability_lease``,
    ``mcp_tool_pinning``, ...). Any :data:`TRUST_LABELS` key in the arguments
    the caller passes is dropped first - those arguments usually come from the
    model, and a label it wrote would let it claim to be a trusted server.
    Labels are added only for the policy check and are never sent to the server.

    When the session has ``list_tools`` (sync or async), it is wrapped too.
    Every listing passes through unchanged - never altered, dropped or held -
    and on the way it is classified by
    :func:`interlock.vocabulary.classify_listing`, and each tool's
    ``inputSchema`` / ``outputSchema`` is registered as that server's contract
    (:func:`interlock.contracts.register_listing`, patterns never run, keyed by
    ``origin``). ``contracts`` says what happens to a call or a result that
    breaks the server's own contract: ``"block"`` refuses it, ``"monitor"``
    records the would-be refusal as an observed receipt and lets it through,
    and ``"off"`` registers no contract at all. A policy's or an API contract
    for the same action wins over the server's; the policy guard enforces
    those. A malformed listing registers nothing.
    """
    if contracts not in ("block", "monitor", "off"):
        raise ValueError("contracts must be 'block', 'monitor' or 'off', got {!r}".format(contracts))
    if getattr(session.call_tool, "__interlock_guarded__", False):
        return session
    # A fresh local after the None check: both wrappers capture it, and a
    # captured Optional is not narrowed inside a closure.
    delegate: Callable[..., Any] = original if original is not None else session.call_tool
    schema_map: Dict[str, str] = dict(schemas or {})
    # The key this session's *server* contracts are held under. A session that
    # names its server shares the key with any other session to the same
    # server (one server, one contract); one that names none gets a private
    # token, so two anonymous servers listing a tool of the same name never
    # replace each other's contract. It keys contracts only: the trusted
    # ``__origin__`` label stays exactly what the caller passed.
    contract_origin = (origin if isinstance(origin, str) and origin
                       else "\x00session:" + secrets.token_hex(8))
    from .decorator import register_mode  # local: decorator imports this module
    register_mode("mcp_session:{}".format(origin or type(session).__name__), enforcement)

    def labels_for(name: str) -> Dict[str, Any]:
        """The trust facts this session knows, out of band from the arguments."""
        labels: Dict[str, Any] = {}
        if origin is not None:
            labels["__origin__"] = origin
        if name in schema_map:
            labels["__schema__"] = schema_map[name]
        return labels

    def server_contract(phase: str, name: str, call_id: str, value: Any) -> None:
        """Settle the server's own contract for this call (``value`` is its
        arguments) or result (``value`` is what the tool returned), when it is
        the contract in force: one receipt, and :class:`Blocked` on a refusal
        unless ``contracts="monitor"`` (or the session's own monitor mode)."""
        if contracts == "off":
            return
        active = engine or get_engine()
        layer = getattr(active, "contracts", None)
        policy = layer if isinstance(layer, Mapping) else None
        found = _contracts.lookup(name, origin=contract_origin, policy=policy)
        if found is None or found.layer != "server":
            return
        if (found.input if phase == "call" else found.output) is None:
            return
        from ..detectors.tool_contract_guard import judge  # local: only once one applies
        if phase == "call":
            args = strip_trust_labels(value)
        else:
            value = scrub(value)  # as the result path does, before any rule sees it
            args = strip_trust_labels(result_payload(value))
        event = SensorEvent(
            action=name, args=args, principal=principal or current_principal(),
            span_id=current_span(), parent_principal=current_parent_principal(),
            phase=phase, call_id=call_id, labels=labels_for(name),
        )
        scope = (_contracts.site(event.args) if phase == "call"
                 else _contracts.site(event.args, result=value))
        with scope:
            try:
                decision = judge(event, phase, layers=("server",), origin=contract_origin,
                                 policy=policy)
            except Exception:  # a bug here must refuse, never allow (as the guard rule does)
                decision = Decision.block(
                    "tool_contract: the server's contract could not be checked, denied "
                    "fail-closed", policy_id="tool_contract")
        if decision is None:
            return
        mode = "monitor" if contracts == "monitor" or enforcement == "monitor" else enforcement
        settle(event, decision, engine=active, enforcement=mode, site="mcp contract ")

    def check(name: str, arguments: Optional[Dict[str, Any]], call_id: str) -> Dict[str, Any]:
        server_contract("call", name, call_id, arguments)
        safe = enforce_tool_call(
            name, arguments, engine=engine, enforcement=enforcement,
            principal=principal, call_id=call_id, labels=labels_for(name),
        )
        # A MODIFY rewrite is trusted code, but the server must never receive a
        # reserved key: strip again on the way out.
        return strip_trust_labels(safe)

    def returned(name: str, out: Any, call_id: str) -> Any:
        try:
            server_contract("result", name, call_id, out)
        except Blocked:
            # The result is withheld: free the call's provenance slot, as the
            # result path does for a result it refuses.
            get_tracker().take_call(call_id, span_id=current_span())
            _call_memory.take(call_id, span_id=current_span())
            raise
        return enforce_tool_result(
            name, out, engine=engine,
            enforcement=enforcement, principal=principal, call_id=call_id,
            labels=labels_for(name),
        )

    def failed(name: str, arguments: Optional[Dict[str, Any]], call_id: str,
               exc: BaseException) -> None:
        # No result will be decided for this call: release its arguments.
        _call_memory.take(call_id, span_id=current_span())
        record_failure(
            SensorEvent(action=name, args=strip_trust_labels(arguments),
                        principal=principal or current_principal(),
                        span_id=current_span(), call_id=call_id),
            exc, engine=engine or get_engine(),
        )

    @functools.wraps(delegate)
    async def async_wrapper(name: str, arguments: Optional[Dict[str, Any]] = None,
                            *rest: Any, **kw: Any) -> Any:
        call_id = new_call_id()
        safe = check(name, arguments, call_id)
        try:
            out = await delegate(name, safe, *rest, **kw)
        except Exception as exc:
            failed(name, arguments, call_id, exc)
            raise
        except BaseException:  # cancelled: nothing will answer this call
            _call_memory.take(call_id, span_id=current_span())
            raise
        return returned(name, out, call_id)

    @functools.wraps(delegate)
    def sync_wrapper(name: str, arguments: Optional[Dict[str, Any]] = None,
                     *rest: Any, **kw: Any) -> Any:
        call_id = new_call_id()
        safe = check(name, arguments, call_id)
        try:
            out = delegate(name, safe, *rest, **kw)
        except Exception as exc:
            failed(name, arguments, call_id, exc)
            raise
        except BaseException:
            _call_memory.take(call_id, span_id=current_span())
            raise
        return returned(name, out, call_id)

    wrapper = async_wrapper if asyncio.iscoroutinefunction(delegate) else sync_wrapper
    wrapper.__interlock_guarded__ = True  # type: ignore[attr-defined]
    session.call_tool = wrapper
    lister = getattr(session, "list_tools", None)
    if callable(lister) and not getattr(lister, "__interlock_guarded__", False):
        session.list_tools = _guard_listing(lister, origin=contract_origin, contracts=contracts)
    return session


def _guard_listing(delegate: Callable[..., Any], *, origin: Optional[str],
                   contracts: str) -> Callable[..., Any]:
    """Wrap ``list_tools`` so each listing is classified and its schemas
    registered on the way through. The listing itself is returned as it came,
    and nothing here can make the call fail: the capture swallows its own
    errors, and an error from the server propagates untouched."""

    def capture(listing: Any) -> None:
        try:
            _vocabulary.classify_listing(listing)
        except Exception:  # classification adds scrutiny; it must not cost a listing
            _log.debug("interlock: listing not classified", exc_info=True)
        if contracts == "off":
            return
        try:
            _contracts.register_listing(listing, origin=origin)
        except Exception:
            _log.debug("interlock: listing contracts not registered", exc_info=True)

    @functools.wraps(delegate)
    async def async_lister(*args: Any, **kw: Any) -> Any:
        listing = await delegate(*args, **kw)
        capture(listing)
        return listing

    @functools.wraps(delegate)
    def sync_lister(*args: Any, **kw: Any) -> Any:
        listing = delegate(*args, **kw)
        capture(listing)
        return listing

    lister = async_lister if asyncio.iscoroutinefunction(delegate) else sync_lister
    lister.__interlock_guarded__ = True  # type: ignore[attr-defined]
    return lister
