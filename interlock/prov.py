"""Export a receipt log as W3C PROV, as one JSON-LD document.

A receipt log already records provenance. Each receipt is an activity (a decided
tool call) that used something (a digest of the arguments or of the result).
Agents took part in it: the principal that asked, the enforcer that decided
under a policy, the approver or grant that allowed it, and the delegation
chain behind that grant. The hash chain links it to the receipt before it.
Auditors and compliance pipelines speak that in the W3C PROV vocabulary
(PROV-O, PROV-DM). :func:`to_prov` writes the log in it, so a run loads into
any PROV-aware graph tool without a parser of ours.

It is an export only. The receipt format, the sinks and the chain are
untouched, and nothing here imports outside the standard library.

Design note - digests, never values. The receipt holds a digest of the
arguments, not the arguments (see :mod:`interlock.receipt`). The entity a
decision used is therefore ``urn:interlock:digest:<args_digest>``, and that id
is all it carries. ``reason`` and ``remediation`` are copied as the receipt
holds them, the same as every other reader of the log does.

Design note - stable ids. Every id is a URN built from the receipt itself, so
two exports of one log name the same nodes. An activity is named by its
receipt's MAC. An unsigned receipt is named by the SHA-256 of its canonical body
instead, the bytes a MAC would cover. Each data-derived segment is
percent-encoded down to RFC 3986's unreserved characters, so a principal like
``acme/agent 42`` still gives a valid IRI. A ``prev`` that points outside the
exported window is still written as a reference by id. JSON-LD needs no node
behind an id.

Design note - determinism. Nodes are written in log order: each receipt's
activity, then any agent, entity or plan it introduces for the first time. The
``prov:Bundle`` describing the export comes last. A shared node is written once
and merged into in place, and nothing here iterates a set. Two exports of
one log therefore serialize byte-identically under ``sort_keys``.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import quote

from .receipt import GENESIS, Receipt, signing_payload

PROV = "http://www.w3.org/ns/prov#"
XSD = "http://www.w3.org/2001/XMLSchema#"
#: The namespace of the ``interlock:`` terms (properties, entity types, roles).
NAMESPACE = "https://interlock.sourceshift.ai/ns/prov#"

#: Properties whose values are node ids, not strings.
_REFERENCES = (
    "prov:used", "prov:wasAssociatedWith", "prov:agent", "prov:hadRole",
    "prov:hadPlan", "prov:actedOnBehalfOf", "prov:wasInformedBy",
)
_TIMES = ("prov:startedAtTime", "prov:endedAtTime")

#: Receipt field -> activity property, each written only when the receipt set it.
_PROPERTIES = (
    ("action", "interlock:action"),
    ("phase", "interlock:phase"),
    ("verdict", "interlock:verdict"),
    ("reason", "interlock:reason"),
    ("policy_id", "interlock:policyId"),
    ("observed", "interlock:observed"),
    ("outcome", "interlock:outcome"),
    ("span_id", "interlock:span"),
    ("call_id", "interlock:callId"),
    ("masked", "interlock:masked"),
    ("remediation", "interlock:remediation"),
)

#: The entity type a phase's digest gets. Any other phase's digest is a plain
#: ``prov:Entity``.
_ENTITY_TYPES = {"call": "interlock:ToolArguments", "result": "interlock:ToolResult"}

#: The decider of a receipt that names no ``enforcer``. Only outcome receipts
#: carry one. A call or result decision was the policy engine's, and ``policy``
#: is the name an outcome receipt gives that engine too.
_POLICY_ENFORCER = "policy"

#: The bundle id of an export with no receipts in it.
_EMPTY_EXPORT = "urn:interlock:export:empty"


def _segment(value: Any) -> str:
    """``value`` as one id segment: everything but RFC 3986 unreserved escaped."""
    return quote(str(value), safe="")


def _urn(kind: str, value: Any) -> str:
    return "urn:interlock:{}:{}".format(kind, _segment(value))


def _receipt_key(receipt: Receipt) -> str:
    """The id segment naming a receipt: its MAC, else a digest of its body."""
    if receipt.mac:
        return _segment(receipt.mac)
    return "sha256:" + hashlib.sha256(signing_payload(receipt)).hexdigest()


def _instant(ts: Any, offset_us: int = 0) -> Optional[str]:
    """Unix seconds plus microseconds as a UTC ``xsd:dateTime``, or None if not a time."""
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return None
    try:
        moment = datetime.fromtimestamp(ts, timezone.utc) + timedelta(microseconds=offset_us)
    except (OverflowError, OSError, ValueError):
        return None
    return moment.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _context(masked: bool) -> Dict[str, Any]:
    context: Dict[str, Any] = {"prov": PROV, "xsd": XSD, "interlock": NAMESPACE}
    for term in _TIMES:
        context[term] = {"@type": "xsd:dateTime"}
    for term in _REFERENCES:
        context[term] = {"@type": "@id"}
    # A {entity: count} map, not a node: JSON-LD 1.1 keeps it as an rdf:JSON
    # literal instead of reading its keys as properties. Declared only when a
    # receipt carries one, so a log without masking stays JSON-LD 1.0 readable.
    if masked:
        context["interlock:masked"] = {"@type": "@json"}
    return context


def _add(node: Dict[str, Any], term: str, value: Any) -> None:
    """Append ``value`` to the list under ``term`` unless it is there already."""
    values = node.setdefault(term, [])
    if value not in values:
        values.append(value)


class _Graph:
    """The ``@graph`` list. A shared node is written once, at first sight."""

    def __init__(self) -> None:
        self.nodes: List[Dict[str, Any]] = []
        self._shared: Dict[str, Dict[str, Any]] = {}

    def shared(self, node_id: str, node_type: Any) -> Dict[str, Any]:
        node = self._shared.get(node_id)
        if node is None:
            node = {"@id": node_id, "@type": node_type}
            self._shared[node_id] = node
            self.nodes.append(node)
        return node


def _activity(graph: _Graph, receipt: Receipt, activity_id: str,
              calls: Dict[str, str]) -> None:
    activity: Dict[str, Any] = {"@id": activity_id, "@type": "prov:Activity"}
    graph.nodes.append(activity)
    for field, term in _PROPERTIES:
        value = getattr(receipt, field, None)
        if value:
            activity[term] = value
    started = _instant(receipt.ts)
    if started is not None:
        activity["prov:startedAtTime"] = started
        elapsed = receipt.elapsed_us
        if isinstance(elapsed, int) and not isinstance(elapsed, bool):
            ended = _instant(receipt.ts, elapsed)
            if ended is not None:
                activity["prov:endedAtTime"] = ended

    if receipt.args_digest:
        entity = graph.shared(_urn("digest", receipt.args_digest), ["prov:Entity"])
        kind = _ENTITY_TYPES.get(receipt.phase)
        if kind is not None:
            _add(entity, "@type", kind)
        activity["prov:used"] = [entity["@id"]]

    associations: List[Dict[str, Any]] = []

    def associate(agent_id: str, role: str, plan_id: Optional[str] = None) -> None:
        association = {"@type": "prov:Association", "prov:agent": agent_id,
                       "prov:hadRole": role}
        if plan_id is not None:
            association["prov:hadPlan"] = plan_id
        associations.append(association)

    if receipt.principal:
        principal = graph.shared(_urn("principal", receipt.principal), "prov:SoftwareAgent")
        associate(principal["@id"], "interlock:requester")

    plan = receipt.policy_artifact or receipt.policy_epoch
    if receipt.enforcer or plan:
        enforcer = graph.shared(_urn("enforcer", receipt.enforcer or _POLICY_ENFORCER),
                                "prov:SoftwareAgent")
        plan_id = graph.shared(_urn("policy", plan), "prov:Plan")["@id"] if plan else None
        associate(enforcer["@id"], "interlock:decider", plan_id)

    delegate: Optional[Dict[str, Any]] = None
    if receipt.approval:
        delegate = graph.shared(_urn("approval", receipt.approval), "prov:Agent")
        associate(delegate["@id"], "interlock:approver")
    if receipt.authority:
        # Oldest first: the last link authorised the approval, and each link
        # was authorised by the one before it.
        links = [link.strip() for link in str(receipt.authority).split("<") if link.strip()]
        for link in reversed(links):
            grant = graph.shared(_urn("approval", link), "prov:Agent")
            if delegate is not None and delegate is not grant:
                _add(delegate, "prov:actedOnBehalfOf", grant["@id"])
            delegate = grant

    if associations:
        activity["prov:wasAssociatedWith"] = [a["prov:agent"] for a in associations]
        activity["prov:qualifiedAssociation"] = associations

    if receipt.prev and receipt.prev != GENESIS:
        _add(activity, "prov:wasInformedBy", _urn("receipt", receipt.prev))
    call_key = None if receipt.call_id is None else str(receipt.call_id)
    if call_key is not None:
        if receipt.phase == "result" and call_key in calls:
            _add(activity, "prov:wasInformedBy", calls[call_key])
        elif receipt.phase == "call":
            calls[call_key] = activity_id


def to_prov(receipts: Iterable[Receipt], *, verified: Optional[bool] = None) -> Dict[str, Any]:
    """The receipts as one W3C PROV JSON-LD document (a JSON-ready ``dict``).

    ``receipts`` in log order, as :func:`interlock.report.read_receipts`
    returns them. Each becomes one ``prov:Activity``, followed by the agents,
    entities and plans it introduces. A ``prov:Bundle`` describing the export
    comes last. ``verified`` is the chain check's result. ``True`` or ``False``
    lands in ``interlock:chainVerified``; ``None``, meaning not checked, omits
    it. This function never verifies anything itself.
    """
    receipts = list(receipts)
    graph = _Graph()
    calls: Dict[str, str] = {}
    key = ""
    for receipt in receipts:
        key = _receipt_key(receipt)
        _activity(graph, receipt, "urn:interlock:receipt:" + key, calls)

    bundle: Dict[str, Any] = {"@type": "prov:Bundle", "interlock:receiptCount": len(receipts)}
    if receipts:
        bundle["@id"] = "urn:interlock:export:" + key
        if receipts[-1].mac:
            bundle["interlock:head"] = receipts[-1].mac
    else:
        bundle["@id"] = _EMPTY_EXPORT
    if verified is not None:
        bundle["interlock:chainVerified"] = bool(verified)
    graph.nodes.append(bundle)
    masked = any(getattr(receipt, "masked", None) for receipt in receipts)
    return {"@context": _context(masked), "@graph": graph.nodes}
