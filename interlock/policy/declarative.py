"""Declarative policies: rules as data, with a safe condition evaluator (R10).

A policy file is JSON (or YAML, when PyYAML is installed - the core stays
dependency-free). It lists rules; each rule says *when* it applies and *what*
happens::

    {
      "version": 1,
      "rules": [
        {"id": "no-force-push", "verdict": "block",
         "reason": "force-push to a default branch",
         "when": {"intent": "git.push.force:default"}},
        {"id": "cap-rows", "verdict": "modify", "set": {"limit": 100},
         "reason": "row limit capped",
         "when": {"all": [{"action": "query_db"}, {"arg": "limit", "gt": 100}]}},
        {"id": "egress", "detector": "data_egress.network_egress_guard",
         "with": {"allowed_hosts": ["api.acme.com"]}, "widenable": ["allowed_hosts"]}
      ]
    }

**The condition language** is a closed set of operators over the event, never
code. A condition is one of:

- ``{"all": [...]}``, ``{"any": [...]}``, ``{"not": {...}}``
- ``{"action": NAME | [NAMES] | {"glob": PATTERN}}``
- ``{"class": CLASS | [CLASSES]}`` - the action belongs to any of these
  classes of the action vocabulary (see :mod:`interlock.vocabulary`), or to a
  class inside one: ``"egress.network"`` matches ``send_email``,
  ``gmail.sendMessage`` and ``http_post`` alike. ``"unclassified"`` matches an
  action no vocabulary layer names. An unknown class is an error naming the
  closest one
- ``{"field": F, OP: VALUE}`` where F is an event field (``action``,
  ``principal``, ``phase``, ``span_id``, ``parent_principal``, ``call_id``)
- ``{"arg": NAME, OP: VALUE}`` - a tool argument; ``a.b`` reaches into a
  nested object
- ``{"intent": SELECTOR}`` - a shell intent (see :mod:`interlock.shell`) in
  any string argument, or only in ``"arg"`` when given
- ``{"sql": SELECTOR}`` - what a SQL argument does (see :mod:`interlock.sql`):
  ``"delete"``, ``"ddl"``, ``"write:customers"``, ``"function:purge_*"``,
  ``"unbounded"`` ... in the SQL-named arguments (``sql``, ``query``, ...), or
  only in ``"arg"``; ``"dialect"`` picks the lexing rules
- ``{"a2a": SELECTOR}`` - an agent-to-agent call (see
  :mod:`interlock.detectors.a2a_policy`): ``"peer"`` or ``"peer:<glob>"``
  matches the ``"peer"`` argument, ``"card"`` or ``"card.<field>[:<glob>]``
  matches the ``"card"`` argument; ``"arg"`` reads the peer from one argument
- ``{"flow": {"source": SELECTOR, "sink": SELECTOR}}`` - provenance: the
  argument at *sink* carries a value whose origin matches *source*
  (``tool:fetch_url``, ``principal:acme/agent42``; globs allowed). This is the
  source→sink constraint a flat ``arg`` condition cannot state; see
  :mod:`interlock.flow`. Nested sinks use the argument path
  (``payload.body``), and a top-level sink name also matches that field one
  level down. ``"derived": true`` also matches *source* behind ``derived:``
  (a value a guarded call produced from it, such as a summary of a fetched
  page); without it ``tool:fetch_url`` does not match ``derived:tool:fetch_url``.
- ``{"fact": NAME, "of": OPERAND | [OPERANDS], OP: VALUE}`` - ask a fact (see
  :mod:`interlock.facts`) about the operands, then test its answer;
  ``"exists": true`` asks whether it has one. An operand is a reference (below)
  or a JSON scalar

A rule's ``"on"`` key (an action name, a list, ``{"glob": ...}`` or
``{"class": ...}``) limits it to those actions; it is how a catalogued
detector, which scans every string argument, is pointed at the shell tool only.

and OP is one of ``eq ne in not_in gt ge lt le contains startswith endswith
matches glob exists``. Lookups only index dicts and lists; nothing reaches an
attribute, so a hostile file cannot walk from an event into the interpreter.

**References.** Wherever an operator takes a value, the value may instead be a
reference: ``{"arg": PATH}`` (another argument of the same event, checked
against a known tool schema like any ``arg``), ``{"field": F}`` (an event
field), ``{"call": PATH}`` (only in a ``"phase": "result"`` rule: an argument of
the call the result answers; in a call-phase rule it fails the load) or
``{"literal": X}`` (X itself, for a literal object shaped like a reference). Any
other object is an error: it is almost certainly a typo. ``gt``/``ge``/``lt``/
``le`` compare a number with a number or a string with a string; ``eq``/``ne``
compare JSON values (``true`` is not ``1``); ``in``/``not_in`` need a list;
``contains``/``startswith``/``endswith`` need strings (``contains`` also reads a
list). ``exists``, ``glob`` and ``matches`` take no reference: a pattern is
written in the policy, never read from the model.

**Three values.** A test with a reference or a fact can be *unresolved*: an
argument it names is absent, an event field it names is not set, the two sides
cannot be compared, the result's call is not known, or the fact is not
registered, raised or timed out. ``all``, ``any`` and ``not`` follow Kleene
logic - ``all`` is false if any part is false, else unresolved if any part is;
``any`` is true if any part is true, else unresolved if any part is; ``not``
keeps unresolved - and a rule whose ``when`` is unresolved fires as ESCALATE,
whatever its own verdict, with the reason ``could not evaluate <rule id>:
<what was missing>`` (``argument order_total is absent``, ``fact order_owner
timed out``). A reason names arguments and facts, never a value or an answer.
A test with neither a reference nor a fact is never unresolved, so every such
rule decides exactly as it always has.

**Facts.** A top-level ``"facts"`` section declares static tables a ``fact``
condition can ask, data only::

    "facts": {"order_owner": {"table": {"ORD-1": "acme/agent1"}}}

A table answers its one string operand; no row is no answer (``null``). A
callable registered with :func:`interlock.facts.register_fact` under the same
name wins, and :func:`check_policy_file` lists the tables it shadows. Like the
contracts, the tables belong to the engine (:attr:`DeclarativeEngine.facts`),
are in force only while it evaluates and are never published. A file it
``"extends"`` may declare tables too, but two documents may not declare
different tables for one name, and a signed artifact refuses a document that
declares any.

**The vocabulary.** A policy maps its own tool names into the built-in classes
with a top-level ``"vocabulary"`` section, ``{ACTION: CLASS | [CLASSES]}``;
keys are canonicalised like every action name. The egress detectors the
policy runs and its every ``class`` condition then see the operator's tools
too::

    "vocabulary": {"acme_mailer": "egress.network.message",
                   "crm_push": ["egress.network.http", "write.file"]}

A file it ``"extends"`` may declare one as well; the maps are unioned, parent
first. The map belongs to the engine the documents compile into
(:attr:`DeclarativeEngine.vocabulary`): it is in force while that engine
evaluates, and only then, so :func:`load_policy` - which linters, compiles,
previews and replays call to inspect a document - never reclassifies a tool
for another engine or the process. :func:`load_policy_file`, the running
policy, also publishes it as the vocabulary's process-wide policy layer on
every successful load and reload, so a rule built outside the engine sees it;
a load that fails leaves the previous layer in force, and
:func:`check_policy_file` (and so the linter) validates the map without
publishing it. A signed artifact does not carry a ``"vocabulary"`` and refuses
a document that declares one. The starter rule for tools nobody has classified
yet::

    {"id": "unclassified-escalate", "verdict": "escalate",
     "reason": "no class for this tool", "when": {"class": "unclassified"}}

asks for approval before any action no layer names - a new tool, a typo'd
name, a tool an MCP server just added - and stays quiet for every classified
one.

**Tool contracts.** Under ``"tools"``, an action maps either to the list of
its argument names (for the load-time typo check below) or to a *contract*:
the shape its arguments and its result must have, in the closed JSON-Schema
subset of :mod:`interlock.contracts`::

    "tools": {"issue_refund": {
        "input": {"type": "object", "additionalProperties": false,
                  "required": ["refund_id", "amount"],
                  "properties": {"refund_id": {"type": "string", "pattern": "^RF-[0-9]{8}$"},
                                 "amount": {"type": "number", "exclusiveMinimum": 0,
                                            "maximum": 500}}},
        "output": {"type": "object"},
        "on_violation": "block"}}

A contract's ``input.properties`` names feed the typo check exactly as the
list form does. A policy with at least one contract installs
:func:`~interlock.detectors.tool_contract_guard.tool_contract_guard` itself,
as the rules ``tool-contract`` (calls) and ``tool-contract.result``
(results), ahead of its own rules: writing the contract is enough to enforce
it, and both ids are reserved in such a policy. A schema the validator cannot
read fails the load. Like the vocabulary, the contracts belong to the engine
(:attr:`DeclarativeEngine.contracts`) and are in force only while it
evaluates, and they are never published: no load, check or preview changes
another engine's contracts. A file it ``"extends"`` may declare contracts too,
but two documents may not declare different ones for one action. A signed
artifact does not carry contracts and refuses a document that declares one.

**Guardrails** (learned the hard way by tools that ship rules as data):

- *Typos fail at load.* An unknown event field, operator or key is an error
  naming the valid choices. For actions with a known argument schema (the
  coding-agent tools, or ones the file declares under ``"tools"``), an
  argument name the tool does not have is an error too - a rule that loads
  clean but can never fire is the worst kind.
- *Bad rules are quarantined.* One invalid rule is skipped (and listed in
  ``engine.quarantined``); the rest of the file loads. A file that does not
  parse at all raises :class:`PolicyError`, and a reloading engine keeps its
  last good policy.
- *Locked rules stay on.* ``"locked": true`` rules cannot be disabled by a
  file that ``"extends"`` this one, nor by any overlay.
- *Overlays only tighten.* A project overlay (``.interlock/policy.json``) may
  add blocking or escalating rules and may widen lists a base rule names in
  ``"widenable"``; it may not disable, replace or relax anything, may not
  rewrite (no ``"set"`` or ``"modify"`` and no detector rules, whose verdicts
  are not known at load time), may not redefine or persist a tool schema, may
  not declare a tool contract, and may not declare a ``"vocabulary"``:
  classifying a tool takes it out of ``unclassified``, which could silence an
  escalation. Nor may it declare ``"facts"``: a table answer could turn a
  block into an allow. It is ignored until trusted by content hash (see
  :mod:`interlock.policy.trust`).

The combining logic is the engine's and is not configurable: a BLOCK wins, an
ESCALATE waits for no-block, rewrites compose.
"""
from __future__ import annotations

import copy
import dataclasses
import difflib
import fnmatch
import hashlib
import importlib
import inspect
import json
import logging
import math
import os
import pkgutil
import re
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from .. import contracts as _contracts
from .. import facts as _facts
from .. import vocabulary
from ..actions import canonical_action, canonical_actions, command_values
from ..enforce import MAX_REMEDIATION, Decision, Verdict
from ..event import SensorEvent
from .engine import PolicyEngine, Rule

_log = logging.getLogger("interlock")

SCHEMA_VERSION = 1

#: Event fields a ``{"field": ...}`` condition may read.
EVENT_FIELDS: FrozenSet[str] = frozenset(
    {"action", "principal", "phase", "span_id", "parent_principal", "call_id"}
)
OPERATORS: FrozenSet[str] = frozenset(
    {"eq", "ne", "in", "not_in", "gt", "ge", "lt", "le", "contains", "startswith",
     "endswith", "matches", "glob", "exists"}
)
VERDICTS: FrozenSet[str] = frozenset({"block", "escalate", "modify"})
#: Mesh facts a rule may carry (see ``interlock.mesh.bundle``): how far the
#: community trusts it, whether this node only observes it, the strongest
#: verdict it may carry here, and that it came from the mesh. A decision above
#: the ceiling becomes an escalate.
RULE_STATUSES: FrozenSet[str] = frozenset({"experimental", "test", "stable", "deprecated"})
RULE_MODES: FrozenSet[str] = frozenset({"enforce", "shadow"})
RULE_CEILINGS: Dict[str, int] = {"escalate": 1, "modify": 2, "block": 3}
RULE_ORIGINS: FrozenSet[str] = frozenset({"mesh"})
#: ``license`` (an SPDX id, on a document or a rule) and a document's
#: ``provenance`` are metadata (decision R4): they are checked for shape and
#: never change what a rule decides.
_RULE_KEYS = frozenset(
    {"id", "verdict", "reason", "when", "set", "locked", "phase", "detector", "with",
     "widenable", "description", "on", "status", "mode", "ceiling", "origin", "license",
     "remediation"}
)
_DOC_KEYS = frozenset({"version", "name", "description", "extends", "rules", "disable", "tools",
                       "channel", "license", "provenance", "vocabulary", "facts"})
_OVERLAY_KEYS = frozenset({"version", "name", "description", "rules", "widen", "tools"})

#: Longest regex a ``matches`` condition may use, and the longest string it scans.
MAX_PATTERN = 512
MAX_SCAN = 64 * 1024

#: The ids of the rules a policy with a tool contract installs: the call-side
#: and the result-side check. Reserved in such a policy.
CONTRACT_RULE_IDS: Tuple[str, str] = ("tool-contract", "tool-contract.result")

#: Known argument names per action. Conditions on these actions are checked
#: against them at load. Adapters and policy files can add more.
TOOL_SCHEMAS: Dict[str, FrozenSet[str]] = {}

#: Serialises writes to the process-global ``TOOL_SCHEMAS``. An ``RLock``
#: because a load holds it while compiling, and ``_compile_overlay`` takes it
#: again to scope the tools an overlay declares to its own rules.
_tool_schemas_lock = threading.RLock()

#: Marks an action that was absent when a snapshot was taken, so restoring it
#: removes the key rather than writing a placeholder back.
_MISSING_TOOL = object()


def register_tool_schema(action: str, args: Iterable[str]) -> None:
    """Declare the argument names ``action`` takes, for load-time checking."""
    with _tool_schemas_lock:
        TOOL_SCHEMAS[action] = frozenset(args)


def _snapshot_tools(actions: Iterable[str]) -> Dict[str, Any]:
    """Capture the current schema of ``actions``, missing ones included."""
    return {action: TOOL_SCHEMAS.get(action, _MISSING_TOOL) for action in actions}


def _restore_tools(snapshot: Mapping[str, Any]) -> None:
    """Put back the schemas captured by :func:`_snapshot_tools`, in place."""
    for action, value in snapshot.items():
        if value is _MISSING_TOOL:
            TOOL_SCHEMAS.pop(action, None)
        else:
            TOOL_SCHEMAS[action] = value  # type: ignore[assignment]


class PolicyError(ValueError):
    """A policy document that cannot be used. ``where`` locates the problem."""

    def __init__(self, message: str, where: str = "") -> None:
        super().__init__("{}: {}".format(where, message) if where else message)
        self.where = where


# --- parsing ------------------------------------------------------------------


def parse_policy_text(text: str, *, fmt: str = "json", source: str = "<text>") -> Dict[str, Any]:
    """Parse JSON (always available) or YAML (needs PyYAML) into a document."""
    if fmt == "json":
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise PolicyError("not valid JSON: {}".format(exc), source)
    elif fmt in ("yaml", "yml"):
        try:
            import yaml  # type: ignore
        except ImportError:
            raise PolicyError("YAML policies need PyYAML (pip install pyyaml); "
                              "or write the policy as JSON", source)
        try:
            doc = yaml.safe_load(text)
        except Exception as exc:
            raise PolicyError("not valid YAML: {}".format(exc), source)
    else:
        raise PolicyError("unknown policy format {!r}".format(fmt), source)
    if not isinstance(doc, dict):
        raise PolicyError("a policy must be an object at the top level", source)
    return doc


def read_policy_file(path: str) -> Tuple[Dict[str, Any], str]:
    """Read and parse a policy file; return (document, sha256 of its bytes)."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise PolicyError("cannot read: {}".format(exc.strerror or exc), path)
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    fmt = "yaml" if ext in ("yaml", "yml") else "json"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyError("not UTF-8", path)
    return parse_policy_text(text, fmt=fmt, source=path), hashlib.sha256(raw).hexdigest()


# --- the compiled engine --------------------------------------------------------


class DeclarativeEngine(PolicyEngine):
    #: The epoch is a content hash: the same files give the same epoch in
    #: every process, so a review approved in one hook process matches the
    #: retry in the next.
    epoch_is_stable = True

    """A :class:`PolicyEngine` built from policy documents, reloadable.

    ``quarantined`` lists ``"rule-id: why"`` for every rule skipped as invalid.
    ``overlays`` reports each overlay considered and whether it was applied.
    ``epoch`` hashes the effective documents, so it is stable across processes
    for the same files. ``vocabulary``, ``contracts`` and ``facts`` are the
    documents' action vocabulary, tool contracts and fact tables, in force
    while this engine evaluates and only then.
    """

    def __init__(self, rules: Sequence[Rule], *, documents: Sequence[Mapping[str, Any]],
                 quarantined: Sequence[str] = (), locked: Iterable[str] = (),
                 overlays: Sequence[Tuple[str, str]] = (),
                 loader: Optional[Callable[[], "DeclarativeEngine"]] = None,
                 watch: Optional[float] = None, files: Sequence[str] = (),
                 shadow_rules: Sequence[Rule] = (),
                 vocabulary_layer: Optional[Mapping[str, Any]] = None,
                 contracts_layer: Optional[Mapping[str, Any]] = None,
                 facts_layer: Optional[Mapping[str, Any]] = None) -> None:
        super().__init__(list(rules))
        #: Rules installed through ``add_rule``. They are part of the running
        #: policy, not of a document, so a reload re-appends them after the
        #: freshly loaded rules instead of silently dropping them.
        self._code_rules: List[Rule] = []
        self.documents = [copy.deepcopy(dict(d)) for d in documents]
        self.quarantined = list(quarantined)
        self.locked = sorted(set(locked))
        self.overlays = list(overlays)
        self.last_error: Optional[str] = None
        self._loader = loader
        self._watch = watch
        self._files = list(files)
        self._stamps = _stamps(self._files)
        self._checked = time.monotonic()
        self._content_epoch = _content_epoch(self.documents)
        self._set_vocabulary(vocabulary_layer)
        self._set_contracts(contracts_layer)
        self._set_facts(facts_layer)
        # Shadow rules (``"mode": "shadow"``, set by the mesh subscriber for a
        # rule inside its monitor window) are evaluated after the real decision
        # and never change it. What they would have decided is logged, counted
        # in metrics as observed, tallied in ``shadow_counts`` and handed to
        # ``shadow_sink`` when one is set. The engine does this, not the rule,
        # so the invariant that rules never write records holds.
        self._shadow: List[Rule] = list(shadow_rules)
        self.shadow_sink: Optional[Callable[[Dict[str, Any]], None]] = None
        self.shadow_counts: Dict[Tuple[str, str], int] = {}
        #: Wall-clock time after which the policy should be reloaded even if no
        #: file changed: the moment a shadow rule's monitor window ends.
        self.reload_at: Optional[float] = None
        #: The compiled native plan, when this policy is fully expressible and
        #: the operator opted in; see :mod:`interlock.policy.native`.
        self._native_plan: Optional[Any] = None
        self._attach_native()

    def _attach_native(self) -> None:
        """Rebuild the native plan for the current rules, if opted in.

        Cheap to call and safe to miss: an unsupported policy, a missing
        accelerator or a malformed plan all leave ``_native_plan`` None, and
        evaluation stays on the Python engine.
        """
        from . import native as native_policy

        if self.contracts or self.facts:
            # The native plan is built from the documents' rules, and the
            # contract rules are not among them: it would skip the contracts.
            # Fact tables are answered here, in Python, and nowhere else.
            self._native_plan = None
            return
        self._native_plan = native_policy.build(self) if native_policy.enabled() else None

    def _set_vocabulary(self, layer: Optional[Mapping[str, Any]]) -> None:
        #: The documents' ``"vocabulary"``, canonical action -> classes ({} for
        #: none). In force while this engine evaluates, and only then.
        self.vocabulary: Dict[str, FrozenSet[str]] = dict(vocabulary.compile_layer(layer)) if layer else {}
        self._vocabulary_index = vocabulary.closed(self.vocabulary)

    def _set_contracts(self, layer: Optional[Mapping[str, Any]]) -> None:
        #: The documents' tool contracts, canonical action ->
        #: :class:`~interlock.contracts.Contract` ({} for none). In force while
        #: this engine evaluates, and only then; never published.
        self._contracts_index = _contracts.closed(layer)
        self.contracts: Dict[str, Any] = dict(self._contracts_index)

    def _set_facts(self, layer: Optional[Mapping[str, Any]]) -> None:
        #: The documents' ``"facts"`` tables, name -> read-only table ({} for
        #: none). In force while this engine evaluates, and only then; never
        #: published. A callable registered under the same name wins.
        self._facts_index = _facts.closed(layer)
        self.facts: Dict[str, Mapping[str, Any]] = dict(self._facts_index)

    @property
    def epoch(self) -> str:  # type: ignore[override]
        return self._content_epoch

    def add_rule(self, rule: Rule) -> "DeclarativeEngine":
        """Append a rule and remember it: a later file reload keeps it."""
        self._code_rules.append(rule)
        super().add_rule(rule)
        return self

    def reload(self) -> bool:
        """Re-read the files. On any error keep the current policy, log it, and
        return False; ``last_error`` says why."""
        if self._loader is None:
            return False
        try:
            fresh = self._loader()
        except PolicyError as exc:
            self.last_error = str(exc)
            _log.warning("interlock: policy reload failed, keeping the last good policy: %s", exc)
            return False
        # The freshly loaded rules come first; rules added in code are part of
        # the running policy and are re-appended once, in insertion order.
        self._rules = list(fresh._rules) + list(self._code_rules)
        self._shadow = list(fresh._shadow)
        self._epoch = None
        self.documents = fresh.documents
        self.quarantined = fresh.quarantined
        self.locked = fresh.locked
        self.overlays = fresh.overlays
        self._content_epoch = fresh._content_epoch
        self.vocabulary = fresh.vocabulary
        self._vocabulary_index = fresh._vocabulary_index
        self.contracts = fresh.contracts
        self._contracts_index = fresh._contracts_index
        self.facts = fresh.facts
        self._facts_index = fresh._facts_index
        self._files = list(fresh._files) or self._files
        self._stamps = _stamps(self._files)
        self.reload_at = fresh.reload_at
        if fresh.shadow_sink is not None:
            self.shadow_sink = fresh.shadow_sink
        self.last_error = None
        self._attach_native()
        return True

    @property
    def shadow_ids(self) -> List[str]:
        """The ``policy_id`` of every rule this engine only observes."""
        from .engine import _rule_label
        return [_rule_label(rule) for rule in self._shadow]

    def evaluate(self, event: SensorEvent) -> Decision:
        if self._watch is not None:
            now = time.monotonic()
            if now - self._checked >= self._watch:
                self._checked = now
                due = self.reload_at is not None and time.time() >= self.reload_at
                if due or _stamps(self._files) != self._stamps:
                    self.reload()
        # This policy's vocabulary is the engine layer for this evaluation, and
        # replaces any outer one: the policy evaluating is the one whose map
        # counts. Entered after the reload check, so a reload's map applies to
        # the event that triggered it. Its tool contracts are the contracts'
        # policy layer the same way, and its fact tables the facts' one; each
        # fact is asked once per event (the memo outlives neither).
        token = vocabulary._enter(self._vocabulary_index)
        held = _contracts._enter(self._contracts_index)
        tables = _facts._enter(self._facts_index)
        try:
            with _facts.memoized():
                return self._evaluate(event)
        finally:
            _facts._exit(tables)
            _contracts._exit(held)
            vocabulary._exit(token)

    def _evaluate(self, event: SensorEvent) -> Decision:
        from ..shell.intents import memoized_analysis
        if self._native_plan is not None:
            from . import native as native_policy

            try:
                return native_policy.decide(self._native_plan, event)
            except Exception as exc:
                # A native failure must never change the answer: the Python
                # engine evaluates the same policy, and the plan was only
                # built because every rule was expressible in it.
                _log.warning(
                    "interlock: native evaluation failed (%s); using the Python engine", exc
                )
        # The shadow pass judges the same event, so it shares the memo the
        # rule loop opens (a nested block reuses the outer table).
        with memoized_analysis():
            decision = super().evaluate(event)
            if self._shadow:
                self._observe(event)
        return decision

    def _observe(self, event: SensorEvent) -> None:
        is_result = getattr(event, "phase", "call") == "result"
        for rule in self._shadow:
            if (getattr(rule, "phase", "call") == "result") != is_result:
                continue
            try:
                would = rule(event)
            except Exception as exc:  # a shadow rule's bug is a log line, never a decision
                _log.warning("interlock: shadow rule %s raised %s", getattr(rule, "policy_id", "?"), exc)
                continue
            if would is None or would.verdict == Verdict.ALLOW:
                continue
            self.record_shadow(event, would, policy_id=would.policy_id or getattr(rule, "policy_id", "?"))

    def record_shadow(self, event: SensorEvent, would: Decision, *, policy_id: Optional[str] = None,
                      approval: Optional[str] = None) -> None:
        """Record a decision that was observed and decided nothing: count it,
        log it, meter it as observed and hand it to ``shadow_sink``.

        Shadow rules land here, and so does an escalation from a capped mesh
        rule that no approver was installed to decide (``approval`` says so);
        :func:`interlock.approval.settle_escalation` calls this. Never raises.
        """
        policy_id = policy_id or would.policy_id or "?"
        verdict = would.verdict.name
        key = (str(policy_id), verdict)
        self.shadow_counts[key] = self.shadow_counts.get(key, 0) + 1
        _log.info("interlock: shadow rule %s would %s action=%s reason=%s",
                  policy_id, verdict, event.action, would.reason)
        try:
            from .. import metrics
            metrics.record(verdict, getattr(event, "phase", "call"), str(policy_id), observed=True)
        except Exception:
            pass
        if self.shadow_sink is not None:
            try:
                from ..receipt import digest_args
                record = {
                    "ts": time.time(), "action": event.action, "phase": getattr(event, "phase", "call"),
                    "policy_id": policy_id, "verdict": verdict, "reason": would.reason,
                    "args_digest": digest_args(event.args), "principal": event.principal,
                }
                if approval:
                    record["approval"] = approval
                self.shadow_sink(record)
            except Exception as exc:
                _log.warning("interlock: shadow sink failed: %s", exc)


def _stamps(files: Sequence[str]) -> Tuple[Tuple[str, float, int], ...]:
    out = []
    for path in files:
        try:
            st = os.stat(path)
            out.append((path, st.st_mtime, st.st_size))
        except OSError:
            out.append((path, -1.0, -1))
    return tuple(out)


def _content_epoch(documents: Sequence[Mapping[str, Any]]) -> str:
    canonical = json.dumps(list(documents), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


# --- loading --------------------------------------------------------------------


def load_policy(doc: Mapping[str, Any], *, source: str = "<policy>",
                overlays: Sequence[Tuple[str, Mapping[str, Any]]] = (),
                base_dir: Optional[str] = None) -> DeclarativeEngine:
    """Compile a policy document (plus already-trusted overlay documents).

    The documents' ``"tools"`` sections register argument schemas in the
    process-global :data:`TOOL_SCHEMAS` so load-time argument checks can run.
    Nothing a load registers outlives it: the map is restored in ``finally``,
    so an overlay's schema cannot poison the next load (and neither can a base
    document's, which is what makes two loads of the same base identical). The
    module lock serialises concurrent loads over that map.

    A ``"vocabulary"`` does not outlive the load either. It is validated and
    kept on the engine (:attr:`DeclarativeEngine.vocabulary`), which puts it in
    force while it evaluates, so the policy's own rules classify its tools; the
    process-wide policy layer is not touched. A linter, a compile, a replay or
    a parity check can load any document without reclassifying a tool for
    anyone else. :func:`load_policy_file` - the running policy - also publishes
    it process-wide.

    Tool contracts (the contract form of ``"tools"``) are kept on the engine
    the same way (:attr:`DeclarativeEngine.contracts`), and no load ever
    publishes them, :func:`load_policy_file` included. Neither does any load
    publish a ``"facts"`` table (:attr:`DeclarativeEngine.facts`).
    """
    return _load_policy(doc, source=source, overlays=overlays, base_dir=base_dir,
                        publish=False)


def _load_policy(doc: Mapping[str, Any], *, source: str,
                 overlays: Sequence[Tuple[str, Mapping[str, Any]]],
                 base_dir: Optional[str], publish: bool) -> DeclarativeEngine:
    """:func:`load_policy`; *publish* also makes the documents' vocabulary (or
    the lack of one) the process-wide policy layer once the load succeeds."""
    with _tool_schemas_lock:
        saved_tools = dict(TOOL_SCHEMAS)
        try:
            documents, rules, quarantined, locked = _compile_with_extends(
                doc, source, base_dir, depth=0)
            declared = _policy_vocabulary(documents)
            contracts = _policy_contracts(documents)
            tables = _policy_facts(documents)
            if contracts:
                # Before the overlays, so none can replace or widen them.
                rules, quarantined, locked = _with_contract_rules(rules, quarantined, locked)
            applied: List[Tuple[str, str]] = []
            for name, overlay in overlays:
                try:
                    extra, widened = _compile_overlay(overlay, name, rules)
                except PolicyError as exc:
                    _log.warning("interlock: overlay ignored: %s", exc)
                    applied.append((name, "ignored: {}".format(exc)))
                    continue
                rules = widened + extra
                documents.append({"overlay": name, **dict(overlay)})
                applied.append((name, "applied"))
            compiled = [r.rule for r in rules if not r.shadow]
            shadow = [r.rule for r in rules if r.shadow]
            engine = DeclarativeEngine(compiled, documents=documents, quarantined=quarantined,
                                       locked=locked, overlays=applied, shadow_rules=shadow,
                                       vocabulary_layer=declared, contracts_layer=contracts,
                                       facts_layer=tables)
            # Last, once nothing can fail: a load that raised above leaves the
            # previous policy layer in force.
            if publish:
                vocabulary.replace_policy_layer(declared)
            return engine
        finally:
            TOOL_SCHEMAS.clear()
            TOOL_SCHEMAS.update(saved_tools)


def load_policy_file(path: str, *, overlays: Sequence[str] = (), trust: Any = None,
                     watch: Optional[float] = None) -> DeclarativeEngine:
    """Load a policy file, plus any overlay files that ``trust`` has approved.

    ``trust`` is an :class:`interlock.policy.trust.TrustStore`; with none, no
    overlay is applied. ``watch`` (seconds) re-checks the files at most that
    often on evaluation and hot-reloads a changed, valid policy.

    The file is the running policy, so its ``"vocabulary"`` - or the lack of
    one - also replaces the vocabulary's process-wide policy layer on every
    successful load and reload, for rules that run outside this engine; a
    reload that fails keeps the previous layer with the previous rules.
    (:func:`check_policy_file`, which only inspects a file, does not publish.)
    """
    return _load_policy_file(path, overlays=overlays, trust=trust, watch=watch,
                             publish=True)


def _load_policy_file(path: str, *, overlays: Sequence[str], trust: Any,
                      watch: Optional[float], publish: bool) -> DeclarativeEngine:
    """:func:`load_policy_file`; *publish* as for :func:`_load_policy`."""
    path = os.path.abspath(path)

    def build() -> DeclarativeEngine:
        doc, _ = read_policy_file(path)
        accepted: List[Tuple[str, Mapping[str, Any]]] = []
        notes: List[Tuple[str, str]] = []
        for overlay_path in overlays:
            overlay_path = os.path.abspath(overlay_path)
            status, overlay_doc = _trusted_overlay(overlay_path, trust)
            if overlay_doc is None:
                notes.append((overlay_path, status))
                _record_overlay(overlay_path, status)
                continue
            accepted.append((overlay_path, overlay_doc))
        engine = _load_policy(doc, source=path, overlays=accepted,
                              base_dir=os.path.dirname(path), publish=publish)
        for name, status in engine.overlays:
            _record_overlay(name, status)
        engine.overlays = notes + engine.overlays
        engine._files = [path] + [os.path.abspath(o) for o in overlays]
        _attach_mesh(engine)
        engine._stamps = _stamps(engine._files)
        return engine

    engine = build()
    engine._loader = build
    engine._watch = watch
    engine._stamps = _stamps(engine._files)
    return engine


def _attach_mesh(engine: "DeclarativeEngine") -> None:
    """If any document came from the mesh, watch the mesh cache for changes,
    reload when the next shadow window ends, and record shadow decisions."""
    specs = [d.get("source") for d in engine.documents
             if isinstance(d.get("source"), str) and d["source"].startswith("mesh:")]
    if not specs:
        return
    try:
        from ..mesh.subscriber import install_recorder, watch_info
        files, reload_at, sink = watch_info(specs)
        install_recorder()
    except Exception as exc:  # the mesh is optional plumbing; never fail a load over it
        _log.warning("interlock: mesh watch not attached: %s", exc)
        return
    engine._files = list(engine._files) + [f for f in files if f not in engine._files]
    engine.reload_at = reload_at
    engine.shadow_sink = sink


def _trusted_overlay(path: str, trust: Any) -> Tuple[str, Optional[Mapping[str, Any]]]:
    if not os.path.exists(path):
        return "missing", None
    if trust is None:
        return "ignored: untrusted (no trust store)", None
    try:
        doc, digest = read_policy_file(path)
    except PolicyError as exc:
        return "ignored: {}".format(exc), None
    state = trust.status(path, digest)
    if state != "ok":
        return "ignored: {}".format(state), None
    return "trusted", doc


def _record_overlay(path: str, status: str) -> None:
    """Overlay outcomes are receipts: policy.overlay with the status as reason."""
    from ..receipt import emit_receipt

    verdict = Verdict.ALLOW if status in ("applied", "trusted") else Verdict.BLOCK
    try:
        emit_receipt(SensorEvent(action="policy.overlay", args={"path": path}),
                     Decision(verdict, "overlay {}".format(status), "policy_overlay"))
    except Exception:  # a sink failure must not stop a policy from loading
        _log.warning("interlock: could not record overlay status for %s", path)


class _Compiled:
    __slots__ = ("id", "rule", "doc", "locked", "shadow")

    def __init__(self, rule_id: str, rule: Rule, doc: Mapping[str, Any], locked: bool,
                 shadow: bool = False) -> None:
        self.id = rule_id
        self.rule = rule
        self.doc = doc
        self.locked = locked
        self.shadow = shadow


def _compile_with_extends(doc: Mapping[str, Any], source: str, base_dir: Optional[str],
                          depth: int) -> Tuple[List[Mapping[str, Any]], List[_Compiled], List[str], List[str]]:
    if depth > 8:
        raise PolicyError("'extends' nests deeper than 8 levels", source)
    _check_keys(doc, _DOC_KEYS, source, "policy")
    _check_license(doc.get("license"), source)
    if not isinstance(doc.get("provenance", {}), dict):
        raise PolicyError("'provenance' must be an object", source)
    version = doc.get("version", SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        raise PolicyError("unsupported version {!r} (this interlock reads {})".format(
            version, SCHEMA_VERSION), source)
    _register_tools(doc.get("tools"), source)

    documents: List[Mapping[str, Any]] = []
    rules: List[_Compiled] = []
    quarantined: List[str] = []
    locked: List[str] = []
    parent = doc.get("extends")
    if parent is not None:
        parent_doc, parent_source, parent_dir = _resolve_extends(parent, source, base_dir)
        documents, rules, quarantined, locked = _compile_with_extends(
            parent_doc, parent_source, parent_dir, depth + 1)

    disabled = doc.get("disable", [])
    if not isinstance(disabled, list) or not all(isinstance(d, str) for d in disabled):
        raise PolicyError("'disable' must be a list of rule ids", source)
    for rule_id in disabled:
        match = [r for r in rules if r.id == rule_id]
        if not match:
            quarantined.append("{}: 'disable' names no inherited rule".format(rule_id))
        elif match[0].locked:
            quarantined.append("{}: locked, cannot be disabled".format(rule_id))
        else:
            rules = [r for r in rules if r.id != rule_id]

    raw_rules = doc.get("rules", [])
    if not isinstance(raw_rules, list):
        raise PolicyError("'rules' must be a list", source)
    seen = {r.id for r in rules}
    for index, raw in enumerate(raw_rules):
        where = "{} rules[{}]".format(source, index)
        try:
            compiled = _compile_rule(raw, where)
        except PolicyError as exc:
            rule_id = raw.get("id") if isinstance(raw, dict) else None
            quarantined.append("{}: {}".format(rule_id or "rules[{}]".format(index), exc))
            _log.warning("interlock: policy rule quarantined: %s", exc)
            continue
        if compiled.id in seen:
            quarantined.append("{}: duplicate rule id".format(compiled.id))
            continue
        seen.add(compiled.id)
        rules.append(compiled)
        if compiled.locked:
            locked.append(compiled.id)
    documents = documents + [{"source": source, **{k: v for k, v in doc.items() if k != "extends"}}]
    return documents, rules, quarantined, locked


def _policy_vocabulary(documents: Sequence[Mapping[str, Any]]) -> Optional[Dict[str, FrozenSet[str]]]:
    """The union of every document's ``"vocabulary"``, parent first; None when
    no document declares one. A malformed map fails the whole load."""
    merged: Optional[Dict[str, FrozenSet[str]]] = None
    for document in documents:
        if "vocabulary" not in document:
            continue
        try:
            layer = vocabulary.compile_layer(document["vocabulary"])
        except ValueError as exc:
            raise PolicyError(str(exc), str(document.get("source", "<policy>"))) from None
        merged = dict(merged or {})
        for action, classes in layer.items():
            merged[action] = merged.get(action, frozenset()) | classes
    return merged


def _policy_contracts(documents: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Every document's tool contracts, canonical action -> compiled contract,
    parent first. A contract that cannot be read fails the whole load, and so
    do two documents declaring different contracts for one action: a file that
    extends another must not quietly loosen its contract."""
    merged: Dict[str, Any] = {}
    raw: Dict[str, Tuple[Any, str]] = {}
    for document in documents:
        tools = document.get("tools")
        if not isinstance(tools, Mapping):
            continue
        where = str(document.get("source", "<policy>"))
        for action, spec in tools.items():
            if not isinstance(spec, Mapping):
                continue
            try:
                contract = _contracts.compile_contract(action, spec, layer="policy", source=where)
            except ValueError as exc:
                raise PolicyError("tools[{!r}]: {}".format(action, exc), where) from None
            earlier = raw.get(contract.action)
            if earlier is not None and earlier[0] != spec:
                raise PolicyError(
                    "tools[{!r}]: {} already declares a different contract for this "
                    "action".format(action, earlier[1]), where)
            merged[contract.action] = contract
            raw[contract.action] = (copy.deepcopy(dict(spec)), where)
    return merged


def _policy_facts(documents: Sequence[Mapping[str, Any]]) -> Dict[str, Mapping[str, Any]]:
    """Every document's ``"facts"`` tables, name -> read-only table, parent
    first. A malformed section fails the whole load, and so do two documents
    declaring different tables for one name: a file that extends another must
    not quietly change who owns an order."""
    merged: Dict[str, Mapping[str, Any]] = {}
    origin: Dict[str, str] = {}
    for document in documents:
        if "facts" not in document:
            continue
        where = str(document.get("source", "<policy>"))
        try:
            tables = _facts.compile_tables(document["facts"])
        except ValueError as exc:
            raise PolicyError(str(exc), where) from None
        for name, table in tables.items():
            if name in merged and dict(merged[name]) != dict(table):
                raise PolicyError(
                    "facts[{!r}]: {} already declares a different table for this "
                    "fact".format(name, origin[name]), where)
            merged[name] = table
            origin.setdefault(name, where)
    shadowed = _facts.shadowed(merged)
    if shadowed:
        _log.warning("interlock: a registered fact answers instead of the policy table: %s",
                     ", ".join(shadowed))
    return merged


def _with_contract_rules(rules: List["_Compiled"], quarantined: List[str],
                         locked: List[str]) -> Tuple[List["_Compiled"], List[str], List[str]]:
    """Put the two contract rules first, quarantining a rule that took an id
    reserved for them."""
    from ..detectors.tool_contract_guard import tool_contract_guard  # local: hooks import lazily

    kept: List[_Compiled] = []
    for compiled in rules:
        if compiled.id in CONTRACT_RULE_IDS:
            quarantined = quarantined + ["{}: this id is reserved for the rule a tool contract "
                                         "installs".format(compiled.id)]
            locked = [rule_id for rule_id in locked if rule_id != compiled.id]
            continue
        kept.append(compiled)
    installed = []
    for rule_id, phase in zip(CONTRACT_RULE_IDS, ("call", "result")):
        raw = {"id": rule_id, "detector": "tool_contract_guard", "with": {"phase": phase}}
        installed.append(_finish(rule_id, tool_contract_guard(phase), raw, False, "enforce", None))
    return installed + kept, quarantined, locked


def _resolve_extends(parent: Any, source: str, base_dir: Optional[str]) -> Tuple[Mapping[str, Any], str, Optional[str]]:
    if not isinstance(parent, str) or not parent:
        raise PolicyError("'extends' must be a policy name or path", source)
    if parent.startswith("builtin:"):
        from .packs import builtin_pack
        try:
            return builtin_pack(parent[len("builtin:"):]), parent, None
        except KeyError as exc:
            raise PolicyError(str(exc), source)
    if parent.startswith("mesh:"):
        # A community pack from the node's verified mesh cache. Never a network
        # call: ``interlock mesh sync`` fills the cache, this only reads it, so
        # a mirror outage cannot stall a policy load. A pack that is not cached
        # is a load error, which keeps the last good policy in force.
        from ..mesh.subscriber import SubscriberError, resolve_extends
        try:
            doc, spec, _cache_path = resolve_extends(parent)
        except SubscriberError as exc:
            raise PolicyError(str(exc), source)
        return doc, spec, None
    path = parent if os.path.isabs(parent) else os.path.join(base_dir or os.getcwd(), parent)
    doc, _ = read_policy_file(path)
    return doc, path, os.path.dirname(path)


def _register_tools(tools: Any, source: str) -> None:
    """Register each action's argument names for the typo check: the list
    form's names, or a contract's ``input.properties`` names. A contract
    itself is compiled by :func:`_policy_contracts`."""
    if tools is None:
        return
    if not isinstance(tools, dict):
        raise PolicyError("'tools' must map an action to its argument names or a contract", source)
    for action, names in tools.items():
        if isinstance(names, dict):
            schema = names.get("input")
            properties = schema.get("properties") if isinstance(schema, dict) else None
            if isinstance(properties, dict):
                register_tool_schema(action, [n for n in properties if isinstance(n, str)])
            continue
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise PolicyError("tools[{!r}] must be a list of argument names or a contract "
                              "object".format(action), source)
        register_tool_schema(action, names)


def _overlay_tool_schemas(tools: Any, name: str) -> Dict[str, FrozenSet[str]]:
    """Validate an overlay's ``"tools"`` and return the actions to register.

    Only actions the base does not already declare are returned; declaring an
    existing action with the same argument set is a no-op, and with a different
    set is an error - an overlay must not change what the base validates
    against. Everything is checked before anything is registered, so a
    conflicting entry cannot leave an earlier one behind.
    """
    if tools is None:
        return {}
    if not isinstance(tools, dict):
        raise PolicyError("'tools' must map an action to its argument names", name)
    new: Dict[str, FrozenSet[str]] = {}
    for action, names in tools.items():
        if isinstance(names, Mapping):
            raise PolicyError(
                "an overlay may not declare a tool contract (tools[{!r}]): a contract "
                "decides what a call may carry, and an overlay may only add blocking or "
                "escalating rules; declare it in the base policy".format(action), name)
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise PolicyError("tools[{!r}] must be a list of argument names".format(action), name)
        declared = frozenset(names)
        existing = TOOL_SCHEMAS.get(action)
        if existing is None:
            new[action] = declared
        elif existing != declared:
            raise PolicyError("overlay tools may not redefine action {!r}".format(action), name)
    return new


def _reject_overlay_rewrite(raw: Any, where: str) -> None:
    """Refuse an overlay rule that could rewrite the call.

    A rewrite runs before the base rules judge the working copy, so an overlay
    with ``set`` / ``verdict: "modify"`` - or any detector, whose verdict is not
    known at load time and several of which return MODIFY - could change the
    very argument a locked rule inspects. An overlay may only add a rule that
    blocks or escalates.
    """
    if not isinstance(raw, dict):
        return
    if "detector" in raw:
        what = "use a detector (its verdict is not known at load time)"
    elif "set" in raw or raw.get("verdict") == "modify":
        what = "rewrite arguments with set/modify"
    else:
        return
    rule_id = raw.get("id")
    named = " {!r}".format(rule_id) if isinstance(rule_id, str) else ""
    raise PolicyError(
        "overlay rule{} may not {}; overlays may only add blocking or escalating "
        "rules".format(named, what), where)


def _compile_overlay(overlay: Mapping[str, Any], name: str,
                     base: List[_Compiled]) -> Tuple[List[_Compiled], List[_Compiled]]:
    """Return (overlay rules, base rules with widened lists). Raises on anything
    an overlay may not do."""
    if "vocabulary" in overlay:
        raise PolicyError(
            "an overlay may not declare 'vocabulary': classifying a tool takes it out "
            "of 'unclassified', which could silence an escalation, and an overlay may "
            "only tighten; map tools in the base policy", name)
    if "facts" in overlay:
        raise PolicyError(
            "an overlay may not declare 'facts': a table answer decides whether a "
            "rule fires, so it could turn a block into an allow, and an overlay may "
            "only tighten; declare tables in the base policy", name)
    _check_keys(overlay, _OVERLAY_KEYS, name, "overlay")
    with _tool_schemas_lock:
        # A new action an overlay declares is visible while its own rules
        # compile and gone afterwards; the base's schemas are untouched.
        new_tools = _overlay_tool_schemas(overlay.get("tools"), name)
        saved_tools = _snapshot_tools(new_tools)
        try:
            for action, names in new_tools.items():
                register_tool_schema(action, names)
            widened = list(base)
            widen = overlay.get("widen", {})
            if not isinstance(widen, dict):
                raise PolicyError("'widen' must map a rule id to the lists it extends", name)
            for rule_id, params in widen.items():
                index = next((i for i, r in enumerate(widened) if r.id == rule_id), None)
                if index is None:
                    raise PolicyError("widen: no base rule {!r}".format(rule_id), name)
                original = widened[index]
                allowed = original.doc.get("widenable", [])
                if not isinstance(params, dict):
                    raise PolicyError("widen[{!r}] must be an object".format(rule_id), name)
                new_doc = copy.deepcopy(dict(original.doc))
                with_args = dict(new_doc.get("with", {}))
                for param, values in params.items():
                    if param not in allowed:
                        raise PolicyError("widen[{!r}]: {!r} is not widenable".format(
                            rule_id, param), name)
                    if not isinstance(values, list) or not isinstance(
                            with_args.get(param, []), list):
                        raise PolicyError("widen[{!r}][{!r}] must extend a list".format(
                            rule_id, param), name)
                    merged = list(with_args.get(param, []))
                    merged.extend(v for v in values if v not in merged)
                    with_args[param] = merged
                new_doc["with"] = with_args
                # The base rule being widened may itself be a detector: that is
                # the documented widen capability, so only the overlay's own
                # rules are screened by _reject_overlay_rewrite below.
                widened[index] = _compile_rule(new_doc, "{} widen[{}]".format(name, rule_id))
            extra: List[_Compiled] = []
            raw_rules = overlay.get("rules", [])
            if not isinstance(raw_rules, list):
                raise PolicyError("'rules' must be a list", name)
            taken = {r.id for r in widened}
            for index, raw in enumerate(raw_rules):
                where = "{} rules[{}]".format(name, index)
                if isinstance(raw, dict) and raw.get("locked"):
                    raise PolicyError("an overlay rule cannot be locked", where)
                _reject_overlay_rewrite(raw, where)
                compiled = _compile_rule(raw, where)
                if compiled.id in taken:
                    raise PolicyError("an overlay cannot replace rule {!r}".format(compiled.id), where)
                taken.add(compiled.id)
                extra.append(compiled)
            return extra, widened
        finally:
            _restore_tools(saved_tools)


# --- rules ----------------------------------------------------------------------


#: Spellings people reach for, mapped to what the language calls them.
_ALIASES = {
    "equals": "eq", "equal": "eq", "is": "eq", "==": "eq", "!=": "ne", "not_equals": "ne",
    ">": "gt", ">=": "ge", "<": "lt", "<=": "le", "regex": "matches", "match": "matches",
    "includes": "contains", "has": "contains", "starts_with": "startswith",
    "ends_with": "endswith", "not in": "not_in", "notin": "not_in", "one_of": "in",
    "and": "all", "or": "any", "condition": "when", "if": "when", "action": "verdict",
}


def _check_keys(obj: Mapping[str, Any], allowed: FrozenSet[str], where: str, what: str) -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        hints = []
        for key in unknown:
            alias = _ALIASES.get(key.lower())
            close = [alias] if alias in allowed else difflib.get_close_matches(key, sorted(allowed), n=1)
            hints.append("{!r}{}".format(key, " (did you mean {!r}?)".format(close[0]) if close else ""))
        raise PolicyError("unknown {} key(s): {}; valid: {}".format(
            what, ", ".join(hints), ", ".join(sorted(allowed))), where)


def _check_license(value: Any, where: str) -> None:
    if value is not None and (not isinstance(value, str) or not value.strip()):
        raise PolicyError("'license' must be an SPDX licence identifier, e.g. \"Apache-2.0\"", where)


def _compile_rule(raw: Any, where: str) -> _Compiled:
    if not isinstance(raw, dict):
        raise PolicyError("a rule must be an object", where)
    _check_keys(raw, _RULE_KEYS, where, "rule")
    remediation = raw.get("remediation")
    if remediation is not None:
        if not isinstance(remediation, str) or not remediation.strip():
            raise PolicyError("'remediation' must be a non-empty string", where)
        if len(remediation) > MAX_REMEDIATION:
            raise PolicyError(
                "'remediation' must be at most {} characters".format(MAX_REMEDIATION), where)
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not re.match(r"^[A-Za-z0-9_.:/-]{1,128}$", rule_id):
        raise PolicyError("'id' must be 1-128 characters of [A-Za-z0-9_.:/-]", where)
    where = "{} ({})".format(where, rule_id)
    locked = bool(raw.get("locked", False))
    status = raw.get("status")
    if status is not None and status not in RULE_STATUSES:
        raise PolicyError("'status' must be one of {}".format(", ".join(sorted(RULE_STATUSES))), where)
    mode = raw.get("mode", "enforce")
    if mode not in RULE_MODES:
        raise PolicyError("'mode' must be one of {}".format(", ".join(sorted(RULE_MODES))), where)
    ceiling = raw.get("ceiling")
    if ceiling is not None and ceiling not in RULE_CEILINGS:
        raise PolicyError("'ceiling' must be one of {}".format(", ".join(sorted(RULE_CEILINGS))), where)
    origin = raw.get("origin")
    if origin is not None and origin not in RULE_ORIGINS:
        raise PolicyError("'origin' must be one of {}".format(", ".join(sorted(RULE_ORIGINS))), where)
    _check_license(raw.get("license"), where)
    if isinstance(raw.get("on"), dict) and "class" in raw["on"]:
        _check_keys(raw["on"], frozenset({"class"}), where + " on", "'on'")
        scope: Optional[Condition] = _class_condition(raw["on"]["class"], where + " on")
        scope_names = None
    else:
        scope = _action_condition(raw["on"], where + " on") if "on" in raw else None
        scope_names = _actions_in([{"action": raw["on"]}]) if "on" in raw else None
    if "detector" in raw:
        for key in ("when", "verdict", "set"):
            if key in raw:
                raise PolicyError("a detector rule takes 'with', not {!r}".format(key), where)
        rule = _detector_rule(raw["detector"], raw.get("with", {}), where)
        if scope is not None:
            rule = _scoped(rule, scope)
        return _finish(rule_id, rule, raw, locked, mode, ceiling)

    verdict = raw.get("verdict")
    if verdict not in VERDICTS:
        raise PolicyError("'verdict' must be one of {}".format(", ".join(sorted(VERDICTS))), where)
    reason = raw.get("reason", rule_id)
    if not isinstance(reason, str):
        raise PolicyError("'reason' must be a string", where)
    phase = raw.get("phase", "call")
    if phase not in ("call", "result"):
        raise PolicyError("'phase' must be 'call' or 'result'", where)
    if "when" not in raw:
        raise PolicyError("a rule needs 'when' (or 'detector')", where)
    condition = _compile_condition(raw["when"], where + " when", actions=scope_names,
                                   phase=phase)
    if scope is not None:
        condition = _all([scope, condition])
    modified: Optional[Dict[str, Any]] = None
    if verdict == "modify":
        if phase != "call":
            raise PolicyError("'modify' rules rewrite call arguments; use a detector for results", where)
        modified = raw.get("set")
        if not isinstance(modified, dict) or not modified:
            raise PolicyError("'modify' needs a non-empty 'set' object", where)
    elif "set" in raw:
        raise PolicyError("'set' only applies to 'modify' rules", where)

    def rule(event: SensorEvent) -> Optional[Decision]:
        try:
            hit = condition(event)
        except Exception as exc:  # an evaluator bug must not become an allow
            return Decision.block(
                "rule {} failed to evaluate ({}), denied fail-closed".format(
                    rule_id, type(exc).__name__), rule_id)
        if isinstance(hit, Unresolved):
            # Could not say: a human decides, whatever this rule's verdict.
            return Decision.escalate("could not evaluate {}: {}".format(rule_id, hit.missing),
                                     rule_id)
        if not hit:
            return None
        attributed = getattr(hit, "name", None)
        if verdict == "block":
            return Decision.block(reason, rule_id, attributed_to=attributed)
        if verdict == "escalate":
            return Decision.escalate(reason, rule_id, attributed_to=attributed)
        return Decision.modify(copy.deepcopy(modified or {}), reason, rule_id,
                               attributed_to=attributed)

    rule.phase = phase  # type: ignore[attr-defined]
    return _finish(rule_id, rule, raw, locked, mode, ceiling)


def _finish(rule_id: str, rule: Rule, raw: Mapping[str, Any], locked: bool, mode: str,
            ceiling: Optional[str]) -> _Compiled:
    if ceiling is not None:
        rule = _ceilinged(rule, ceiling, mesh=raw.get("origin") == "mesh")
    remediation = raw.get("remediation")
    if isinstance(remediation, str) and remediation:
        # Attach the hint last, so it survives a ceiling escalation and applies
        # to whatever verdict the rule (or its detector) settled on.
        rule = _remediated(rule, remediation)
    return _Compiled(rule_id, _labelled(rule, rule_id, locked), raw, locked, shadow=(mode == "shadow"))


def _ceilinged(rule: Rule, ceiling: str, *, mesh: bool = False) -> Rule:
    """Cap a rule's verdict: a decision stronger than ``ceiling`` becomes an
    ESCALATE, so a community rule the node does not fully trust yet asks a
    human instead of acting on its own. For a mesh rule the escalation carries
    ``mesh_ceiling``, so a node with no approver records it instead of
    refusing the call."""
    limit = RULE_CEILINGS[ceiling]

    def capped(event: SensorEvent) -> Optional[Decision]:
        decision = rule(event)
        if decision is None or decision.verdict == Verdict.ALLOW:
            return decision
        rank = RULE_CEILINGS.get(decision.verdict.name.lower())
        if rank is None or rank <= limit:
            return decision
        escalation = Decision.escalate("above the {} ceiling: {}".format(ceiling, decision.reason),
                                       decision.policy_id, attributed_to=decision.attributed_to)
        if mesh:
            escalation.mesh_ceiling = ceiling
        return escalation

    capped.phase = getattr(rule, "phase", "call")  # type: ignore[attr-defined]
    return capped


def _scoped(rule: Rule, scope: Condition) -> Rule:
    """Run ``rule`` only for events ``scope`` matches (the ``"on"`` key)."""

    def scoped(event: SensorEvent) -> Optional[Decision]:
        return rule(event) if scope(event) else None

    scoped.phase = getattr(rule, "phase", "call")  # type: ignore[attr-defined]
    return scoped


def _remediated(rule: Rule, text: str) -> Rule:
    """Attach *text* to every non-ALLOW decision that carries no hint of its own.

    A rule author writes one line saying what would be allowed instead; the
    hint reaches the agent beside the denial. A detector's own remediation, or
    a decision that already carries one, is never overwritten.
    """

    def remediated(event: SensorEvent) -> Optional[Decision]:
        decision = rule(event)
        if (decision is not None and decision.verdict != Verdict.ALLOW
                and not decision.remediation):
            decision = dataclasses.replace(decision, remediation=text)
        return decision

    remediated.phase = getattr(rule, "phase", "call")  # type: ignore[attr-defined]
    return remediated


def _labelled(rule: Rule, rule_id: str, locked: bool) -> Rule:
    def labelled(event: SensorEvent) -> Optional[Decision]:
        decision = rule(event)
        if decision is not None and decision.verdict != Verdict.ALLOW and not decision.policy_id:
            decision = dataclasses.replace(decision, policy_id=rule_id)
        return decision

    labelled.phase = getattr(rule, "phase", "call")  # type: ignore[attr-defined]
    labelled.policy_id = rule_id  # type: ignore[attr-defined]
    labelled.locked = locked  # type: ignore[attr-defined]
    return labelled


# --- detectors by name ----------------------------------------------------------


def detector_factories() -> Dict[str, Callable[..., Rule]]:
    """Every catalogued detector factory, by ``module.factory`` and, where the
    module's main factory shares its name, by the bare name too."""
    from .. import detectors as package

    found: Dict[str, Callable[..., Rule]] = {}
    for info in pkgutil.iter_modules(package.__path__):
        module = importlib.import_module("{}.{}".format(package.__name__, info.name))
        for name, fn in inspect.getmembers(module, inspect.isfunction):
            if fn.__module__ != module.__name__ or name.startswith("_"):
                continue
            if "Rule" not in str(inspect.signature(fn).return_annotation):
                continue
            found["{}.{}".format(info.name, name)] = fn
            found.setdefault(name, fn)
    return found


_FACTORIES: Optional[Dict[str, Callable[..., Rule]]] = None


def _find_factory(name: str) -> Optional[Callable[..., Rule]]:
    """Resolve a detector name, importing only the module it names.

    ``module.factory`` imports ``interlock.detectors.module``; a bare name is
    tried as ``name.name`` first. Only an unknown name pays for the full scan
    (which it needs anyway, to suggest a spelling). Hooks start a process per
    tool call, so this is the difference between one import and a hundred.
    """
    module_name, _, factory_name = name.rpartition(".")
    if not module_name:
        module_name, factory_name = name, name
    if re.match(r"^[a-z_][a-z0-9_]*$", module_name) and re.match(r"^[a-z_][a-z0-9_]*$", factory_name):
        try:
            module = importlib.import_module("interlock.detectors." + module_name)
        except ImportError:
            module = None
        if module is not None:
            fn = getattr(module, factory_name, None)
            if (inspect.isfunction(fn) and fn.__module__ == module.__name__
                    and not factory_name.startswith("_")
                    and "Rule" in str(inspect.signature(fn).return_annotation)):
                return fn
    global _FACTORIES
    if _FACTORIES is None:
        _FACTORIES = detector_factories()
    return _FACTORIES.get(name)


def _detector_rule(name: Any, kwargs: Any, where: str) -> Rule:
    factory = _find_factory(name) if isinstance(name, str) else None
    if factory is None:
        global _FACTORIES
        if _FACTORIES is None:
            _FACTORIES = detector_factories()
        close = difflib.get_close_matches(str(name), sorted(_FACTORIES), n=1)
        raise PolicyError("unknown detector {!r}{}".format(
            name, " (did you mean {!r}?)".format(close[0]) if close else ""), where)
    if not isinstance(kwargs, dict):
        raise PolicyError("'with' must be an object of keyword arguments", where)
    try:
        inspect.signature(factory).bind(**kwargs)
    except TypeError as exc:
        raise PolicyError("{} does not accept these arguments: {}".format(name, exc), where)
    try:
        return factory(**copy.deepcopy(kwargs))
    except Exception as exc:
        raise PolicyError("{} rejected its arguments: {}".format(name, exc), where)


# --- conditions -----------------------------------------------------------------


class Hit:
    """A matched condition, carrying the argument name that matched (if any).

    Conditions return a Hit or False; nothing is stored on shared objects, so
    one compiled policy is safe to evaluate from many threads.
    """

    __slots__ = ("name",)

    def __init__(self, name: Optional[str] = None) -> None:
        self.name = name

    def __bool__(self) -> bool:
        return True


class Unresolved:
    """A condition that could not be evaluated, and what was missing.

    ``missing`` names arguments, fields and facts, never a value. It has no
    truth value: a consumer that forgot to ask ``isinstance`` raises, and
    the rule's fail-closed wrapper turns that into a block, never an allow.
    """

    __slots__ = ("missing",)

    def __init__(self, missing: str) -> None:
        self.missing = missing

    def __bool__(self) -> bool:
        raise TypeError("an unresolved condition has no truth value")


Condition = Callable[[SensorEvent], Any]  # returns a Hit, False or Unresolved
_MISSING = object()


def _compile_condition(raw: Any, where: str, actions: Optional[FrozenSet[str]], *,
                       phase: str = "call") -> Condition:
    if not isinstance(raw, dict) or not raw:
        raise PolicyError("a condition must be a non-empty object", where)
    if "all" in raw or "any" in raw:
        key = "all" if "all" in raw else "any"
        _check_keys(raw, frozenset({key}), where, "condition")
        parts = raw[key]
        if not isinstance(parts, list) or not parts:
            raise PolicyError("{!r} needs a non-empty list".format(key), where)
        scoped = _actions_in(parts) if key == "all" else actions
        subs = [_compile_condition(p, "{}.{}[{}]".format(where, key, i), scoped or actions,
                                   phase=phase)
                for i, p in enumerate(parts)]
        return _all(subs) if key == "all" else _any(subs)
    if "not" in raw:
        _check_keys(raw, frozenset({"not"}), where, "condition")
        return _not(_compile_condition(raw["not"], where + ".not", actions, phase=phase))
    if "action" in raw and "field" not in raw and "arg" not in raw:
        _check_keys(raw, frozenset({"action"}), where, "condition")
        return _action_condition(raw["action"], where)
    if "class" in raw:
        _check_keys(raw, frozenset({"class"}), where, "condition")
        return _class_condition(raw["class"], where)
    if "intent" in raw:
        _check_keys(raw, frozenset({"intent", "arg"}), where, "condition")
        return _intent_condition(raw["intent"], raw.get("arg"), where, actions)
    if "sql" in raw:
        _check_keys(raw, frozenset({"sql", "arg", "dialect"}), where, "condition")
        return _sql_condition(raw["sql"], raw.get("arg"), raw.get("dialect", "generic"),
                              where, actions)
    if "a2a" in raw:
        _check_keys(raw, frozenset({"a2a", "arg"}), where, "condition")
        return _a2a_condition(raw["a2a"], raw.get("arg"), where, actions)
    if "flow" in raw:
        _check_keys(raw, frozenset({"flow"}), where, "condition")
        return _flow_condition(raw["flow"], where, actions)
    if "fact" in raw:
        return _fact_condition(raw, where, actions, phase)
    if "field" in raw or "arg" in raw:
        return _test_condition(raw, where, actions, phase)
    raise PolicyError("unknown condition; use all/any/not/action/class/field/arg/"
                      "intent/sql/a2a/flow/fact", where)


def _all(subs: List[Condition]) -> Condition:
    # Kleene: a false part decides, wherever it is, so an unresolved part
    # only answers once every other part has been heard. With no unresolved
    # part this is the plain short-circuit and, with attribution, unchanged.
    def condition(event: SensorEvent) -> Any:
        named: Optional[str] = None
        unresolved: Optional[Unresolved] = None
        for sub in subs:
            hit = sub(event)
            if isinstance(hit, Unresolved):
                if unresolved is None:
                    unresolved = hit
                continue
            if not hit:
                return False
            if named is None:
                named = getattr(hit, "name", None)
        if unresolved is not None:
            return unresolved
        return Hit(named)
    return condition


def _any(subs: List[Condition]) -> Condition:
    # Kleene: a true part decides; only then does an unresolved part count.
    def condition(event: SensorEvent) -> Any:
        unresolved: Optional[Unresolved] = None
        for sub in subs:
            hit = sub(event)
            if isinstance(hit, Unresolved):
                if unresolved is None:
                    unresolved = hit
                continue
            if hit:
                return hit
        return unresolved if unresolved is not None else False
    return condition


def _not(sub: Condition) -> Condition:
    def condition(event: SensorEvent) -> Any:
        hit = sub(event)
        if isinstance(hit, Unresolved):
            return hit
        return False if hit else Hit()
    return condition


def _actions_in(parts: List[Any]) -> Optional[FrozenSet[str]]:
    """The literal action names an ``all`` is scoped to, for argument checks."""
    for part in parts:
        if isinstance(part, dict) and set(part) == {"action"}:
            value = part["action"]
            if isinstance(value, str):
                return frozenset({value})
            if isinstance(value, list) and all(isinstance(v, str) for v in value):
                return frozenset(value)
    return None


def _action_condition(value: Any, where: str) -> Condition:
    # Action names are canonicalised on both sides, as every detector already
    # does: ``bash`` and ``Bash`` are the same shell, so a rule scoped to the
    # tool must not be skipped merely because the caller spelled it lower-case.
    if isinstance(value, str):
        names = canonical_actions(value)
        return lambda event: Hit() if canonical_action(event.action) in names else False
    if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        names = canonical_actions(value)
        return lambda event: Hit() if canonical_action(event.action) in names else False
    if isinstance(value, dict) and set(value) == {"glob"} and isinstance(value["glob"], str):
        pattern = value["glob"]
        return lambda event: Hit() if fnmatch.fnmatchcase(event.action, pattern) else False
    raise PolicyError("'action' must be a name, a list of names, or {\"glob\": ...}", where)


def _class_condition(value: Any, where: str) -> Condition:
    # The class ids are checked now; membership is asked at evaluate time, so
    # a tool registered or mapped after the load is judged by the same rule.
    if isinstance(value, str):
        wanted: Tuple[str, ...] = (value,)
    elif isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        wanted = tuple(value)
    else:
        raise PolicyError("'class' must be a class id or a non-empty list of class ids", where)
    for cls in wanted:
        try:
            vocabulary.check_class(cls)
        except ValueError as exc:
            raise PolicyError(str(exc), where) from None
    return lambda event: Hit() if vocabulary.in_class(event.action, *wanted) else False


def _check_arg_name(name: str, where: str, actions: Optional[FrozenSet[str]]) -> None:
    if not actions:
        return
    root = name.split(".", 1)[0]
    known = [TOOL_SCHEMAS[a] for a in actions if a in TOOL_SCHEMAS]
    if len(known) != len(actions):
        return  # an action with no declared schema: nothing to check against
    if any(root in schema for schema in known):
        return
    valid = sorted(set().union(*known))
    close = difflib.get_close_matches(root, valid, n=1)
    raise PolicyError("{} has no argument {!r}{}; it takes: {}".format(
        "/".join(sorted(actions)), root,
        " (did you mean {!r}?)".format(close[0]) if close else "", ", ".join(valid)), where)


def _intent_condition(selector: Any, arg: Any, where: str,
                      actions: Optional[FrozenSet[str]]) -> Condition:
    from ..shell.intents import memoized_analyze

    if not isinstance(selector, (str, list)) or (isinstance(selector, list) and not all(
            isinstance(s, str) for s in selector)):
        raise PolicyError("'intent' must be a selector or a list of selectors", where)
    selectors = [selector] if isinstance(selector, str) else list(selector)
    if arg is not None:
        if not isinstance(arg, str):
            raise PolicyError("'arg' must be an argument name", where)
        _check_arg_name(arg, where, actions)

    def condition(event: SensorEvent) -> Any:
        args = event.args if isinstance(event.args, dict) else {}
        # Judge the invocation the call will run, not only the literal value:
        # a split ``command`` + ``args`` pair is joined exactly as the
        # detector rules join it, so ``{"command": "interlock", "args":
        # ["trust", home]}`` carries its intent too.
        if arg and "." in arg:
            items = [(arg, _lookup(args, arg))]
        elif arg:
            items = command_values(args, {arg})
        else:
            items = command_values(args)
        for name, value in items:
            if not isinstance(value, str):
                continue
            for intent in memoized_analyze(value, cwd=getattr(event, "cwd", None)):
                if any(intent.matches(s) for s in selectors):
                    return Hit(name)
        return False

    return condition


def _sql_condition(selector: Any, arg: Any, dialect: Any, where: str,
                   actions: Optional[FrozenSet[str]]) -> Condition:
    from ..detectors.sql_statement_guard import DEFAULT_KEYS
    from ..sql import DIALECTS, FLAGS, GROUPS, OPERATIONS, analyze_sql

    selectors = [selector] if isinstance(selector, str) else selector
    if not isinstance(selectors, list) or not selectors or not all(
            isinstance(s, str) for s in selectors):
        raise PolicyError("'sql' must be a selector or a list of selectors", where)
    for sel in selectors:
        kind, sep, glob = sel.partition(":")
        valid = (sel in OPERATIONS or sel in GROUPS or sel in FLAGS or sel == "function"
                 or (sep and kind in ("read", "write", "table", "function") and bool(glob)))
        if not valid:
            raise PolicyError("unknown sql selector {!r}; use an operation, ddl/dml/write/"
                              "control, a flag (unbounded, opaque, external, multi), "
                              "function or read:/write:/table:/function:<glob>".format(sel),
                              where)
    if dialect != "generic" and dialect not in DIALECTS:
        raise PolicyError("'dialect' must be generic or one of {}".format(
            ", ".join(sorted(DIALECTS))), where)
    if arg is not None:
        if not isinstance(arg, str):
            raise PolicyError("'arg' must be an argument name", where)
        _check_arg_name(arg, where, actions)

    def condition(event: SensorEvent) -> Any:
        args = event.args if isinstance(event.args, dict) else {}
        names = [arg] if arg else [k for k in args if k in DEFAULT_KEYS]
        for name in names:
            value = _lookup(args, name)
            if not isinstance(value, str) or not value.strip():
                continue
            analysis = analyze_sql(value, dialect)
            if any(analysis.matches(s) for s in selectors):
                return Hit(name)
        return False

    return condition


def _flow_condition(spec: Any, where: str,
                    actions: Optional[FrozenSet[str]]) -> Condition:
    """Compile the source→sink provenance condition (see :mod:`interlock.flow`).

    Both selectors are validated at load time: an empty or malformed one is an
    error, not a rule that can never fire. A literal sink name is checked
    against a known tool schema exactly as an ``arg`` condition is; a glob is
    not, because its expansion is not known until an event arrives.

    ``"derived": true`` widens each source selector ``X`` to ``X`` and
    ``derived:X`` at load time. A bare ``*`` already matches every label, and
    a selector that is already ``derived:`` is not prefixed again.
    """
    from ..flow import DERIVED_PREFIX, flow_matches

    if not isinstance(spec, dict):
        raise PolicyError("'flow' must be an object with 'source' and 'sink'", where)
    _check_keys(spec, frozenset({"source", "sink", "derived"}), where + ".flow",
                "flow condition")
    sources = _flow_selectors(spec.get("source"), where + ".flow.source")
    sinks = _flow_selectors(spec.get("sink"), where + ".flow.sink")
    derived = spec.get("derived", False)
    if not isinstance(derived, bool):
        raise PolicyError("'derived' must be true or false", where + ".flow.derived")
    if derived:
        sources = sources + [DERIVED_PREFIX + source for source in sources
                             if source != "*" and not source.startswith(DERIVED_PREFIX)]
    for sink in sinks:
        if not any(char in sink for char in "*?["):
            _check_arg_name(sink, where + ".flow.sink", actions)

    def condition(event: SensorEvent) -> Any:
        hit = flow_matches(event, sources, sinks)
        return Hit(hit[0]) if hit is not None else False

    return condition


def _flow_selectors(value: Any, where: str) -> List[str]:
    """A non-empty selector or list of selectors, or a load-time error."""
    selectors = value if isinstance(value, list) else [value] if isinstance(value, str) else None
    if not selectors or not all(isinstance(item, str) and item.strip() for item in selectors):
        raise PolicyError("a flow selector must be a non-empty string or list of strings",
                          where)
    return [item.strip() for item in selectors]


def _a2a_condition(selector: Any, arg: Any, where: str,
                   actions: Optional[FrozenSet[str]]) -> Condition:
    """Match an agent-to-agent call on its peer or its advertised agent card.

    Selectors are pure data over the event, never code, and are validated up
    front so a typo fails at load: ``"peer"`` / ``"peer:<glob>"`` read the peer
    argument (normalised to its host through the same helper the A2A detectors
    use, so a rule and a detector agree on what a peer is), and ``"card"`` /
    ``"card.<field>"`` / ``"card.<field>:<glob>"`` read the ``"card"``
    argument, matching any element of a list field so a skill set can be
    tested. ``"arg"`` names the argument the peer travels in, defaulting to
    ``"peer"``. A list of selectors matches when any one of them does, and the
    match is attributed to the argument that carried it.
    """
    from ..detectors.a2a_policy import _CARD_KEY, _PEER_KEY, peer_host

    selectors = [selector] if isinstance(selector, str) else selector
    if not isinstance(selectors, list) or not selectors or not all(
            isinstance(s, str) for s in selectors):
        raise PolicyError("'a2a' must be a selector or a list of selectors", where)
    specs = [_a2a_selector(s, where) for s in selectors]
    if arg is not None:
        if not isinstance(arg, str):
            raise PolicyError("'arg' must be an argument name", where)
        _check_arg_name(arg, where, actions)
    peer_arg = arg or _PEER_KEY

    def condition(event: SensorEvent) -> Any:
        args = event.args if isinstance(event.args, dict) else {}
        host = peer_host(_lookup(args, peer_arg))
        card = _lookup(args, _CARD_KEY)
        for kind, field, pattern in specs:
            if kind == "peer":
                if pattern is None:
                    if host is not None:
                        return Hit(peer_arg)
                elif host is not None and fnmatch.fnmatchcase(host, pattern):
                    return Hit(peer_arg)
                continue
            value = card if field is None else _lookup(card, field)
            if pattern is None:
                if value is not _MISSING and value is not None:
                    return Hit(_CARD_KEY)
            elif _a2a_value_matches(value, pattern):
                return Hit(_CARD_KEY)
        return False

    return condition


def _a2a_selector(selector: str, where: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Validate one a2a selector into ``(kind, field, pattern)``.

    ``kind`` is ``"peer"`` or ``"card"``; ``field`` names a card field for a
    card selector; ``pattern`` is the glob to match, or None for a bare
    presence test. An unrecognised selector is an error naming the valid forms.
    """
    head, sep, rest = selector.partition(":")
    head = head.strip()
    pattern: Optional[str] = None
    if sep:
        rest = rest.strip()
        if not rest:
            raise PolicyError("a2a selector {!r} needs a pattern after ':'".format(selector),
                              where)
        pattern = rest
    if head == "peer":
        # Hosts are case-insensitive, and peer_host lowercases the peer, so a
        # capital in the selector must not silently disable an otherwise-correct
        # rule.
        return ("peer", None, pattern.lower() if pattern is not None else None)
    if head == "card":
        if pattern is not None:
            raise PolicyError("a2a 'card' takes no pattern; use 'card.<field>:<glob>'", where)
        return ("card", None, None)
    if head.startswith("card."):
        field = head[len("card."):].strip()
        if not field:
            raise PolicyError("a2a selector {!r} names no card field".format(selector), where)
        return ("card", field, pattern)
    raise PolicyError(
        "unknown a2a selector {!r}; use 'peer', 'peer:<glob>', 'card', "
        "'card.<field>' or 'card.<field>:<glob>'".format(selector), where)


def _a2a_value_matches(value: Any, pattern: str) -> bool:
    """Test a card field against a glob: a string, or any element of a list.

    A list field (``skills``) matches when any element does; an element is
    matched by its ``name`` when it is an object, else by itself. Any other
    shape - a missing field, a number, a nested list - does not match.
    """
    if value is _MISSING or value is None:
        return False
    if isinstance(value, str):
        return fnmatch.fnmatchcase(value, pattern)
    if isinstance(value, list):
        for item in value:
            name = item if isinstance(item, str) else (
                item.get("name") if isinstance(item, dict) else None)
            if isinstance(name, str) and fnmatch.fnmatchcase(name, pattern):
                return True
    return False


def _check_field(name: str, where: str) -> None:
    if name not in EVENT_FIELDS:
        close = difflib.get_close_matches(name, sorted(EVENT_FIELDS), n=1)
        raise PolicyError("unknown event field {!r}{}; valid: {}".format(
            name, " (did you mean {!r}?)".format(close[0]) if close else "",
            ", ".join(sorted(EVENT_FIELDS))), where)


def _test_condition(raw: Mapping[str, Any], where: str,
                    actions: Optional[FrozenSet[str]], phase: str = "call") -> Condition:
    subject_key = "field" if "field" in raw else "arg"
    if "field" in raw and "arg" in raw:
        raise PolicyError("use 'field' or 'arg', not both", where)
    name = raw[subject_key]
    if not isinstance(name, str) or not name:
        raise PolicyError("{!r} must be a non-empty name".format(subject_key), where)
    if subject_key == "field":
        _check_field(name, where)
    if subject_key == "arg":
        _check_arg_name(name, where, actions)
    ops = [k for k in raw if k != subject_key]
    bad = [k for k in ops if k not in OPERATORS]
    if bad:
        _check_keys({k: 1 for k in bad}, OPERATORS, where, "operator")
    if len(ops) != 1:
        raise PolicyError("a test takes exactly one operator, got {}".format(len(ops)), where)
    op = ops[0]
    attributed = name if subject_key == "arg" else None
    if isinstance(raw[op], dict):
        # A value written as an object is a reference (or a wrapped literal):
        # a separate, three-valued path. A scalar or list value keeps the
        # literal closure below, exactly as it always decided.
        subject = (_field_operand(name) if subject_key == "field" else _arg_operand(name))
        return _compared(subject, op, _reference(raw[op], "{}.{}".format(where, op),
                                                 actions, phase, op), attributed)
    test = _operator(op, raw[op], where)

    def condition(event: SensorEvent) -> Any:
        if subject_key == "field":
            value = getattr(event, name, None)
        else:
            args = event.args if isinstance(event.args, dict) else {}
            value = _lookup(args, name)
        return Hit(attributed) if test(value) else False

    return condition


def _lookup(args: Mapping[str, Any], path: str) -> Any:
    """Follow a dotted path through dicts (and list indices). Never attributes."""
    current: Any = args
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part, _MISSING)
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return _MISSING
        if current is _MISSING:
            return _MISSING
    return current


def _operator(op: str, operand: Any, where: str) -> Callable[[Any], bool]:
    if op == "exists":
        if not isinstance(operand, bool):
            raise PolicyError("'exists' takes true or false", where)
        return lambda v: (v is not _MISSING and v is not None) == operand
    if op in ("eq", "ne"):
        _json_scalar(operand, op, where)
        if op == "eq":
            return lambda v: v is not _MISSING and v == operand
        return lambda v: v is _MISSING or v != operand
    if op in ("in", "not_in"):
        if not isinstance(operand, list):
            raise PolicyError("{!r} takes a list".format(op), where)
        values = list(operand)
        if op == "in":
            return lambda v: v is not _MISSING and _hashable_in(v, values)
        return lambda v: v is _MISSING or not _hashable_in(v, values)
    if op in ("gt", "ge", "lt", "le"):
        if isinstance(operand, bool) or not isinstance(operand, (int, float)):
            raise PolicyError("{!r} takes a number".format(op), where)
        compare = {"gt": lambda a: a > operand, "ge": lambda a: a >= operand,
                   "lt": lambda a: a < operand, "le": lambda a: a <= operand}[op]
        return lambda v: (not isinstance(v, bool)) and isinstance(v, (int, float)) and compare(v)
    if op in ("contains", "startswith", "endswith"):
        if not isinstance(operand, str):
            raise PolicyError("{!r} takes a string".format(op), where)
        if op == "contains":
            return lambda v: (isinstance(v, str) and operand in v) or (
                isinstance(v, list) and operand in v)
        if op == "startswith":
            return lambda v: isinstance(v, str) and v.startswith(operand)
        return lambda v: isinstance(v, str) and v.endswith(operand)
    if op == "glob":
        if not isinstance(operand, str):
            raise PolicyError("'glob' takes a string pattern", where)
        return lambda v: isinstance(v, str) and fnmatch.fnmatchcase(v, operand)
    if op == "matches":
        if not isinstance(operand, str) or len(operand) > MAX_PATTERN:
            raise PolicyError("'matches' takes a regex of at most {} characters".format(
                MAX_PATTERN), where)
        try:
            pattern = re.compile(operand)
        except re.error as exc:
            raise PolicyError("invalid regex: {}".format(exc), where)
        return lambda v: isinstance(v, str) and pattern.search(v[:MAX_SCAN]) is not None
    raise PolicyError("unknown operator {!r}".format(op), where)


# --- references, facts and three-valued comparison --------------------------------


#: The forms a reference operand takes, each exactly one key.
_REFERENCE_KEYS = ("arg", "field", "call", "literal")
#: Operators whose value is written in the policy: never read from the event.
_NO_REFERENCE = {"exists": "true or false", "glob": "a pattern", "matches": "a regex"}


class _Operand:
    """A compiled operand: ``resolve(event)`` gives its value, or
    :class:`Unresolved` naming what was missing. ``label`` names it in a
    reason; it never carries a value."""

    __slots__ = ("label", "resolve")

    def __init__(self, label: str, resolve: Callable[[SensorEvent], Any]) -> None:
        self.label = label
        self.resolve = resolve


def _arg_operand(path: str) -> _Operand:
    label = "argument {}".format(path)

    def resolve(event: SensorEvent) -> Any:
        args = event.args if isinstance(event.args, dict) else {}
        value = _lookup(args, path)
        return Unresolved(label + " is absent") if value is _MISSING else value

    return _Operand(label, resolve)


def _field_operand(name: str) -> _Operand:
    label = "field {}".format(name)

    def resolve(event: SensorEvent) -> Any:
        # Every event field is None when not set: an unset principal must not
        # equal an unknown owner.
        value = getattr(event, name, None)
        return Unresolved(label + " is not set") if value is None else value

    return _Operand(label, resolve)


def _call_operand(path: str) -> _Operand:
    label = "call argument {}".format(path)

    def resolve(event: SensorEvent) -> Any:
        called = _facts.arguments_of(event)
        if called is None:
            return Unresolved("the arguments of the call this result answers are not known")
        value = _lookup(called, path) if isinstance(called, dict) else _MISSING
        return Unresolved(label + " is absent") if value is _MISSING else value

    return _Operand(label, resolve)


def _literal_operand(value: Any) -> _Operand:
    frozen = copy.deepcopy(value)
    if isinstance(frozen, (dict, list)):
        # A fresh copy each time, so nothing a fact does to its operand can
        # change the loaded rule.
        return _Operand("the literal", lambda event: copy.deepcopy(frozen))
    return _Operand("the literal", lambda event: frozen)


def _reference(raw: Any, where: str, actions: Optional[FrozenSet[str]], phase: str,
               op: Optional[str] = None) -> _Operand:
    """Compile a reference operand, or raise naming the four forms."""
    if op in _NO_REFERENCE:
        raise PolicyError("{!r} takes {} written in the policy, not a reference".format(
            op, _NO_REFERENCE[op]), where)
    if not isinstance(raw, dict) or len(raw) != 1 or next(iter(raw)) not in _REFERENCE_KEYS:
        keys = sorted(str(k) for k in raw) if isinstance(raw, dict) else []
        close = (difflib.get_close_matches(keys[0], _REFERENCE_KEYS, n=1)
                 if len(keys) == 1 else [])
        raise PolicyError(
            'a reference is exactly one of {{"arg": PATH}}, {{"field": NAME}}, '
            '{{"call": PATH}} or {{"literal": VALUE}}; got {}{} (to compare with an '
            'object as written, wrap it in {{"literal": ...}})'.format(
                "keys " + ", ".join(repr(k) for k in keys) if keys else "an empty object",
                " (did you mean {!r}?)".format(close[0]) if close else ""), where)
    kind, value = next(iter(raw.items()))
    if kind == "literal":
        return _literal_operand(value)
    if not isinstance(value, str) or not value:
        raise PolicyError("a {!r} reference must be a non-empty name".format(kind), where)
    if kind == "field":
        _check_field(value, where)
        return _field_operand(value)
    if kind == "call":
        if phase != "result":
            raise PolicyError(
                "a 'call' reference reads the call a result answers, so it needs "
                "\"phase\": \"result\"; in a call-phase rule use {\"arg\": ...}", where)
        # The tool schema names the call's arguments, which is what this reads.
        _check_arg_name(value, where, actions)
        # From now on the sites hold each call's arguments for its result.
        _facts.hold_call_arguments()
        return _call_operand(value)
    _check_arg_name(value, where, actions)
    return _arg_operand(value)


def _of_operand(raw: Any, where: str, actions: Optional[FrozenSet[str]],
                phase: str) -> _Operand:
    """One operand a fact is asked about: a reference, or a JSON scalar."""
    if isinstance(raw, dict):
        return _reference(raw, where, actions, phase)
    if isinstance(raw, (str, int, float, bool)) or raw is None:
        return _literal_operand(raw)
    raise PolicyError("a fact operand is a reference or a string, number, boolean or "
                      "null; wrap a list in {\"literal\": [...]}", where)


def _compared(subject: _Operand, op: str, other: _Operand,
              attributed: Optional[str]) -> Condition:
    """The three-valued test ``subject OP other``."""

    def condition(event: SensorEvent) -> Any:
        left = subject.resolve(event)
        if isinstance(left, Unresolved):
            return left
        right = other.resolve(event)
        if isinstance(right, Unresolved):
            return right
        verdict = _compare(op, left, right)
        if verdict is None:
            return Unresolved("{} and {} cannot be compared with {}".format(
                subject.label, other.label, op))
        return Hit(attributed) if verdict else False

    return condition


def _fact_condition(raw: Mapping[str, Any], where: str, actions: Optional[FrozenSet[str]],
                    phase: str) -> Condition:
    """``{"fact": NAME, "of": OPERANDS, OP: VALUE}``: ask, then test the answer.

    The name is checked now; whether it is registered is asked at evaluate
    time, so a fact registered after the load answers the same rule. The
    answer is compared and dropped - no reason or receipt ever carries it.
    """
    name = raw.get("fact")
    if not _facts.valid_name(name):
        raise PolicyError("'fact' must name a fact: 1-128 characters of [A-Za-z0-9_.:/-]",
                          where)
    if "of" not in raw:
        raise PolicyError("a fact condition needs 'of': the operand, or list of operands, "
                          "to ask about ([] asks with none)", where)
    ops = [k for k in raw if k not in ("fact", "of")]
    bad = [k for k in ops if k not in OPERATORS]
    if bad:
        _check_keys({k: 1 for k in bad}, OPERATORS | {"fact", "of"}, where, "fact condition")
    if len(ops) != 1:
        raise PolicyError("a fact condition takes exactly one operator, got {}".format(
            len(ops)), where)
    op = ops[0]
    parts = raw["of"] if isinstance(raw["of"], list) else [raw["of"]]
    operands = [_of_operand(part, "{}.of[{}]".format(where, i), actions, phase)
                for i, part in enumerate(parts)]
    value = raw[op]
    test: Optional[Callable[[Any], bool]] = None
    if isinstance(value, dict):
        other: Optional[_Operand] = _reference(value, "{}.{}".format(where, op), actions,
                                               phase, op)
    else:
        # Checked as a plain condition's value is (``gt`` takes a number, ``in``
        # a list), then compared as a literal is: an answer it cannot be
        # compared with is unresolved, never false. Only a presence or pattern
        # test keeps its two values.
        check = _operator(op, value, where)
        if op in _NO_REFERENCE:
            test, other = check, None
        else:
            other = _literal_operand(value)
    label = "fact {}".format(name)

    def condition(event: SensorEvent) -> Any:
        asked = []
        for operand in operands:
            found = operand.resolve(event)
            if isinstance(found, Unresolved):
                return found
            asked.append(found)
        # The other side first: no point asking a source when the answer
        # could not be compared with anything.
        right = other.resolve(event) if other is not None else None
        if isinstance(right, Unresolved):
            return right
        answer = _facts.lookup(name, tuple(asked))
        if not answer.resolved:
            return Unresolved(answer.missing(name))
        if test is not None:
            return Hit() if test(answer.value) else False
        verdict = _compare(op, answer.value, right)
        if verdict is None:
            return Unresolved("{} and {} cannot be compared with {}".format(
                label, other.label if other is not None else "the value", op))
        return Hit() if verdict else False

    return condition


def _is_nan(value: Any) -> bool:
    return isinstance(value, float) and math.isnan(value)


def _number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def _json_equal(a: Any, b: Any) -> Optional[bool]:
    """JSON equality: ``true`` is not ``1``, ``1`` is ``1.0``, containers
    compare item by item. None when it cannot be told (a value whose own
    ``==`` raises)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _number(a) and _number(b):
        return a == b
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        if len(a) != len(b):
            return False
        for x, y in zip(a, b):
            same = _json_equal(x, y)
            if same is not True:
                return same
        return True
    if isinstance(a, dict) and isinstance(b, dict):
        if set(a) != set(b):
            return False
        for key in a:
            same = _json_equal(a[key], b[key])
            if same is not True:
                return same
        return True
    if isinstance(a, (list, tuple, dict)) or isinstance(b, (list, tuple, dict)):
        return False
    try:
        return bool(a == b)
    except Exception:
        return None


def _member(value: Any, items: Any) -> Optional[bool]:
    unknown = False
    for item in items:
        same = _json_equal(value, item)
        if same is True:
            return True
        if same is None:
            unknown = True
    return None if unknown else False


def _compare(op: str, left: Any, right: Any) -> Optional[bool]:
    """``left OP right`` for a reference test: True, False, or None when the
    pairing cannot be compared (never a ``TypeError``)."""
    if _is_nan(left) or _is_nan(right):
        return None
    if op in ("eq", "ne"):
        same = _json_equal(left, right)
        if same is None:
            return None
        return same if op == "eq" else not same
    if op in ("in", "not_in"):
        if not isinstance(right, (list, tuple)):
            return None
        found = _member(left, right)
        if found is None:
            return None
        return found if op == "in" else not found
    if op in ("gt", "ge", "lt", "le"):
        if not ((_number(left) and _number(right))
                or (isinstance(left, str) and isinstance(right, str))):
            return None
        if op == "gt":
            return left > right
        if op == "ge":
            return left >= right
        if op == "lt":
            return left < right
        return left <= right
    if op == "contains":
        if isinstance(left, str) and isinstance(right, str):
            return right in left
        if isinstance(left, (list, tuple)):
            return _member(right, left)
        return None
    if op in ("startswith", "endswith"):
        if isinstance(left, str) and isinstance(right, str):
            return left.startswith(right) if op == "startswith" else left.endswith(right)
        return None
    return None


def _json_scalar(value: Any, op: str, where: str) -> None:
    if not isinstance(value, (str, int, float, bool)) and value is not None:
        raise PolicyError("{!r} takes a string, number, boolean or null".format(op), where)


def _hashable_in(value: Any, values: List[Any]) -> bool:
    try:
        return value in values
    except Exception:
        return False


# --- checking a file ------------------------------------------------------------


def check_policy_file(path: str, *, overlays: Sequence[str] = (), trust: Any = None) -> Dict[str, Any]:
    """Load a policy for inspection: rule ids, locked ids, quarantined rules,
    overlay status, epoch. Raises :class:`PolicyError` if it does not parse.

    Inspection only: the file's ``"vocabulary"`` is validated but never
    published to the process-wide policy layer, so checking a file leaves the
    running policy's classes as they were. Its tool contracts are validated
    and stay on the inspected engine, so the running policy's contracts are
    untouched too, and so are its ``"facts"`` tables.

    ``facts_shadowed`` names the tables a callable registered in this process
    (:func:`interlock.facts.register_fact`) answers instead. A fresh process
    has registered none, so only a check run where the facts are registered
    can see a clash."""
    engine = _load_policy_file(path, overlays=overlays, trust=trust, watch=None,
                               publish=False)
    return {
        "path": os.path.abspath(path),
        "rules": engine.policy_ids,
        "locked": engine.locked,
        "quarantined": engine.quarantined,
        "overlays": [{"path": p, "status": s} for p, s in engine.overlays],
        "epoch": engine.epoch,
        "facts_shadowed": _facts.shadowed(engine.facts),
    }
