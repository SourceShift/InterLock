"""Boundary provenance: which tool a value came from, and where it may go (R9).

A flat rule sees an argument and judges it. It cannot ask the question that
matters most for an agent, because the answer is not in the argument: *where
did this value come from?* A URL typed by a user and a URL copied out of a
fetched web page are the same string to an argument matcher, and only one of
them should reach ``send_email``.

This module adds the missing edge. Values that enter through a guarded tool
result are recorded with an origin label (``tool:fetch_url``) and the boundary
remembers them for the rest of their span. When a later call carries one of
those values, the boundary puts the label on the event's per-argument
:attr:`~interlock.event.SensorEvent.origins` map, and a declarative flow rule
can constrain source → sink::

    {"flow": {"source": "tool:fetch_url", "sink": "to"}}

**What this is, and is not.** Provenance is tracked at the *boundary*, by
matching the text a tool returned against the text a later call sends. It is
not a language-level taint system: a value rewritten by a string operation
(``value[::-1]``, a paraphrase, a re-encoded blob) loses its origin, and the
guard honestly cannot see that transformation. That limit is the design, not an
oversight - claiming deeper tracking would be false assurance. The useful
property it does give is the one an attacker is most likely to violate: moving
a fetched document, a database row, or a secret into an outbound field
verbatim.

One rewrite the boundary *can* see is a guarded call: it knows what went in
and what came out. When a guarded call's arguments carry origin labels, the
result it delivers is also labelled ``derived:<label>`` for each of them, so a
summary of a fetched page carries ``derived:tool:fetch_url`` although it shares
no text with the page. Derivation is transitive and never nested: a label that
is already ``derived:`` passes through unchanged, so a value three guarded hops
from ``fetch_url`` is still ``derived:tool:fetch_url``. It is call-granular and
over-approximate - any labelled argument labels the whole result - and it does
not see a rewrite the model makes in its own output between two calls.

Origins are labels:

- ``tool:<canonical action>`` - a tool result entered here;
- ``principal:<id>`` - the value was produced under that principal (so a
  delegation edge is visible even when tool names are reused);
- ``derived:<label>`` - a guarded call produced the value from an argument that
  carried ``<label>`` (``derived:tool:fetch_url``, ``derived:taint:injection``).

A selector matches a derived label only when it says so: ``tool:fetch_url``
does not match ``derived:tool:fetch_url``, and ``taint:*`` does not match
``derived:taint:injection``. A bare ``*`` matches every label, derived ones
included.

The tracker is bounded (a fixed number of fragments, a maximum fragment size,
and a maximum amount of text inspected per call). A hostile tool can flood it to
evict an older fragment; provenance is defence in depth, not the only control,
and the bound is what keeps a long-lived agent process from growing without
limit. The labels a call's result will inherit are held for at most
:data:`MAX_PENDING_CALLS` calls, oldest dropped first, and released when the
result is recorded; a result whose call was never remembered (no ``call_id``,
or evicted) inherits nothing rather than a guess.
"""
from __future__ import annotations

import fnmatch
import itertools
import re
import threading
from collections import OrderedDict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .actions import canonical_action
from .event import SensorEvent
from .flow_ledger import DEFAULT_MAX_ROWS as MAX_TAINT_DIGESTS
from .flow_ledger import digest_of

#: Label prefix for a value that entered through a tool result.
TOOL_PREFIX = "tool:"
#: Label prefix for the principal a value was produced under.
PRINCIPAL_PREFIX = "principal:"
#: Label prefix for a value a guarded call produced from a labelled argument.
DERIVED_PREFIX = "derived:"
#: The namespace of :data:`~interlock.taint.TAINT_INJECTION`; a derived label in
#: it is listed first, so a label cap never drops it ahead of a tool name.
_TAINT_PREFIX = "taint:"

#: Fragments kept by a tracker, newest last. Old fragments are evicted first.
MAX_FRAGMENTS = 512
#: Guarded calls whose argument labels are held until their result is recorded,
#: newest last. A call that never delivers one (blocked, failed) is evicted
#: oldest first.
MAX_PENDING_CALLS = 512
#: A fragment shorter than this is not distinctive enough to track: it would
#: match ordinary prose and turn provenance into a false-positive generator.
MIN_FRAGMENT_CHARS = 16
#: The longest fragment retained; longer runs are split.
MAX_FRAGMENT_CHARS = 512
#: The most result text one record() call inspects, so a huge tool result cannot
#: stall the boundary.
MAX_RECORD_CHARS = 64 * 1024
#: The most argument text one origins_for() call inspects.
MAX_SCAN_CHARS = 64 * 1024
#: How deep the argument walk descends, and how many strings it visits.
MAX_DEPTH = 6
MAX_STRINGS = 256
#: Origins reported for one argument. A value copied from many sources is
#: already suspicious; the extra labels add no decision value.
MAX_ORIGINS_PER_ARG = 8


def origin_for_tool(action: Any) -> str:
    """The origin label for a value returned by *action*.

    Action names are canonicalised the same way detectors compare them, so
    ``fetch.URL`` and ``fetch_url`` produce one label rather than two.
    A non-string action yields ``tool:`` (the label is still a valid, if
    uninformative, source).
    """
    return TOOL_PREFIX + canonical_action(action)


def origin_for_principal(principal: Any) -> Optional[str]:
    """The origin label for a value produced under *principal*, or None."""
    if not isinstance(principal, str) or not principal.strip():
        return None
    return PRINCIPAL_PREFIX + principal.strip()


def derived_labels(labels: Iterable[Any]) -> List[str]:
    """The labels a result inherits from the labels its call's arguments carried.

    Each label becomes ``derived:<label>`` once; a label that is already
    derived passes through unchanged, so a chain of rewrites never nests the
    prefix. Duplicates collapse. Taint-derived labels come first, then the
    labels that were already derived (the chain's ancestors), then the ones
    this hop prefixed: each hop adds labels of its own, and this order keeps
    the chain's root at a fixed place, so the caps on a recorded label set and
    on one argument's origins trim the newest hops, never the root, however
    many rewrites sit in between. Non-string and empty labels are dropped; the
    walk and the result are bounded like every other label list.
    """
    if isinstance(labels, str):
        labels = (labels,)
    inherited: Dict[str, None] = {}
    fresh: Dict[str, None] = {}
    for label in itertools.islice(labels, MAX_STRINGS * MAX_ORIGINS_PER_ARG):
        if not isinstance(label, str) or not label.strip():
            continue
        label = label.strip()
        if label.startswith(DERIVED_PREFIX):
            inherited[label] = None
        else:
            fresh[DERIVED_PREFIX + label] = None
    found = list(inherited) + [label for label in fresh if label not in inherited]
    taint = DERIVED_PREFIX + _TAINT_PREFIX
    ordered = [label for label in found if label.startswith(taint)] + [
        label for label in found if not label.startswith(taint)]
    return ordered[:MAX_ORIGINS_PER_ARG * 4]


def _interleaved(groups: Sequence[Sequence[str]]) -> List[str]:
    """One label list from each argument's ``derived:`` labels, fairly.

    Taint-derived labels come first. The rest are taken round-robin, one from
    each argument in turn, each argument's own list already root-first. A call
    that merges a fetched value with an unrelated value whose rewrite history is
    deep therefore keeps the fetched value's root near the front: walking the
    arguments one after another would let the deep history fill every slot the
    per-argument cap leaves, and push the root out.
    """
    taint = DERIVED_PREFIX + _TAINT_PREFIX
    seen: Dict[str, None] = {}
    for group in groups:
        for label in group:
            if label.startswith(taint):
                seen.setdefault(label, None)
    rest = [[label for label in group if not label.startswith(taint)] for group in groups]
    depth = max((len(group) for group in rest), default=0)
    for index in range(depth):
        for group in rest:
            if index < len(group):
                seen.setdefault(group[index], None)
    return list(seen)[:MAX_ORIGINS_PER_ARG * 4]


def _as_origin_tuple(value: Any) -> Tuple[str, ...]:
    """Normalise one origin entry to a tuple of non-empty strings.

    Any iterable is accepted (a generator included), bounded so a hostile or
    broken caller cannot make a boundary walk an unbounded sequence.
    """
    if isinstance(value, str):
        value = (value,)
    try:
        items = iter(value)  # type: ignore[arg-type]
    except TypeError:
        return ()
    seen: List[str] = []
    for item in items:
        if len(seen) >= MAX_ORIGINS_PER_ARG * 4:
            break
        if isinstance(item, str) and item.strip():
            label = item.strip()
            if label not in seen:
                seen.append(label)
    return tuple(seen)


def normalise_origins(origins: Optional[Mapping[str, Any]]) -> Dict[str, Tuple[str, ...]]:
    """Copy a per-argument origin map into immutable tuples.

    Accepts a label (``"tool:fetch_url"``), an iterable of labels, or None for
    an argument. Invalid shapes are dropped rather than raising: a boundary
    must not fail open because provenance was malformed, and its absence simply
    leaves a flow rule with nothing to match.
    """
    if not isinstance(origins, Mapping):
        return {}
    cleaned: Dict[str, Tuple[str, ...]] = {}
    for key, value in origins.items():
        if not isinstance(key, str) or not key:
            continue
        labels = _as_origin_tuple(value)
        if labels:
            cleaned[key] = labels
    return cleaned


def _strings(value: Any, path: str, *, depth: int = 0) -> Iterable[Tuple[str, str]]:
    """Yield ``(argument path, string)`` pairs under *value*, bounded.

    A top-level string keeps its argument name. A nested string gets a dotted
    path (``payload.body``), so a sink can name the field it means. Keys are
    never yielded: they are not payload data.
    """
    if depth > MAX_DEPTH:
        return
    if isinstance(value, str):
        yield path, value
        return
    if isinstance(value, Mapping):
        for key, item in itertools.islice(value.items(), MAX_STRINGS):
            if isinstance(key, str):
                yield from _strings(item, "{}.{}".format(path, key) if path else key,
                                    depth=depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(itertools.islice(value, MAX_STRINGS)):
            yield from _strings(item, "{}[{}]".format(path, index), depth=depth + 1)


#: An alphanumeric run inside a line: a key, an identifier, a URL segment.
_TOKEN = re.compile(r"[0-9A-Za-z]{2,}")


def _fragments(text: str) -> Iterable[str]:
    """The distinctive fragments of *text* worth remembering.

    A short value is remembered whole. Text is also split on lines and long
    alphanumeric tokens, because a model copies a line, an identifier or a key
    into a larger template - the surrounding prose is the attacker's, not the
    tool's, so requiring the *whole* line to survive would miss the common
    case. A token is only recorded when it is at least as long as the minimum
    fragment size; ordinary words fall below it and would otherwise turn every
    result into a source of false positives. Whitespace is stripped so
    indentation cannot hide a match.
    """
    text = text[:MAX_RECORD_CHARS]
    if len(text) <= MAX_FRAGMENT_CHARS:
        stripped = text.strip()
        if len(stripped) >= MIN_FRAGMENT_CHARS:
            yield stripped
    for line in text.splitlines():
        line = line.strip()
        if len(line) < MIN_FRAGMENT_CHARS:
            continue
        for start in range(0, len(line), MAX_FRAGMENT_CHARS):
            piece = line[start:start + MAX_FRAGMENT_CHARS].strip()
            if len(piece) >= MIN_FRAGMENT_CHARS:
                yield piece
        for token in _TOKEN.findall(line):
            if len(token) >= MIN_FRAGMENT_CHARS:
                yield token


def _taint_label() -> str:
    """The taint label, imported lazily: :mod:`interlock.taint` imports this module."""
    from .taint import TAINT_INJECTION
    return TAINT_INJECTION


def _scope_key(span_id: Any) -> str:
    """The ledger's scope for a span: the id, or ``""`` for an ad-hoc call.

    An id that itself starts with ``derived:`` is escaped with a leading NUL, so
    it can never name the scope :func:`_derived_scope` gives another span."""
    if not isinstance(span_id, str) or not span_id:
        return ""
    return "\x00" + span_id if span_id.startswith(DERIVED_PREFIX) else span_id


def _derived_scope(span_id: Any) -> str:
    """The ledger's scope for a span's *derived* taint.

    The file stores digests with no label, so a summary of a poisoned page is
    kept apart from the page: read back from this scope it is
    ``derived:taint:injection``, and ``taint:*`` keeps its meaning across
    processes as it does within one.
    """
    return DERIVED_PREFIX + _scope_key(span_id)


class FlowTracker:
    """A bounded, thread-safe memory of values and where they entered.

    One tracker is enough for a process: the boundary records result text under
    the span it belongs to, and a later call in that span is matched against
    it. A span id keeps two concurrent agent runs from tainting each other;
    events with no span (an ad-hoc call) share the ``None`` bucket, which is
    the only sensible scope for a caller that did not identify its run.

    A hook host starts a new process for every tool call, so this memory is
    gone by the next one. Pass ``taint=`` (a
    :func:`~interlock.flow_ledger.durable` keeper) and the label that cannot be
    recomputed - :data:`~interlock.taint.TAINT_INJECTION` - is also written as
    fragment digests and consulted by the next process, for a fragment copied
    verbatim. The other labels are recomputed from the call itself and need no
    memory. A derived taint label (``derived:taint:injection``) is kept the same
    way, in a scope of its own, so it reads back as itself.

    ``derive`` (on by default) labels a guarded call's delivered result
    ``derived:<label>`` for each label its arguments carried: the boundary
    calls :meth:`remember_call` once the call is permitted and
    :meth:`take_call` when its result arrives. ``derive=False`` turns that
    off, and a result then carries only the labels of its own tool.
    """

    def __init__(
        self,
        *,
        max_fragments: int = MAX_FRAGMENTS,
        min_fragment_chars: int = MIN_FRAGMENT_CHARS,
        max_record_chars: int = MAX_RECORD_CHARS,
        taint: Optional[Any] = None,
        derive: bool = True,
    ) -> None:
        # ``taint`` is a LazyFile over :class:`~interlock.flow_ledger.TaintLedger`,
        # or None to keep even the taint label in this process only.
        self._taint = taint
        self._derive = bool(derive)
        self._lock = threading.RLock()
        # (span, fragment) -> origins, in insertion order for eviction. A dict
        # keeps insertion order on every supported Python, but OrderedDict also
        # gives move_to_end() when a fragment is seen again.
        self._fragments: "OrderedDict[Tuple[Optional[str], str], Tuple[str, ...]]" = OrderedDict()
        # (scope, call_id) -> the derived labels that call's result inherits,
        # oldest first, so a call that never delivers a result is evicted.
        self._calls: "OrderedDict[Tuple[str, str], Tuple[str, ...]]" = OrderedDict()
        self._max_fragments = max(1, int(max_fragments))
        self._min_chars = max(1, int(min_fragment_chars))
        self._max_record_chars = max(1, int(max_record_chars))

    def reset(self) -> None:
        """Forget every recorded fragment and pending call. Intended for tests
        and session edges."""
        with self._lock:
            self._fragments.clear()
            self._calls.clear()

    def derived_from(self, origins: Optional[Mapping[str, Any]]) -> List[str]:
        """The ``derived:`` labels a result inherits from a call's origin map.

        *origins* is a per-argument map such as
        :attr:`~interlock.event.SensorEvent.origins`; every argument's labels
        count, because the call may have read any of them. Empty when
        derivation is off or no argument carried a label.
        """
        if not self._derive:
            return []
        return _interleaved([derived_labels(labels)
                             for labels in normalise_origins(origins).values()])

    def remember_call(
        self, call_id: Any, origins: Optional[Mapping[str, Any]], *,
        span_id: Optional[str] = None,
    ) -> None:
        """Hold the labels *call_id*'s result will inherit until it is recorded.

        Called once a guarded call is permitted, with the origin map its event
        carried. A call with no id, or whose arguments carried no label, is not
        held: there is nothing to inherit, and an empty entry would only evict
        a real one. At most :data:`MAX_PENDING_CALLS` calls are held; the
        oldest is dropped first.
        """
        if not isinstance(call_id, str) or not call_id:
            return
        labels = self.derived_from(origins)
        if not labels:
            return
        key = (_scope_key(span_id), call_id)
        with self._lock:
            self._calls[key] = tuple(derived_labels(self._calls.get(key, ()) + tuple(labels)))
            self._calls.move_to_end(key)
            while len(self._calls) > MAX_PENDING_CALLS:
                self._calls.popitem(last=False)

    def take_call(self, call_id: Any, *, span_id: Optional[str] = None) -> Tuple[str, ...]:
        """The labels :meth:`remember_call` held for *call_id*, releasing them.

        Empty for a call that was never held, already taken, or evicted: a
        result whose call is unknown inherits nothing rather than a guess.
        """
        if not isinstance(call_id, str) or not call_id:
            return ()
        with self._lock:
            return self._calls.pop((_scope_key(span_id), call_id), ())

    def record(self, value: Any, origins: Iterable[str], *, span_id: Optional[str] = None) -> None:
        """Remember every distinctive string under *value* as coming from *origins*.

        Empty and non-string labels are ignored. A value with no usable label
        records nothing: provenance without a source is not provenance. When a
        taint keeper is configured and the value carries the taint label, the
        fragments are also remembered by digest, so a later process recognises
        the same text copied verbatim; a derived taint label is remembered
        under the span's derived scope.
        """
        labels = _as_origin_tuple(origins)
        if not labels:
            return
        found = list(_strings(value, ""))
        budget = self._max_record_chars
        scopes: List[str] = []
        if self._taint is not None:
            taint = _taint_label()
            if taint in labels:
                scopes.append(_scope_key(span_id))
            if DERIVED_PREFIX + taint in labels:
                scopes.append(_derived_scope(span_id))
        tainted = bool(scopes)
        digests: List[str] = []
        with self._lock:
            for _path, text in found:
                if budget <= 0:
                    break
                used = min(len(text), budget)
                budget -= used
                for fragment in _fragments(text[:used]):
                    if len(fragment) < self._min_chars:
                        continue
                    key = (span_id, fragment)
                    existing = self._fragments.get(key, ())
                    merged = tuple(dict.fromkeys(existing + labels))
                    self._fragments[key] = merged
                    self._fragments.move_to_end(key)
                    if tainted and len(digests) < MAX_TAINT_DIGESTS:
                        digests.append(digest_of(fragment))
            while len(self._fragments) > self._max_fragments:
                self._fragments.popitem(last=False)
        if digests and self._taint is not None:
            # Outside the lock: the file is the slow part, and holding the
            # in-process lock through it would serialise unrelated spans.
            keeper = self._taint
            ledger = keeper.get()
            if ledger is not None:
                try:
                    for scope in scopes:
                        ledger.remember(scope, digests)
                except Exception as exc:
                    keeper.fail(exc)

    def origins_for(
        self, value: Any, *, span_id: Optional[str] = None
    ) -> Dict[str, Tuple[str, ...]]:
        """The origins visible in *value*, keyed by the path that carries them.

        Scans string values under a mapping or sequence, matching a recorded
        fragment as a substring. Only fragments recorded under the same span
        (or under no span, when *span_id* is None) are considered. A non-string
        scalar carries no text and therefore no provenance.

        A durable taint keeper adds the label the current call cannot recompute:
        a fragment copied verbatim from a result an earlier process saw as
        poisoned carries the taint label here too. That match is equality of a
        remembered fragment, not a substring test - the file stores digests. A
        fragment of a result an earlier process derived from poisoned text
        carries ``derived:taint:injection`` the same way.
        """
        with self._lock:
            relevant = [(fragment, labels) for (span, fragment), labels
                        in self._fragments.items() if span == span_id]
        durable: List[Tuple[str, Set[str]]] = []
        if self._taint is not None:
            ledger = self._taint.get()
            if ledger is not None:
                taint = _taint_label()
                try:
                    for label, scope in ((taint, _scope_key(span_id)),
                                         (DERIVED_PREFIX + taint, _derived_scope(span_id))):
                        remembered = ledger.digests(scope)
                        if remembered:
                            durable.append((label, remembered))
                except Exception as exc:
                    self._taint.fail(exc)
        if not relevant and not durable:
            return {}
        found: Dict[str, Tuple[str, ...]] = {}
        budget = MAX_SCAN_CHARS
        for path, text in _strings(value, ""):
            if budget <= 0:
                break
            used = min(len(text), budget)
            budget -= used
            text = text[:used]
            labels: List[str] = []
            for fragment, fragment_labels in relevant:
                if fragment in text:
                    for label in fragment_labels:
                        if label not in labels:
                            labels.append(label)
            for durable_label, remembered in durable:
                if durable_label not in labels and any(
                    len(fragment) >= self._min_chars and digest_of(fragment) in remembered
                    for fragment in _fragments(text)
                ):
                    labels.append(durable_label)
            if labels:
                key = path or "result"
                found[key] = tuple(labels[:MAX_ORIGINS_PER_ARG])
        return found


#: The process tracker. ``None`` means the process has never asked for one.
_tracker: Optional[FlowTracker] = None
_tracker_lock = threading.Lock()


def get_tracker() -> FlowTracker:
    """The process-wide tracker, creating it on first use."""
    global _tracker
    if _tracker is None:
        with _tracker_lock:
            if _tracker is None:
                _tracker = FlowTracker()
    return _tracker


def set_tracker(tracker: Optional[FlowTracker]) -> Optional[FlowTracker]:
    """Install *tracker* as the process tracker; ``None`` restores a fresh one.

    Returns the previous tracker, so a test (or an embedder) can restore it.
    """
    global _tracker
    with _tracker_lock:
        previous = _tracker
        _tracker = tracker
    return previous


def record_origin(
    value: Any, origins: Any, *, span_id: Optional[str] = None
) -> None:
    """Public shorthand: remember *value* as entering from *origins*.

    An integration that knows a value's source (a retrieved document, a row
    read under a delegated principal) can record it without going through a
    tool result. ``origins`` may be one label or an iterable of labels.
    """
    labels = _as_origin_tuple(origins)
    if labels:
        get_tracker().record(value, labels, span_id=span_id)


def _matches(value: str, selector: str) -> bool:
    """A glob match that also treats a bare selector as exact.

    ``fnmatch`` already does this for a string with no metacharacters, but a
    selector such as ``tool:*`` should match, and a selector with a literal
    ``[`` must not raise. ``fnmatchcase`` is used so the match is predictable
    across platforms.
    """
    try:
        return fnmatch.fnmatchcase(value, selector)
    except (TypeError, ValueError):
        return False


def _selectors(value: Any) -> Optional[List[str]]:
    """Validate a source/sink selector into a list, or None when malformed."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return None
    out = [item.strip() for item in value if isinstance(item, str) and item.strip()]
    return out or None


def _sink_matches(path: str, selector: str) -> bool:
    """Whether an argument path is the sink a selector names.

    A sink names a top-level argument (``body``), a nested field
    (``payload.body``), or a glob. A top-level selector also matches the same
    field anywhere it appears (``body`` matches ``payload.body``), because the
    egress fields that matter are conventionally named the same at both levels.
    An indexed path contributes its leaf too, so ``urls.0`` matches ``urls``.
    """
    candidates = {path}
    if "." in path:
        candidates.add(path.rsplit(".", 1)[-1])
    if path.endswith("]"):
        leaf = path.rsplit("[", 1)[0]
        candidates.add(leaf)
    return any(_matches(candidate, selector) for candidate in candidates)


def flow_matches(
    event: SensorEvent,
    sources: Any,
    sinks: Any,
) -> Optional[Tuple[str, str]]:
    """Return ``(argument path, origin)`` when *event* carries a forbidden flow.

    *sources* and *sinks* are a selector or a list of selectors; a malformed
    selector yields no match (a rule that cannot be understood must not block
    every event). The first matching argument in event order wins, and the
    origin reported is the first label that matched, so a verdict's
    ``attributed_to`` names the field and its reason can name the source.
    """
    source_selectors = _selectors(sources)
    sink_selectors = _selectors(sinks)
    if not source_selectors or not sink_selectors:
        return None
    origins = getattr(event, "origins", None)
    if not isinstance(origins, Mapping):
        return None
    for path, labels in origins.items():
        if not isinstance(path, str) or not any(
            _sink_matches(path, selector) for selector in sink_selectors
        ):
            continue
        for label in _as_origin_tuple(labels):
            if any(_matches(label, selector) for selector in source_selectors):
                return path, label
    return None


def describe_origins(origins: Optional[Mapping[str, Any]]) -> List[str]:
    """A stable, human-readable rendering of an origin map, for reports.

    Sorted by argument then label so a receipt or a console row is diffable.
    """
    if not isinstance(origins, Mapping):
        return []
    rows = []
    for key in sorted(origins):
        labels = _as_origin_tuple(origins[key])
        if labels:
            rows.append("{} <- {}".format(key, ", ".join(labels)))
    return rows


__all__ = [
    "DERIVED_PREFIX",
    "FlowTracker",
    "MAX_FRAGMENTS",
    "MAX_PENDING_CALLS",
    "derived_labels",
    "describe_origins",
    "flow_matches",
    "get_tracker",
    "normalise_origins",
    "origin_for_principal",
    "origin_for_tool",
    "record_origin",
    "set_tracker",
]
