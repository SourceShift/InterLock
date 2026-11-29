"""Canary-token leak guard: block egress that carries a planted canary.

A canary token is a secret string planted in the agent's context precisely so
that its later appearance somewhere else is proof the context leaked. Plant
``CANARY-<random>`` in a system prompt, a retrieved document, or a tool result;
if it ever shows up in an outbound payload, that payload did not originate from
the agent's own reasoning - it was copied out of the context and is being
exfiltrated.

This rule is that tripwire. It holds a set of canary strings and, for an egress
action, scans the str values under the content keys of ``args`` for any canary
as a substring. A hit yields a BLOCK; otherwise the rule has no opinion.

Unlike a shape-based secret scan (``secret_entropy_egress_guard``) or a
prefix-based one (``pii_redaction_guard``), detection here is exact identity:
the caller chooses a canary that is high-entropy and unique, so a substring hit
is essentially never a false positive and the rule needs no threshold tuning.

Reads only str values under the content keys of a dict ``args``; an int, None,
or nested container is skipped rather than stringified, and a non-dict ``args``
yields no opinion. Empty and non-str canaries are dropped at build time - an
empty canary would otherwise be a substring of everything and block all egress.
Non-egress actions return None. The rule never raises.
"""
from __future__ import annotations

from typing import Iterable, Optional, Tuple

from ..actions import CanonicalActionSet, action_matches, canonical_actions
from ..enforce import Decision
from ..event import SensorEvent
from ..policy.engine import Rule
from ..vocabulary import builtin_members, in_class

POLICY_ID = "canary_leak"

# The vocabulary class this guard watches: anything that leaves over the
# network. Read at evaluate time, so a tool registered later
# (``vocabulary.register``) or mapped by a policy's ``"vocabulary"`` is covered
# by a rule that is already built.
EGRESS_CLASSES = ("egress.network",)

# Watched by name as well: a planted canary written to a log has left the
# process. Only ``log`` - the rest of the ``egress.sink`` class (a local
# ``write``) is not this guard's business.
ALSO_WATCHED = canonical_actions({"log"})

# The built-in members of that class, plus :data:`ALSO_WATCHED`. Informational -
# for docs, tests and older imports; the rule asks the vocabulary, not this set.
EGRESS_ACTIONS = CanonicalActionSet(builtin_members(*EGRESS_CLASSES) | ALSO_WATCHED)

# Argument keys that may carry outbound content. Only a str value under one of
# these is scanned for a canary.
CONTENT_KEYS = ("data", "body", "payload", "content", "text", "message")


def canary_leak_guard(canaries: Iterable[str]) -> Rule:
    """Build a Rule that blocks egress whose payload contains a planted canary.

    *canaries* is the set of planted secret strings. Non-str entries, empty
    strings, and ``None`` are ignored, so a caller that accidentally passes an
    unfiltered collection cannot end up blocking all egress. For an action in
    :data:`EGRESS_CLASSES` or :data:`ALSO_WATCHED`, each str value under a
    :data:`CONTENT_KEYS` key is checked for any canary as a substring; a hit
    yields a BLOCK carrying :data:`POLICY_ID`. Otherwise, including a
    non-egress action and a non-dict ``args``, the rule returns None (no
    opinion).
    """
    # Materialise once: filter to non-empty str and freeze the lookup for the
    # life of the returned rule.
    planted: Tuple[str, ...] = tuple(
        canary for canary in _iter_canaries(canaries) if canary
    )

    def rule(event: SensorEvent) -> Optional[Decision]:
        if not planted:
            return None
        action = getattr(event, "action", None)
        if not (in_class(action, *EGRESS_CLASSES) or action_matches(action, ALSO_WATCHED)):
            return None

        args = getattr(event, "args", None)
        if not isinstance(args, dict):
            return None

        for key in CONTENT_KEYS:
            value = args.get(key)
            if not isinstance(value, str):
                continue
            for canary in planted:
                if canary in value:
                    return Decision.block(
                        reason="canary_leak_guard: canary token in egress",
                        policy_id=POLICY_ID,
                        attributed_to=key,
                    )
        return None

    return rule


def _iter_canaries(canaries: Optional[Iterable[str]]):
    """Yield *canaries* one by one, tolerating None and a non-str element.

    A detector must not raise on odd input, and the factory is a public entry
    point: ``None`` yields nothing, and an element that is not a str is skipped
    rather than stringified.
    """
    if canaries is None:
        return
    try:
        iterator = iter(canaries)
    except TypeError:
        return
    for canary in iterator:
        if isinstance(canary, str):
            yield canary
