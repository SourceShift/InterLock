"""Per-principal egress rate limiter: cap outbound calls per principal.

Destination allowlists answer "may data go *here*?"; payload redaction answers
"what may be in it?". Neither answers "how *much* may this principal send?" - so
an agent with a legitimate allowlisted host can still stream data out at
machine speed, and every individual call looks fine. The volume is the signal.

This Rule counts egress actions (the vocabulary's ``egress.network`` class:
``http_post``, ``fetch``, ``send_email``, ``upload``, ...; the generic
``send_message`` and ``post_message`` aside, see :data:`UNCOUNTED`) per
``event.principal`` and, once a principal has made more than ``limit`` such
calls, blocks every further one. The principal is the right axis because a rate
is a property of the actor, not of the destination: two agents posting to the
same host should not share one budget, and one agent spreading its calls across
many hosts should not escape the cap.

The boundary is inclusive at the limit: with ``limit=20`` the twentieth call
still passes and the twenty-first is refused, so a limit of N reads as "up to N
egress calls are covered".

Only egress actions are counted; every other action returns None without
touching the counter, so an in-process tool call never spends egress budget.
State is local to the closure by default, so two rules built from separate
factory calls never share a tally; a hook host starts a new process per call,
which is why ``state=`` exists. An event whose principal is not a string has no
stable key to count under and is skipped rather than counted - the rule returns
None and never raises, even when fields are absent or hostile.

Out of scope, left to other rules: deciding which destinations are legitimate
(an allowlist) and what the right N is. This rule counts what it is shown.
"""
from __future__ import annotations

from typing import Optional

from ..actions import CanonicalActionSet, action_matches, canonical_actions
from ..counter_ledger import Counters
from ..enforce import Decision
from ..event import SensorEvent
from ..policy.engine import Rule
from ..vocabulary import builtin_members, in_class

POLICY_ID = "egress_rate"

# The vocabulary class whose calls send data off the process and therefore
# spend egress budget. Read at evaluate time, so a tool registered later
# (``vocabulary.register``) or mapped by a policy's ``"vocabulary"`` is counted
# by a rule that is already built.
EGRESS_CLASSES = ("egress.network",)

# The generic message verbs the class files but this rule does not count, for
# the reason :mod:`interlock.detectors.data_egress` excludes them: a chat
# agent's reply-to-user tool is often called ``send_message``, and capping it
# would block a conversation after ``limit`` replies. A real message tool
# (``send_email``, ``slack_post``, ...) is still counted.
UNCOUNTED = canonical_actions({"send_message", "post_message"})

# The built-in members of that class, less :data:`UNCOUNTED`. Informational -
# for docs, tests and older imports; the rule asks the vocabulary, not this set.
DEFAULT_EGRESS_ACTIONS = CanonicalActionSet(builtin_members(*EGRESS_CLASSES) - UNCOUNTED)


def egress_rate_limiter(
    limit: int = 20,
    *,
    state: Optional[str] = None,
) -> Rule:
    """Rule: block once a principal exceeds `limit` egress calls.

    Each call to the factory owns a fresh per-principal counter, so limits are
    independent across rules. Returns None (no opinion) while a principal's
    running egress count is <= limit, and a BLOCK Decision once it exceeds it.
    Non-egress actions are ignored and do not consume budget; an event whose
    principal is not a string is skipped. *limit* must be a positive non-bool
    integer; anything else raises ``ValueError`` at construction. The counter
    is incremented under a per-rule lock, so concurrent calls cannot lose a
    count.

    *state* is an absolute path to a SQLite file that makes the count survive
    the process, so a hook host - one process per call - still spends one
    budget. A relative path is refused. The tally is cumulative: a durable
    limiter reads "N egress calls since the state file was created".
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError("limit must be a positive integer")
    counters = Counters("egress-rate counter", state)

    def rule(event: SensorEvent) -> Optional[Decision]:
        if not in_class(event.action, *EGRESS_CLASSES) or action_matches(event.action, UNCOUNTED):
            return None
        principal = event.principal
        if not isinstance(principal, str):
            return None
        if counters.bump(principal) > limit:
            return Decision.block(
                "egress_rate: limit {} exceeded".format(limit),
                policy_id=POLICY_ID,
            )
        return None

    return rule
