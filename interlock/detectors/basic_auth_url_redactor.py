"""Basic-auth-in-URL credential redaction: mask ``user:pass@`` out of egress text.

A URL can carry its credentials inline, in the authority component itself:
``https://user:p4ss@internal.example/repo``. There is no separate secret to look
up and no signature to verify - the password is right there in the text of
whatever argument the agent is about to hand to ``http_post`` or write to a log.
Cloned repo remotes, curl one-liners copied into a body, and chat pastes all
leak it the same way, and the leak is complete the moment the string leaves the
process.

Like the DB-URI and JWT redactors, this rule assumes the send is legitimate and
the credential is accidental: it masks the ``user:password@`` URL in place and
lets the (now-clean) request proceed. That is the MODIFY point of the
allow/modify/block spectrum - the exfiltration is neutralised without failing
the transport, so a URL that was pasted into an outbound body by mistake does
not take the agent's work down with it.

The match is scheme-generic (``http`` and ``https``) rather than
vendor-specific, because a basic-auth URL can point anywhere. Only the content
keys of an egress action are scanned; destination keys (``url``, ``endpoint``,
``uri``, ``host``) are deliberately left alone - rewriting where a request goes
would break the send the redaction was meant to preserve, and the destination is
the egress allowlist's concern, not this rule's.

Reads only str values under the content keys of a dict ``args``; an int, None,
or nested container is skipped rather than stringified, and a non-dict ``args``
yields no opinion. Non-egress actions return None. The rule never raises.
"""
from __future__ import annotations

import re
from typing import Dict, Optional

from ..enforce import Decision
from ..event import SensorEvent
from ..policy.engine import Rule
from ..vocabulary import builtin_members, in_class

POLICY_ID = "basic_auth_url_redact"

# The mask a redacted credential-bearing URL is replaced with.
MARKER = "[REDACTED URL_CREDS]"

# An http(s) URL whose authority embeds a username and password. The two
# ``[^\s:@/]+`` segments either side of an explicit ``:`` are what make this
# credential-shaped: ``https://host/path`` (no credentials) cannot match,
# because nothing supplies the password half. ``[^\s]+`` for the remainder
# consumes the host and any path/query up to the next whitespace, so the whole
# URL - not just its authority - leaves the payload. No validation follows;
# every regex match is masked.
PATTERN = re.compile(r"\bhttps?://[^\s:@/]+:[^\s:@/]+@[^\s]+")

# The vocabulary classes this guard scans: anything that leaves over the
# network, plus the log and write sinks. Read at evaluate time, so a tool
# registered later (``vocabulary.register``) or mapped by a policy's
# ``"vocabulary"`` is covered by a rule that is already built.
EGRESS_CLASSES = ("egress.network", "egress.sink")

# The built-in members of those classes. Informational - for docs, tests and
# older imports; the rule asks the vocabulary, not this set.
EGRESS_ACTIONS = builtin_members(*EGRESS_CLASSES)

# Argument keys that may carry outbound content. Destination keys are absent by
# design; only a str under one of these is scanned.
CONTENT_KEYS = (
    "data", "body", "payload", "content", "text", "message", "msg", "value",
)


def basic_auth_url_redactor() -> Rule:
    """Build a Rule that masks basic-auth URLs out of an outbound payload.

    For an action in :data:`EGRESS_CLASSES`, every str value under a
    :data:`CONTENT_KEYS` key has each :data:`PATTERN` match replaced with
    :data:`MARKER`. When at least one key changed, the rule returns a MODIFY
    carrying only the rewritten keys, so the send proceeds with the credential
    stripped and the destination untouched. Otherwise - a clean payload, a
    non-egress action, or a non-dict ``args`` - it returns None (no opinion).
    """

    def rule(event: SensorEvent) -> Optional[Decision]:
        if not in_class(getattr(event, "action", None), *EGRESS_CLASSES):
            return None

        args = getattr(event, "args", None)
        if not isinstance(args, dict):
            return None

        changed: Dict[str, str] = {}
        for key in CONTENT_KEYS:
            value = args.get(key)
            if not isinstance(value, str):
                continue
            cleaned, hits = PATTERN.subn(MARKER, value)
            if hits:
                changed[key] = cleaned

        if not changed:
            return None
        return Decision.modify(
            changed, reason="basic_auth_url_redact", policy_id=POLICY_ID,
            attributed_to=next(iter(changed)),
        )

    return rule
