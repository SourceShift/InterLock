"""Egress scheme allowlist: only http(s) destinations may be sent to.

The destination allowlists (see
:func:`interlock.detectors.data_egress.network_egress_guard`) and the SSRF guard
(see :func:`interlock.detectors.private_ip_egress_guard`) both judge *where* a
request goes. This rule judges *how* it is carried: the URL scheme. A scheme is
a capability, and most of the dangerous ones reach past the network stack
entirely. ``file:///etc/passwd`` reads the local disk, ``gopher://`` and
``dict://`` speak arbitrary bytes to an arbitrary port (the classic pivot to an
internal service), ``ftp://`` moves files to a third party, and ``data:``
carries an inline payload the transport never had to fetch. Each of these
arrives as a perfectly ordinary-looking ``url`` argument, so a host allowlist
never sees the danger.

The check sits on the egress action, before the scheme is dispatched, so an
unvetted scheme never reaches its handler. Only ``http`` and ``https`` are
permitted; a scheme that is anything else — including blank — is blocked.
Non-egress actions, an absent or blank destination, and any destination that
will not parse all return None (no opinion), so the rule only ever fires on a
destination whose scheme it can prove is not http(s), and never raises on odd
input.

The guard watches the vocabulary's whole ``egress.network`` class, but it reads
a ``host`` or ``address`` argument only for the transport verbs it has always
watched (:data:`HOST_ADDRESS_ACTIONS`). For every other member - a message tool,
an HTTP client the vocabulary names, a tool a policy maps - only the URL keys
count: ``send_email(address="bob@example.com")`` names a mailbox and
``http_request(host="api.example.com")`` a hostname, neither of which carries a
scheme, so reading them as a URL would block every such call for a "missing
scheme" it was never meant to have.
"""
from __future__ import annotations

from typing import Any, Optional, Tuple
from urllib.parse import urlparse

from ..actions import NODE_EGRESS_ACTIONS, action_matches, canonical_actions
from ..enforce import Decision
from ..event import SensorEvent
from ..policy.engine import Rule
from ..vocabulary import builtin_members, in_class

POLICY_ID = "url_scheme"

# The vocabulary class this guard watches: anything that leaves over the
# network. Read at evaluate time, so a tool registered later
# (``vocabulary.register``) or mapped by a policy's ``"vocabulary"`` is covered
# by a rule that is already built.
EGRESS_CLASSES = ("egress.network",)

# The built-in members of that class. Informational - for docs, tests and older
# imports; the rule asks the vocabulary, not this set.
EGRESS_ACTIONS = builtin_members(*EGRESS_CLASSES)

# Argument keys that may carry the destination, tried in this order.
DESTINATION_KEYS = ("url", "endpoint", "uri", "host", "address")

# The keys that carry a URL: all a member of the class outside
# HOST_ADDRESS_ACTIONS is judged on (see the module docstring).
URL_KEYS = ("url", "endpoint", "uri")

# The transport verbs this guard watched before the vocabulary. For these alone
# a ``host`` or ``address`` is read as the destination too, and a missing scheme
# there blocks as it always has.
HOST_ADDRESS_ACTIONS = canonical_actions(
    frozenset({"http_post", "http_get", "fetch", "request", "send", "upload"})
    | NODE_EGRESS_ACTIONS
)

# The only schemes permitted to leave the process.
ALLOWED_SCHEMES = frozenset({"http", "https"})


def _destination(args: Any, keys: Tuple[str, ...] = DESTINATION_KEYS) -> Optional[Tuple[str, str]]:
    """First usable (argument name, destination) pair in *args* under *keys*,
    else None.

    A key whose value is not a non-blank string (None, an int, a nested
    container) is skipped rather than stringified. The argument name rides
    along so a denial can name the input that triggered it.
    """
    if not isinstance(args, dict):
        return None
    for key in keys:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return key, value.strip()
    return None


def _scheme_of(destination: str) -> str:
    """Lower-cased scheme of *destination*, or "" when it carries none.

    ``urlparse`` only recognises a scheme matching ``[a-zA-Z][a-zA-Z0-9+.-]*``,
    so ``data:text/html,...`` resolves to ``data`` while a bare
    ``api.example.com/v1`` resolves to the empty string. Both fall outside the
    allowlist and are blocked. A destination whose brackets are malformed
    raises ValueError, which the caller treats as unparseable (None).
    """
    return urlparse(destination).scheme.lower()


def url_scheme_guard() -> Rule:
    """Build a Rule that blocks egress to a non-http(s) URL scheme.

    For an action in :data:`EGRESS_CLASSES`, the destination is read from the
    first present key in :data:`DESTINATION_KEYS` for an action in
    :data:`HOST_ADDRESS_ACTIONS`, and in :data:`URL_KEYS` for any other. When
    its scheme is absent or is anything other than ``http`` / ``https`` the
    rule returns a BLOCK; a non-egress action and a missing, blank, or
    unparseable destination all yield None.
    """

    def rule(event: SensorEvent) -> Optional[Decision]:
        action = getattr(event, "action", None)
        if not in_class(action, *EGRESS_CLASSES):
            return None

        keys = DESTINATION_KEYS if action_matches(action, HOST_ADDRESS_ACTIONS) else URL_KEYS
        dest = _destination(getattr(event, "args", None), keys)
        if dest is None:
            return None
        dest_key, destination = dest

        try:
            scheme = _scheme_of(destination)
        except ValueError:
            return None  # unparseable: nothing we can prove about the scheme

        if scheme in ALLOWED_SCHEMES:
            return None

        why = "scheme {!r} is not http(s)".format(scheme) if scheme else "missing scheme"
        return Decision.block(
            reason="{}: {}".format(POLICY_ID, why),
            policy_id=POLICY_ID,
            attributed_to=dest_key,
        )

    return rule
