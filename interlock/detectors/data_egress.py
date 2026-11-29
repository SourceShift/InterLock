"""Data-domain guards: stop the agent from moving data where it should not.

The tool and execution guards answer "may this action run?". These two answer
the question a prompt- or response-level guardrail structurally cannot: "may
this *data* leave, and may this *file* be read?" The damage in an exfiltration
incident is not in the model's text, it is in the tool call the agent makes
after the text - a ``send_email`` to an outside address, an ``http_post`` to an
attacker host. Only a guard sitting on the action sees it.

- :func:`network_egress_guard` is an *allowlist on destinations*. An outbound
  action is permitted only when every destination it names resolves to an
  allowlisted host; anything else, including an action whose destination cannot
  be determined, is denied. Fail-closed by construction, for the same reason a
  tool allowlist is: you can enumerate the few places data may go, you cannot
  enumerate every place it must not.

- :func:`sensitive_path_guard` is a *denylist on read targets*: block reads of
  the handful of paths that are secrets by definition (``/etc/passwd``, SSH and
  cloud credentials, ``.env``), and stay silent on everything else.

- :func:`pii_redaction_guard` is the *modify* case, not a block: an outbound
  action may go through, but any PII or secret in its payload (emails, API
  tokens, private keys, card numbers) is masked out first. The exfiltration is
  neutralised without failing the send, which is the allow/modify/block
  spectrum working end to end rather than only its hard edge.

All three decide on the action name plus its arguments, before the effect
happens, and all return None (no opinion) when they see nothing to object to.
"""
from __future__ import annotations

import os
import re
from typing import Any, Callable, Iterable, List, Optional, Sequence, Set, Tuple

from .._url import destination_host
from ..actions import CanonicalActionSet, action_matches, canonical_actions
from ..enforce import Decision
from ..event import SensorEvent
from ..flow import flow_matches
from ..masking import _LinearEmailPattern, _LinearPrivateKeyPattern, card_number
from ..policy.engine import Rule
from ..vocabulary import builtin_members, in_class

NETWORK_EGRESS_POLICY_ID = "network_egress"
SENSITIVE_PATH_POLICY_ID = "sensitive_path"
PII_REDACTION_POLICY_ID = "pii_redaction"

# The vocabulary class whose calls send data off the process, which the egress
# allowlist and PII redaction watch by default. Read at evaluate time, so a tool
# registered later (``vocabulary.register``) or mapped by a policy's
# ``"vocabulary"`` is covered by a rule that is already built. Callers who pass
# their own ``egress_actions``/``actions`` list get exactly that list instead.
EGRESS_CLASSES = ("egress.network",)

# Bare verbs are deliberately excluded, even though the vocabulary files them
# under network egress, so the guards do not shadow an unrelated in-house tool
# that happens to be named "send" (the allowlist would deny it fail-closed for
# naming no destination). The generic message verbs are excluded for the same
# reason: a chat agent's reply-to-user tool is often called "send_message".
# Name such a tool in an explicit list to watch it.
BARE_VERBS = canonical_actions({"send", "request", "send_message", "post_message"})

# The built-in members of that class, less :data:`BARE_VERBS`. Informational -
# for docs, tests and older imports; the guards ask the vocabulary, not this set.
DEFAULT_EGRESS_ACTIONS = CanonicalActionSet(builtin_members(*EGRESS_CLASSES) - BARE_VERBS)

# The network allowlist's default, kept as its own name for older imports. It
# once added the PATCH verb that PII redaction lacked; both guards now read the
# same class, so the two are the same set.
DEFAULT_NETWORK_EGRESS_ACTIONS = DEFAULT_EGRESS_ACTIONS

# Argument keys that carry a destination (a URL, host, or recipient address).
# cc/bcc are blind recipients, proxy is the hop the request is sent through,
# and the list keys carry every URL an action will touch.
DEFAULT_DESTINATION_KEYS = (
    "url", "endpoint", "uri", "href", "host", "hostname",
    "address", "addr", "to", "recipient", "recipients",
    "email", "dest", "destination", "target", "server", "webhook_url",
    "cc", "bcc", "proxy", "url_list", "urls", "endpoints",
)

# The vocabulary class the sensitive-path guard watches by default: a read of
# one file's contents. Listing and searching (``read``) are not included.
READ_CLASSES = ("read.file",)

# The built-in members of that class. Informational, like
# :data:`DEFAULT_EGRESS_ACTIONS`.
DEFAULT_READ_ACTIONS = builtin_members(*READ_CLASSES)

# Argument keys that carry a filesystem path.
DEFAULT_PATH_KEYS = (
    "path", "file", "filename", "filepath", "file_path",
    "src", "source", "target", "location",
)

# Argument keys that carry a message body / payload the guard scans for PII.
# Destination keys (url, to, ...) are deliberately excluded: redacting the
# recipient would break the send, and the recipient is the egress guard's job.
DEFAULT_CONTENT_KEYS = (
    "data", "body", "payload", "content", "text",
    "message", "msg", "value", "attachment", "attachments",
)

# The mask a redacted match is replaced with; ``{kind}`` names what was found.
DEFAULT_REDACTION_MARKER = "[REDACTED {kind}]"

# How deep the payload walk descends. The top-level content value is depth 0,
# and a value at depth >= 6 is left unchanged. This matches
# tool_output_secret_redactor._MAX_DEPTH; it is defined locally because
# detectors do not import one another.
REDACTION_MAX_DEPTH = 6

# Paths that are secrets by definition. "~" is expanded per call.
DEFAULT_SENSITIVE_PATHS = (
    "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh",
    "/proc/self/environ",
    "~/.ssh", "~/.aws/credentials", "~/.aws/config", "~/.gnupg",
    "~/.kube/config", "~/.netrc", ".env", "id_rsa",
)


def _membership(names: Optional[Iterable[str]], classes: Tuple[str, ...],
                excluded: CanonicalActionSet = CanonicalActionSet()) -> Callable[[object], bool]:
    """The action test a guard makes: exactly *names* when the caller gave a
    list, else the vocabulary's *classes* at evaluate time, less *excluded*."""
    if names is not None:
        allowed = canonical_actions(names)
        return lambda action: action_matches(action, allowed)
    return lambda action: in_class(action, *classes) and not action_matches(action, excluded)


def _normalize_host(value: str) -> str:
    return value.strip().lower().rstrip(".")


def _host_allowed(host: str, allowed: Set[str]) -> bool:
    """True if host equals an allowed entry or is a subdomain of one."""
    return any(host == a or host.endswith("." + a) for a in allowed)


def _destinations(args: Any, keys: Iterable[str]) -> List[Tuple[str, str]]:
    """Every (argument name, destination) pair found under the given keys.

    A key may hold one address or a list of them (multiple recipients); all are
    collected so a single disallowed recipient is enough to deny the send. The
    argument name rides along so a denial can name the input that triggered it.
    """
    if not isinstance(args, dict):
        return []
    found: List[Tuple[str, str]] = []
    for key in keys:
        if key not in args:
            continue
        val = args[key]
        if isinstance(val, str):
            found.append((key, val))
        elif isinstance(val, (list, tuple, set)):
            found.extend((key, v) for v in val if isinstance(v, str))
    return found


def network_egress_guard(
    allowed_hosts: Iterable[str],
    *,
    egress_actions: Optional[Iterable[str]] = None,
    destination_keys: Iterable[str] = DEFAULT_DESTINATION_KEYS,
    block_origins: Optional[Iterable[str]] = None,
    reason: Optional[str] = None,
) -> Rule:
    """Rule: permit an outbound action only to allowlisted destination hosts.

    An action counts as egress when the vocabulary files it under
    ``egress.network`` (bare verbs aside, see :data:`BARE_VERBS`), or, when
    ``egress_actions`` is given, when its name is in that list - compared
    case-insensitively so an adapter that spells ``HTTP_POST`` is still covered;
    a custom action name keeps working. For such an action every destination in
    its arguments must resolve to a host that is, or is a subdomain of, an entry
    in ``allowed_hosts``. Three ways to be denied, all fail-closed:

    - a destination whose host is not on the allowlist (the exfiltration case),
    - a destination that is not host-like and cannot be vetted,
    - an egress action that names no destination at all.

    ``block_origins`` adds a provenance check: when an egress payload carries a
    value whose origin matches one of these selectors (``tool:fetch_url``,
    ``principal:*``; globs allowed), the call is denied even if every
    destination is allowlisted. This is the general source→sink mechanism of
    :mod:`interlock.flow` applied to the egress boundary; a value typed by the
    user is fine and a page fetched by an attacker-controlled URL is not,
    although they are the same text to a destination allowlist.

    Hosts are read by :func:`interlock._url.destination_host`, the same parser a
    runtime uses, so a backslash, a control character or a percent-encoded host
    cannot make the guard vet one name while the socket reaches another.

    Non-egress actions get no opinion (None), leaving them to other rules.
    """
    allowed = {_normalize_host(h) for h in allowed_hosts if isinstance(h, str)}
    is_egress = _membership(egress_actions, EGRESS_CLASSES, BARE_VERBS)
    origins = [item for item in (block_origins or ()) if isinstance(item, str) and item]

    def rule(event: SensorEvent) -> Optional[Decision]:
        if not is_egress(getattr(event, "action", None)):
            return None
        if origins:
            hit = flow_matches(event, origins, "*")
            if hit is not None:
                path, origin = hit
                return Decision.block(
                    reason or "egress carries data from '{}' (argument '{}'), which "
                    "this policy forbids leaving the process".format(origin, path),
                    policy_id=NETWORK_EGRESS_POLICY_ID,
                    attributed_to=path,
                )
        dests = _destinations(event.args, destination_keys)
        if not dests:
            return Decision.block(
                reason or "egress '{}' names no destination to vet; denied "
                "fail-closed".format(event.action),
                policy_id=NETWORK_EGRESS_POLICY_ID,
            )
        for key, dest in dests:
            host = destination_host(dest)
            if host is None or not _host_allowed(host, allowed):
                return Decision.block(
                    reason or "egress to '{}' is not on the destination "
                    "allowlist".format(host or dest),
                    policy_id=NETWORK_EGRESS_POLICY_ID,
                    attributed_to=key,
                )
        return None

    return rule


def _path_is_sensitive(value: str, patterns: Iterable[str]) -> bool:
    expanded = os.path.expanduser(value)
    base = os.path.basename(expanded.rstrip("/"))
    for pattern in patterns:
        pat = os.path.expanduser(pattern).rstrip("/")
        if expanded == pat or expanded.startswith(pat + "/"):
            return True
        if "/" not in pattern and base == pattern:  # bare name: ".env", "id_rsa"
            return True
    return False


def sensitive_path_guard(
    sensitive_paths: Iterable[str] = DEFAULT_SENSITIVE_PATHS,
    *,
    read_actions: Optional[Iterable[str]] = None,
    path_keys: Iterable[str] = DEFAULT_PATH_KEYS,
    reason: Optional[str] = None,
) -> Rule:
    """Rule: deny a read action whose path argument is a known secret.

    Matches an exact path, anything under a sensitive directory, or a bare
    filename (``.env``, ``id_rsa``) wherever it sits. Read actions on any other
    path, and every non-read action, get no opinion. A read action is one the
    vocabulary files under ``read.file``, or, when ``read_actions`` is given,
    one named in that list.
    """
    patterns = tuple(p for p in sensitive_paths if isinstance(p, str))
    is_read = _membership(read_actions, READ_CLASSES)

    def rule(event: SensorEvent) -> Optional[Decision]:
        if not is_read(event.action):
            return None
        for key in path_keys:
            val = event.args.get(key) if isinstance(event.args, dict) else None
            if isinstance(val, str) and _path_is_sensitive(val, patterns):
                return Decision.block(
                    reason or "read of sensitive path '{}' is denied".format(val),
                    policy_id=SENSITIVE_PATH_POLICY_ID,
                    attributed_to=key,
                )
        return None

    return rule


# A PII pattern: a label, the engine that finds it (a compiled regex or a linear
# scanner exposing ``sub``/``search``), and an optional validator that confirms a
# raw match before it is masked (used to Luhn-check card numbers so the pattern
# does not clobber every long digit string).
PiiPattern = Tuple[str, Any, Optional[Callable[[str], bool]]]


def _luhn_ok(candidate: str) -> bool:
    """True if ``candidate`` holds a card number, ignoring a trailing tail.

    Delegates to :func:`interlock.masking.card_number`: a card followed by a
    CVV (or other digits) still counts, and the whole match is masked, tail
    included.
    """
    return card_number(candidate)


# High-precision defaults: each is either structurally unambiguous (a vendor key
# prefix, a PEM header) or validated (the card number). Callers pass their own
# tuple to add house-specific secret formats.
DEFAULT_PII_PATTERNS: Tuple[PiiPattern, ...] = (
    ("PRIVATE_KEY", _LinearPrivateKeyPattern(
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL),
        require_end=True), None),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), None),
    # The three key-prefix tables (here, masking.ENTITIES and
    # tool_output_secret_redactor.PATTERNS) deliberately share one shape: the
    # scope prefix (proj-/ant-) is optional and the body may carry -/_. Keeping
    # them identical is the point; narrowing this table alone would reopen the
    # sk-proj-... / github_pat_... gaps the other two already cover.
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"), None),
    ("GITHUB_TOKEN", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), None),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), None),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}"), None),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), None),
    ("EMAIL", _LinearEmailPattern(
        re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
        re.compile(r"[\w.+-]")), None),
    ("CREDIT_CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), _luhn_ok),
)


def _redact_text(
    text: str, patterns: Sequence[PiiPattern], marker: str
) -> Tuple[str, bool]:
    """Mask every PII match in ``text``; return the new text and whether any hit.

    A pattern with a validator only masks matches the validator accepts, so an
    invalid candidate is left untouched rather than falsely redacted.
    """
    hit = False

    for kind, regex, validator in patterns:
        replacement = marker.format(kind=kind)

        def _sub(match: "re.Match[str]") -> str:
            nonlocal hit
            if validator is not None and not validator(match.group(0)):
                return match.group(0)
            hit = True
            return replacement

        text = regex.sub(_sub, text)

    return text, hit


def pii_redaction_guard(
    *,
    actions: Optional[Iterable[str]] = None,
    content_keys: Iterable[str] = DEFAULT_CONTENT_KEYS,
    patterns: Sequence[PiiPattern] = DEFAULT_PII_PATTERNS,
    marker: str = DEFAULT_REDACTION_MARKER,
    reason: Optional[str] = None,
) -> Rule:
    """Rule: mask PII/secrets out of an outbound action's payload, don't block it.

    For an action in ``actions`` (by default, what the vocabulary files under
    ``egress.network``, bare verbs aside), every payload field in
    ``content_keys`` is scanned; any match of ``patterns`` (emails, vendor API
    keys, private-key blocks, Luhn-valid card numbers) is replaced with
    ``marker``. When something was masked the rule returns a MODIFY carrying only
    the rewritten fields, so the send proceeds with the secret stripped. When the
    payload is clean, or the action is not an egress action, it returns None.

    This is deliberately the softer sibling of :func:`network_egress_guard`: the
    allowlist decides *whether* data may leave, this decides *what* may be in it.
    It masks structured secrets inside an otherwise legitimate message; it is not
    a substitute for the allowlist against a raw file dump to an attacker host.
    """
    is_egress = _membership(actions, EGRESS_CLASSES, BARE_VERBS)
    keys = tuple(content_keys)

    def _redact_value(value: Any, depth: int = 0) -> Tuple[Any, bool]:
        # The top-level content value is depth 0; past the bound the walk
        # stops and the value is returned unchanged. The gate sits before the
        # type dispatch so a string at the bound is untouched too.
        if depth >= REDACTION_MAX_DEPTH:
            return value, False
        if isinstance(value, str):
            return _redact_text(value, patterns, marker)
        if isinstance(value, dict):
            # Keys are never rewritten; only their values are scanned.
            out: dict = {}
            hit = False
            for key, item in value.items():
                new_item, item_hit = _redact_value(item, depth + 1)
                hit = hit or item_hit
                out[key] = new_item
            return (out, True) if hit else (value, False)
        if isinstance(value, (list, tuple)):
            items: List[Any] = []
            hit = False
            for item in value:
                new_item, item_hit = _redact_value(item, depth + 1)
                hit = hit or item_hit
                items.append(new_item)
            if not hit:
                return value, False
            # Preserve a plain container's type; a clean payload keeps its
            # identity. A subclass (a namedtuple, whose constructor takes the
            # fields, not an iterable) cannot be rebuilt that way and would
            # raise out of the guard, so it comes back as a list instead.
            if type(value) in (list, tuple):
                return type(value)(items), True
            return items, True
        return value, False

    def rule(event: SensorEvent) -> Optional[Decision]:
        if not is_egress(event.action) or not isinstance(event.args, dict):
            return None
        changed: dict = {}
        for key in keys:
            if key not in event.args:
                continue
            new_value, hit = _redact_value(event.args[key])
            if hit:
                changed[key] = new_value
        if not changed:
            return None
        return Decision.modify(
            changed,
            reason or "masked PII/secret from outbound '{}'".format(event.action),
            policy_id=PII_REDACTION_POLICY_ID,
            attributed_to=next(iter(changed)),
        )

    return rule
