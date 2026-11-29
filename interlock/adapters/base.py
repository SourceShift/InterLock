"""The shared core of the coding-agent hook adapters.

Every supported agent (Claude Code, Codex, Cursor) runs a command for each tool
call, passes the call as JSON on stdin, and reads a verdict back from stdout
and the exit code. Each adapter does three things:

1. **parse** the agent's payload into a :class:`HookCall`: the normalized tool
   name, its arguments (relative paths made absolute against the session's
   working directory, so a ``..`` cannot walk around a prefix rule), and the
   events the policy judges. A multi-file patch becomes one event per target
   file, so one protected file refuses the whole patch.
2. say what the agent can **express**: whether it can ask the human, apply a
   rewritten input, or replace a tool's output.
3. **render** the outcome in the agent's own protocol.

:func:`run_hook` sits between them. When a policy verdict is one the agent
cannot express, it is degraded *toward safety* - a rewrite that cannot be
applied, or an ask that cannot be shown, becomes a deny - and the receipt
records both: ``policy_verdict`` is what the policy said, ``verdict`` what was
enforced. An ESCALATE the agent *can* show goes to the agent's own approval
prompt - a human outside the agent's process decides - and is recorded with
``approval="delegated:<agent>"``; the PostToolUse receipt with the same
``call_id`` then shows whether the tool ran.

Two events are not tool calls. A ``prompt`` (the user's own message) is
scanned for credentials and refused, or flagged, by kind and count - the value
is never echoed. A ``stop`` (the agent saying it is done) is answered from the
open obligations of every ``obligations`` rule and, under ``--patch-gate
block``, from whether the working tree's edits passed ``interlock patch gate``;
neither consults the policy's ``evaluate``, so asking cannot consume an
obligation.

Hooks are cooperative, not a boundary: a call the agent makes outside its
hooked tools is not seen. Run the agent itself under a sandbox for
containment.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Optional, Tuple

from .. import facts as _facts
from ..enforce import MAX_REMEDIATION, Decision, Verdict
from ..event import SensorEvent, result_payload, strip_trust_labels
from ..flow import get_tracker, origin_for_principal, origin_for_tool
from ..policy.engine import epoch_of
from ..receipt import emit_receipt
from ..taint import tainted_labels

#: Argument names that hold file paths, normalized to absolute paths.
PATH_ARGS = ("file_path", "notebook_path", "path")

#: Longest hook payload read from stdin.
MAX_PAYLOAD = 16 * 1024 * 1024

#: How much of a prompt is scanned for credentials: its first 2 MiB of UTF-8.
#: A credential past the bound is not seen.
MAX_PROMPT_SCAN = 2 * 1024 * 1024

#: The credential entities of :mod:`interlock.masking` a prompt is scanned for,
#: with the singular and plural label a refusal names each by. Personal data
#: (an email address, a phone or card number, a national id) is the user's own
#: to send, so none of it is on this list.
PROMPT_CREDENTIALS: Dict[str, Tuple[str, str]] = {
    "AWS_ACCESS_KEY": ("AWS access key", "AWS access keys"),
    "GITHUB_TOKEN": ("GitHub token", "GitHub tokens"),
    "SLACK_TOKEN": ("Slack token", "Slack tokens"),
    "GOOGLE_API_KEY": ("Google API key", "Google API keys"),
    "STRIPE_KEY": ("Stripe key", "Stripe keys"),
    "API_KEY": ("API key", "API keys"),
    "JWT": ("JSON web token", "JSON web tokens"),
    "PRIVATE_KEY": ("private key", "private keys"),
    "URL_PASSWORD": ("password in a URL", "passwords in URLs"),
}

#: The values ``--prompt-secrets`` and ``--stop-check`` take.
CHECK_MODES = ("block", "warn", "off")

#: Seconds the stop check's git work may take before the stop is let through:
#: well inside the 30 s the installed hook is given.
STOP_GIT_DEADLINE = 20.0

#: ``(stdout, stderr, exit code)`` - what the hook process emits.
Rendered = Tuple[str, str, int]

PATCH_PREFIXES = ("*** Add File: ", "*** Delete File: ", "*** Update File: ", "*** Move to: ")


@dataclass
class HookCall:
    """One hook invocation, normalized."""

    agent: str
    kind: str  # pre | post | failure | prompt | stop | lifecycle | ignore
    event_name: str
    tool_name: str = ""
    tool_input: Dict[str, Any] = field(default_factory=dict)
    events: List[SensorEvent] = field(default_factory=list)
    session_id: Optional[str] = None
    cwd: Optional[str] = None
    call_id: Optional[str] = None
    result: Any = None
    error: Optional[str] = None
    can_ask: bool = True
    can_rewrite: bool = False
    can_rewrite_result: bool = False
    can_block_result: bool = False
    native: Dict[str, Any] = field(default_factory=dict)
    # A ``prompt``'s text; scanned, digested, never echoed.
    prompt: str = ""
    # On a ``stop``: the agent is already continuing because a stop hook
    # kept it working, so a second refusal would loop.
    stop_hook_active: bool = False


@dataclass
class HookOutcome:
    """What the hook enforces, and why."""

    verdict: Verdict
    reason: str = ""
    policy_id: Optional[str] = None
    policy_verdict: Optional[Verdict] = None
    modified_args: Optional[Dict[str, Any]] = None
    modified_result: Any = None
    observed: bool = False
    # The policy's one-line hint at what would be allowed instead (from
    # ``Decision.remediation``), appended to the message for a non-ALLOW
    # verdict. Clipped to MAX_REMEDIATION: this text is model input.
    remediation: Optional[str] = None

    @property
    def message(self) -> str:
        label = " [{}]".format(self.policy_id) if self.policy_id else ""
        text = "interlock: {}{}".format(self.reason or "policy decision", label)
        hint = self.remediation if self.verdict != Verdict.ALLOW else None
        if isinstance(hint, str) and hint:
            text = "{} - {}".format(text, hint[:MAX_REMEDIATION])
        return text


class Adapter:
    """Base class: one subclass per agent."""

    name = ""
    #: Human name for messages.
    title = ""

    def parse(self, payload: Dict[str, Any]) -> HookCall:
        raise NotImplementedError

    def render(self, call: HookCall, outcome: HookOutcome) -> Rendered:
        raise NotImplementedError

    def result_view(self, call: HookCall) -> Tuple[Dict[str, Any], Callable[[Any], Any]]:
        """The result as rules should judge it - what the agent's model will
        read - and how to turn a rewrite of that view back into the shape the
        agent expects. Default: the tool's response as returned, unchanged."""
        return result_payload(call.result), _same

    def render_lifecycle(self, call: HookCall, summary: str) -> Rendered:
        return "", "", 0

    def render_unchecked_stop(self, call: HookCall, summary: str) -> Rendered:
        """A stop with ``--stop-check off``: what the hook said before it had one."""
        return "", "", 0

    def render_error(self, call: Optional[HookCall], message: str, *, fail_open: bool) -> Rendered:
        raise NotImplementedError

    # Installation --------------------------------------------------------
    def settings_path(self) -> str:
        raise NotImplementedError

    def install(self, command: str, settings: Optional[str] = None) -> Tuple[str, str]:
        """Write the hook entries; return (path, new file text)."""
        raise NotImplementedError

    def uninstall(self, settings: Optional[str] = None) -> Tuple[str, Optional[str]]:
        raise NotImplementedError

    def installed_command(self, settings: Optional[str] = None) -> Optional[str]:
        """The interlock hook command registered in the settings, if any."""
        raise NotImplementedError


# --- normalization --------------------------------------------------------------


def normalize_args(args: Dict[str, Any], cwd: Optional[str]) -> Dict[str, Any]:
    """Make path arguments absolute and normal; leave everything else alone."""
    out = dict(args)
    for key in PATH_ARGS:
        value = out.get(key)
        if isinstance(value, str) and value:
            out[key] = normalize_path(value, cwd)
    return out


def normalize_path(path: str, cwd: Optional[str]) -> str:
    """The path the tool will really open, for rules to judge.

    ``expanduser`` and a relative path joined to ``cwd`` are what the tool
    itself does; ``os.path.realpath`` then resolves every symlink in the
    existing prefix (leaving a not-yet-existing tail in place), so a symlinked
    path cannot hide a protected target. ``_disk_case`` respells the existing
    components as the volume does. The executed call is untouched - this is
    only the event view.
    """
    expanded = os.path.expanduser(path)
    if not os.path.isabs(expanded):
        expanded = os.path.join(cwd or os.getcwd(), expanded)
    return _disk_case(os.path.realpath(expanded))


def _disk_case(path: str) -> str:
    """``path`` with each existing component spelled as it is on disk.

    On a case-insensitive volume (macOS, Windows) ``~/.SSH/id_rsa`` opens
    ``~/.ssh/id_rsa``; a rule that names ``~/.ssh/`` must see that spelling.
    A component is respelled only when the volume itself resolves the
    variant to an existing entry; on a case-sensitive volume nothing changes.
    """
    parts = path.split(os.sep)
    out = parts[0] or os.sep
    for i, part in enumerate(parts[1:], start=1):
        if not part:
            continue
        candidate = os.path.join(out, part)
        if not os.path.lexists(candidate):
            return os.path.join(out, *parts[i:])  # the rest doesn't exist yet
        try:
            names = os.listdir(out)
        except OSError:
            return os.path.join(out, *parts[i:])
        if part not in names:
            folded = [n for n in names if n.lower() == part.lower()]
            if len(folded) == 1:
                part = folded[0]
        out = os.path.join(out, part)
    return out


def patch_targets(patch: str, cwd: Optional[str]) -> List[str]:
    """Files an ``apply_patch`` body touches, from its ``*** ... File:`` lines.

    A header may arrive indented (a payload wrapped in a code block, a leading
    space): the structural ``***`` marker is what identifies it, so leading
    whitespace is ignored outside a hunk. Inside a hunk a ``+``, ``-`` or
    leading space is content, and a ``***`` line that starts on a hunk marker
    is not read as a header unless it begins at column zero.
    """
    targets: List[str] = []
    in_hunk = False
    for line in patch.splitlines():
        if line.startswith("@@"):
            in_hunk = True
            continue
        if in_hunk and line[:1] in ("+", "-", " "):
            if not line.startswith(PATCH_PREFIXES):
                continue
        stripped = line.lstrip()
        for prefix in PATCH_PREFIXES:
            if stripped.startswith(prefix):
                target = stripped[len(prefix):].strip()
                if target:
                    path = normalize_path(target, cwd)
                    if path not in targets:
                        targets.append(path)
                in_hunk = False
                break
    return targets


def derive_call_id(tool_use_id: Any, session_id: Any, tool_name: str,
                   tool_input: Dict[str, Any]) -> str:
    """The agent's tool-use id, or a stable hash of session + tool + input so a
    call's pre and post hooks share an id even when the agent sends none."""
    if isinstance(tool_use_id, str) and tool_use_id:
        return tool_use_id
    canonical = json.dumps(tool_input, sort_keys=True, separators=(",", ":"), default=str)
    seed = "{}|{}|{}".format(session_id or "", tool_name, canonical)
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def call_events(agent: str, tool_name: str, args: Dict[str, Any], *,
                session_id: Optional[str], call_id: str,
                cwd: Optional[str]) -> List[SensorEvent]:
    """The call-phase events for one tool call (one per patch target).

    ``args`` came from the agent's hook payload, i.e. from the model, so the
    reserved trust labels are stripped before any event is built. An adapter
    that knows a trust fact sets it on :attr:`SensorEvent.labels` instead.
    """
    args = strip_trust_labels(args)
    # Glob carries its path in ``pattern`` (its ``path`` is only a base
    # directory). Rules that compare a path prefix must see the resolved
    # search pattern, not the raw ``~``/relative spelling.
    if tool_name == "Glob" and isinstance(args.get("pattern"), str) and args["pattern"]:
        args = dict(args)
        # ``pattern`` is resolved against the search root (``path``), which is
        # itself optional and may be ``~``/relative. Resolving against ``cwd``
        # alone let ``{path: ~, pattern: .interlock/*}`` read the protected
        # directory while looking like a project-relative glob.
        root = args.get("path")
        root = normalize_path(root, cwd) if isinstance(root, str) and root else cwd
        args["pattern"] = normalize_path(args["pattern"], root)
    normalized = normalize_args(args, cwd)
    # Provenance crosses the hook boundary the same way it crosses ``@guard``:
    # a call that copies text a previous tool returned carries that tool's
    # label, so a ``flow``/``block_origins`` rule sees the data path here too.
    common = dict(principal=agent, span_id=session_id, call_id=call_id, cwd=cwd,
                  origins=get_tracker().origins_for(normalized, span_id=session_id))
    if tool_name == "apply_patch" and isinstance(args.get("command"), str):
        targets = patch_targets(args["command"], cwd)
        if targets:
            return [SensorEvent(action=tool_name,
                                args={"command": args["command"], "file_path": t}, **common)
                    for t in targets]
    return [SensorEvent(action=tool_name, args=normalized, **common)]


def result_event(call: HookCall) -> SensorEvent:
    payload = strip_trust_labels(result_payload(call.result))
    return SensorEvent(action=call.tool_name, args=payload,
                       principal=call.agent, span_id=call.session_id,
                       call_id=call.call_id, phase="result", cwd=call.cwd,
                       origins=get_tracker().origins_for(payload, span_id=call.session_id))


# --- the decision path ----------------------------------------------------------


def combine(decisions: List[Decision]) -> Decision:
    """One decision for several events of one call: the first BLOCK, else the
    first ESCALATE, else the only MODIFY, else ALLOW. Rewrites of several
    events (a multi-file patch) cannot be applied to one call, so they block."""
    for d in decisions:
        if d.verdict == Verdict.BLOCK or d.verdict not in tuple(Verdict):
            return d
    for d in decisions:
        if d.verdict == Verdict.ESCALATE:
            return d
    rewrites = [d for d in decisions if d.verdict == Verdict.MODIFY]
    if len(rewrites) == 1 and len(decisions) == 1:
        return rewrites[0]
    if rewrites:
        return Decision.block("a rewrite of one target cannot be applied to a multi-file "
                              "patch: " + rewrites[0].reason, rewrites[0].policy_id,
                              attributed_to=rewrites[0].attributed_to)
    return Decision.allow()


def _same(value: Any) -> Any:
    return value


def _policy_artifact(engine: Any) -> Optional[str]:
    """The artifact sha256 when ``engine`` is a manifest-delivered policy.

    A local engine (``PolicyEngine``/``ScopedEngine``) has no artifact bytes,
    so the receipt field stays absent and local-only chains are unchanged.
    """
    if getattr(engine, "artifact_bytes", None) is None:
        return None
    sha = getattr(engine, "sha256", None)
    return sha if isinstance(sha, str) and sha else None


def run_hook(adapter: Adapter, payload: Dict[str, Any], engine: Any, *,
             enforcement: str = "blocking", reviews: Any = None,
             review_mode: str = "fallback", prompt_secrets: str = "block",
             stop_check: str = "block") -> Rendered:
    """Decide one hook invocation and render the agent's reply.

    ``reviews`` is a :class:`interlock.reviews.ReviewQueue`. With
    ``review_mode="fallback"`` (default) it settles escalations the agent
    can't ask about itself (Codex, Cursor file reads): the call is refused with
    a pending review id, and the identical retry runs once a human approves.
    ``"always"`` routes every escalation through the queue, ``"off"`` never.

    ``prompt_secrets`` and ``stop_check`` (``block``, ``warn`` or ``off``) set
    what a credential in the user's prompt and an unfinished stop do. Monitor
    mode never blocks, so there both ``block`` settings act as ``warn``.
    """
    for name, mode in (("prompt_secrets", prompt_secrets), ("stop_check", stop_check)):
        if mode not in CHECK_MODES:
            raise ValueError("{} must be one of {} (got {!r})".format(
                name, ", ".join(CHECK_MODES), mode))
    call = adapter.parse(payload)
    if call.kind == "ignore":
        return adapter.render(call, HookOutcome(Verdict.ALLOW))
    if call.kind in ("prompt", "stop"):
        mode = prompt_secrets if call.kind == "prompt" else stop_check
        if enforcement == "monitor" and mode == "block":
            mode = "warn"
        if call.kind == "prompt":
            return _decide_prompt(adapter, call, engine, mode)
        if mode == "off":
            return adapter.render_unchecked_stop(call, _lifecycle_summary(engine))
        return _decide_stop(adapter, call, engine, mode)
    if call.kind == "lifecycle":
        return adapter.render_lifecycle(call, _lifecycle_summary(engine))
    if call.kind == "failure":
        _record_failure(call, engine)
        return _decide_failure(adapter, call, engine, enforcement)
    if call.kind == "post":
        return _decide_result(adapter, call, engine, enforcement)
    return _decide_call(adapter, call, engine, enforcement, reviews, review_mode)


def _decide_call(adapter: Adapter, call: HookCall, engine: Any, enforcement: str,
                 reviews: Any = None, review_mode: str = "fallback") -> Rendered:
    started = time.perf_counter()
    decisions = []
    coverage_gap = None
    for event in call.events:
        decisions.append(engine.evaluate(event))
        # A tiered engine records how the last event was decided. When the
        # secondary was unavailable and the class policy is open, the primary
        # answered and the receipt says which class has no second opinion.
        last = getattr(engine, "last", None)
        if getattr(last, "coverage_gap", False):
            coverage_gap = getattr(last, "class_", None) or coverage_gap
    elapsed = int((time.perf_counter() - started) * 1_000_000)
    decision = combine(decisions)
    # The primary event is what the receipt digests and what an approver is
    # asked about, so it carries the arguments the call will run with - the
    # tool input plus any rewrite the decision carries.
    effective = dict(call.tool_input)
    if decision.modified_args:
        effective.update(decision.modified_args)
    # The receipt and any approver see the arguments as the call will run
    # them, but a reserved trust key still names no fact here.
    effective = strip_trust_labels(effective)
    primary = SensorEvent(action=call.tool_name, args=effective,
                          principal=call.agent, span_id=call.session_id,
                          call_id=call.call_id, cwd=call.cwd)
    epoch = epoch_of(engine, primary)
    artifact = _policy_artifact(engine)
    policy = decision.verdict if decision.verdict in tuple(Verdict) else Verdict.BLOCK

    def emit(*args, **kwargs):
        # Every decision receipt from this call carries the same coverage gap;
        # a branch that forgets it would make the report undercount.
        kwargs.setdefault("coverage_gap", coverage_gap)
        return emit_receipt(*args, **kwargs)

    if policy == Verdict.ALLOW:
        emit(primary, decision, policy_epoch=epoch, elapsed_us=elapsed,
             policy_artifact=artifact)
        return adapter.render(call, HookOutcome(Verdict.ALLOW))
    if enforcement == "monitor":
        emit(primary, decision, observed=True, policy_epoch=epoch, elapsed_us=elapsed,
             policy_artifact=artifact)
        return adapter.render(call, HookOutcome(Verdict.ALLOW, decision.reason,
                                                decision.policy_id, policy, observed=True,
                                                remediation=decision.remediation))

    outcome = HookOutcome(policy, decision.reason, decision.policy_id, policy,
                          modified_args=decision.modified_args,
                          remediation=decision.remediation)
    approval = None
    use_queue = reviews is not None and (review_mode == "always" or (
        review_mode == "fallback" and not call.can_ask))
    if policy == Verdict.ESCALATE and use_queue:
        from ..approval import make_request
        from ..reviews import binding_hash, pending_message

        request = make_request(primary, decision, epoch, effective_args=effective)
        review = reviews.lookup_or_file(
            binding_hash(request, bind_epoch=bool(getattr(engine, "epoch_is_stable", False))),
            request)
        if review.status == "approved" and reviews.claim(review.id):
            # A remote approval is stamped with the grant that released it;
            # a local approval keeps today's review-note shape. The lookup is
            # best-effort: an older queue without cloud_grants still runs.
            grant_id = None
            try:
                getter = getattr(reviews, "grant_for", None)
                if callable(getter):
                    grant_id = getter(review.id)
            except Exception:
                grant_id = None
            note = ("cloud:" + grant_id) if grant_id \
                else "approved:review " + review.id
            # The grants that authorised *that* one, oldest first. Recorded
            # only when the queue can name a chain; a direct plane grant, a
            # local approval and an older queue all stamp nothing.
            authority = None
            if grant_id:
                try:
                    walker = getattr(reviews, "grant_ancestry", None)
                    chain = walker(review.id) if callable(walker) else []
                except Exception:
                    chain = []
                if chain:
                    authority = "<".join("cloud:" + ancestor for ancestor in chain)
            if decision.modified_args:
                # The human saw and approved the rewritten call. Run that
                # rewrite - never the pre-rewrite arguments - or refuse.
                if not call.can_rewrite:
                    reason = (
                        "{} - the approval covers a rewritten call, and {}'s hooks cannot "
                        "apply a rewrite, so it is refused".format(decision.reason, adapter.title))
                    emit(primary, Decision(Verdict.BLOCK, reason, decision.policy_id,
                                           attributed_to=decision.attributed_to),
                         policy_epoch=epoch, elapsed_us=elapsed,
                         policy_verdict="ESCALATE", approval=note,
                         authority=authority, policy_artifact=artifact)
                    return adapter.render(call, HookOutcome(
                        Verdict.BLOCK, reason, decision.policy_id, Verdict.ESCALATE))
                emit(primary, Decision(Verdict.MODIFY, decision.reason,
                                       decision.policy_id, decision.modified_args,
                                       attributed_to=decision.attributed_to),
                     policy_epoch=epoch, elapsed_us=elapsed,
                     policy_verdict="ESCALATE", approval=note,
                     authority=authority, policy_artifact=artifact)
                return adapter.render(call, HookOutcome(
                    Verdict.MODIFY, decision.reason, decision.policy_id, Verdict.ESCALATE,
                    modified_args=decision.modified_args))
            emit(primary, Decision(Verdict.ALLOW, decision.reason, decision.policy_id,
                                   attributed_to=decision.attributed_to),
                 policy_epoch=epoch, elapsed_us=elapsed, policy_verdict="ESCALATE",
                 approval=note, authority=authority,
                 policy_artifact=artifact)
            return adapter.render(call, HookOutcome(Verdict.ALLOW))
        # ``pending_message`` already carries the queue's copy of the policy
        # hint, so drop this outcome's own copy to avoid showing it twice.
        outcome = replace(outcome, verdict=Verdict.BLOCK,
                          reason="{} - {}".format(decision.reason, pending_message(review)),
                          remediation=None)
        approval = ("pending:" if review.status == "pending" else "declined:") + review.id
    elif policy == Verdict.ESCALATE:
        if call.can_ask:
            approval = "delegated:" + adapter.name
        else:
            outcome = replace(outcome, verdict=Verdict.BLOCK, reason=(
                "{} - this needs a human decision, and {}'s hooks cannot ask for "
                "one here, so it is refused; run it yourself or adjust the policy".format(
                    decision.reason, adapter.title)))
    elif policy == Verdict.MODIFY:
        if not call.can_rewrite or not decision.modified_args:
            outcome = replace(outcome, verdict=Verdict.BLOCK, reason=(
                "{} - interlock would rewrite this call, and {}'s hooks cannot apply a "
                "rewrite, so it is refused".format(decision.reason, adapter.title)))
    elif policy != Verdict.BLOCK:
        outcome = replace(outcome, verdict=Verdict.BLOCK,
                          reason="unhandled verdict, denied fail-closed")
    enforced = Decision(outcome.verdict, outcome.reason, decision.policy_id,
                        decision.modified_args if outcome.verdict == Verdict.MODIFY else None,
                        attributed_to=decision.attributed_to,
                        remediation=decision.remediation)
    emit(primary, enforced, policy_epoch=epoch, elapsed_us=elapsed,
         policy_verdict=policy.name if outcome.verdict != policy else None,
         approval=approval, policy_artifact=artifact)
    return adapter.render(call, outcome)


def _record_result(call: HookCall, delivered: Any, inbound: Any) -> None:
    """Remember what the agent will read, so a later call that copies it
    carries this tool's label - and the taint label when *inbound* (the
    result as the tool returned it, before any rewrite) carried an injected
    instruction. Never called for a result that was withheld.

    The result is also labelled ``derived:`` for each origin its own input
    carried. A hook runs one process per event, so the call's PreToolUse
    memory is gone by now; the payload repeats the input, and its origins are
    recomputed from it. In a fresh process only the durable taint label is
    visible there, so ``derived:taint:injection`` is the derived label a hook
    host carries from one call to the next."""
    payload = result_payload(delivered)
    labels = [origin_for_tool(call.tool_name)]
    principal_label = origin_for_principal(call.agent)
    if principal_label is not None:
        labels.append(principal_label)
    tracker = get_tracker()
    labels = tainted_labels(labels, payload, inbound)
    # The input's origins exactly as PreToolUse computed them (call_events also
    # resolves a Glob pattern and splits a patch), so a fragment labelled at call
    # time is the fragment derived from here.
    origins: Dict[str, Any] = {}
    for event in call_events(call.agent, call.tool_name, dict(call.tool_input),
                             session_id=call.session_id, call_id=call.call_id or "",
                             cwd=call.cwd):
        for key, found in (event.origins or {}).items():
            origins[key] = tuple(dict.fromkeys(tuple(origins.get(key, ())) + tuple(found)))
    labels.extend(tracker.derived_from(origins))
    tracker.record(payload, labels, span_id=call.session_id)


def _decide_result(adapter: Adapter, call: HookCall, engine: Any, enforcement: str) -> Rendered:
    view, rebuild = adapter.result_view(call)
    # A result payload is model-influenced: the server's text can carry a
    # reserved key, which is data, never a trust fact.
    view = strip_trust_labels(view)
    event = SensorEvent(action=call.tool_name, args=view, principal=call.agent,
                        span_id=call.session_id, call_id=call.call_id, phase="result",
                        cwd=call.cwd,
                        origins=get_tracker().origins_for(view, span_id=call.session_id))
    started = time.perf_counter()
    # The payload repeats the call's input: a result rule's ``{"call": ...}``
    # reads it there (model-supplied, so trust keys are stripped first).
    with _facts.call_arguments(call.call_id, strip_trust_labels(call.tool_input)):
        decision = engine.evaluate(event)
    elapsed = int((time.perf_counter() - started) * 1_000_000)
    epoch = epoch_of(engine, event)
    artifact = _policy_artifact(engine)
    policy = decision.verdict if decision.verdict in tuple(Verdict) else Verdict.BLOCK
    if policy == Verdict.ALLOW:
        emit_receipt(event, decision, policy_epoch=epoch, elapsed_us=elapsed,
                     policy_artifact=artifact)
        _record_result(call, view, view)
        return adapter.render(call, HookOutcome(Verdict.ALLOW))
    able = {Verdict.BLOCK: call.can_block_result, Verdict.ESCALATE: call.can_block_result,
            Verdict.MODIFY: call.can_rewrite_result}.get(policy, call.can_block_result)
    if enforcement == "monitor" or not able:
        # The output already reached (or will reach) the agent: say what policy
        # wanted, and record that it was observed, not enforced.
        emit_receipt(event, decision, observed=True, policy_epoch=epoch, elapsed_us=elapsed,
                     policy_artifact=artifact)
        _record_result(call, view, view)
        return adapter.render(call, HookOutcome(Verdict.ALLOW, decision.reason,
                                                decision.policy_id, policy, observed=True,
                                                remediation=decision.remediation))
    verdict = Verdict.BLOCK if policy == Verdict.ESCALATE else policy
    outcome = HookOutcome(verdict, decision.reason, decision.policy_id, policy,
                          modified_result=rebuild(decision.modified_result)
                          if verdict == Verdict.MODIFY else decision.modified_result,
                          remediation=decision.remediation)
    emit_receipt(event, replace(decision, verdict=verdict), policy_epoch=epoch,
                 elapsed_us=elapsed,
                 policy_verdict=policy.name if verdict != policy else None,
                 policy_artifact=artifact)
    if verdict != Verdict.BLOCK:
        delivered = outcome.modified_result if verdict == Verdict.MODIFY else view
        _record_result(call, delivered, view)
    return adapter.render(call, outcome)


_DENIED_SIGNS = ("operation not permitted", "permission denied", "eperm", "eacces")


def _decide_failure(adapter: Adapter, call: HookCall, engine: Any,
                    enforcement: str) -> Rendered:
    """Judge a failed call's error text as model-visible output.

    A tool failure is shown to the agent as text, so it is the same indirect
    injection channel as a successful result. The outcome receipt is already
    written; this only withholds that text when a result-phase rule blocks it.
    """
    if not call.error:
        return "", "", 0
    event = SensorEvent(action=call.tool_name,
                        args={"error": call.error},
                        principal=call.agent, span_id=call.session_id,
                        call_id=call.call_id, phase="result", cwd=call.cwd)
    started = time.perf_counter()
    with _facts.call_arguments(call.call_id, strip_trust_labels(call.tool_input)):
        decision = engine.evaluate(event)
    elapsed = int((time.perf_counter() - started) * 1_000_000)
    epoch = epoch_of(engine, event)
    artifact = _policy_artifact(engine)
    policy = decision.verdict if decision.verdict in tuple(Verdict) else Verdict.BLOCK
    able = {Verdict.BLOCK: call.can_block_result,
            Verdict.ESCALATE: call.can_block_result,
            Verdict.MODIFY: call.can_rewrite_result}.get(policy, call.can_block_result)
    if policy == Verdict.ALLOW or enforcement == "monitor" or not able:
        if policy != Verdict.ALLOW:
            emit_receipt(event, decision, observed=True, policy_epoch=epoch,
                         elapsed_us=elapsed, policy_artifact=artifact)
        return "", "", 0
    verdict = Verdict.BLOCK if policy == Verdict.ESCALATE else policy
    emit_receipt(event, replace(decision, verdict=verdict), policy_epoch=epoch,
                 elapsed_us=elapsed,
                 policy_verdict=policy.name if verdict != policy else None,
                 policy_artifact=artifact)
    # ``_render_post`` is the result-withholding shape; the call is presented
    # as a post event so the adapter renders the withhold it already knows. A
    # MODIFY here rewrites the error the model would read: the rule saw
    # ``{"error": text}``, so the replacement is that text, not the wrapper
    # dict (which the adapter would otherwise render as its repr).
    replacement = decision.modified_result
    if isinstance(replacement, dict):
        text = replacement.get("error")
        replacement = text if isinstance(text, str) else replacement
    return adapter.render(replace(call, kind="post"),
                          HookOutcome(verdict, decision.reason, decision.policy_id,
                                      policy, modified_result=replacement))


def _record_failure(call: HookCall, engine: Any) -> None:
    text = (call.error or "").lower()
    enforcer = "os" if any(sign in text for sign in _DENIED_SIGNS) else "tool"
    event = SensorEvent(action=call.tool_name, args=strip_trust_labels(call.tool_input),
                        principal=call.agent, span_id=call.session_id, call_id=call.call_id)
    emit_receipt(event, Decision(Verdict.ALLOW, "tool failed"), policy_epoch=epoch_of(engine, event),
                 outcome="failed", enforcer=enforcer, phase="outcome",
                 policy_artifact=_policy_artifact(engine))


def _lifecycle_summary(engine: Any) -> str:
    size = len(engine) if hasattr(engine, "__len__") else None
    epoch = epoch_of(engine)
    return "policy active{}{}".format(
        " ({} rules)".format(size) if size is not None else "",
        ", epoch {}".format(epoch) if epoch else "")


# --- the user's prompt ----------------------------------------------------------

PROMPT_POLICY_ID = "prompt_secrets"


def prompt_credentials(text: Any) -> Dict[str, int]:
    """Credential kinds in the first :data:`MAX_PROMPT_SCAN` bytes of ``text``,
    counted by entity name: never a value, never where it was."""
    from ..masking import Masker

    if not isinstance(text, str) or not text:
        return {}
    head = text.encode("utf-8", "replace")[:MAX_PROMPT_SCAN].decode("utf-8", "ignore")
    counts: Dict[str, int] = {}
    # The entity tuple is never empty: an empty one would scan every entity,
    # personal data included.
    for entity, _start, _end in Masker().find(head, tuple(PROMPT_CREDENTIALS)):
        counts[entity] = counts.get(entity, 0) + 1
    return counts


def credential_summary(counts: Dict[str, int]) -> str:
    """``1 GitHub token, 2 private keys``: kinds and counts, never a value."""
    parts: List[str] = []
    for entity, (one, many) in PROMPT_CREDENTIALS.items():
        count = counts.get(entity, 0)
        if count:
            parts.append("{} {}".format(count, one if count == 1 else many))
    return ", ".join(parts)


def _decide_prompt(adapter: Adapter, call: HookCall, engine: Any, mode: str) -> Rendered:
    """Refuse (``block``) or flag (``warn``) a prompt that carries a credential.

    The reason and the receipt name kinds and counts only; the receipt's
    ``args_digest`` covers the prompt without storing it.
    """
    if mode == "off":
        return "", "", 0
    started = time.perf_counter()
    counts = prompt_credentials(call.prompt)
    elapsed = int((time.perf_counter() - started) * 1_000_000)
    if not counts:
        return "", "", 0
    found = credential_summary(counts)
    advice = ("rotate the credential, and pass it to the agent through an environment "
              "variable or a file the agent reads instead")
    event = SensorEvent(action="user_prompt", args={"prompt": call.prompt},
                        principal=call.agent, span_id=call.session_id, cwd=call.cwd)
    receipt = dict(phase="prompt", policy_epoch=epoch_of(engine), elapsed_us=elapsed,
                   policy_artifact=_policy_artifact(engine))
    if mode == "block":
        reason = ("prompt refused: it carries {}. The text is still in the local transcript "
                  "and history, so {}".format(found, advice))
        emit_receipt(event, Decision(Verdict.BLOCK, reason, PROMPT_POLICY_ID, masked=counts),
                     **receipt)
        return adapter.render(call, HookOutcome(Verdict.BLOCK, reason, PROMPT_POLICY_ID))
    reason = ("this prompt carries {} and was sent. It is in the local transcript and "
              "history, so {}".format(found, advice))
    emit_receipt(event, Decision(Verdict.ALLOW, reason, PROMPT_POLICY_ID, masked=counts),
                 observed=True, policy_verdict="BLOCK", **receipt)
    return adapter.render(call, HookOutcome(Verdict.ALLOW, reason, PROMPT_POLICY_ID,
                                            Verdict.BLOCK, observed=True))


# --- the agent stopping ---------------------------------------------------------

STOP_OBLIGATIONS_POLICY_ID = "stop_obligations"
STOP_PATCH_GATE_POLICY_ID = "stop_patch_gate"


def _decide_stop(adapter: Adapter, call: HookCall, engine: Any, mode: str) -> Rendered:
    """May the agent stop now? Not while an obligation it opened is still open,
    nor - under ``--patch-gate block`` - while its edits are unverified.

    ``block`` sends the agent back to work with the instruction as the reason;
    ``warn``, and any stop the agent is already making because a stop hook
    sent it back (``stop_hook_active``), lets it stop and tells the user
    instead, so a stuck agent is reported, not looped. Nothing open: silent.
    """
    from ..obligations import subject_of

    started = time.perf_counter()
    now = time.time()
    # The scope the obligations rule opened under: the same identity a
    # PreToolUse event of this session carries.
    scope = subject_of(SensorEvent(action="agent_stop", principal=call.agent,
                                   span_id=call.session_id))
    owed = _open_obligations(engine, scope, now)
    # The edits are the session's, not a subagent's: a read-only subagent
    # finishing must not be sent back to run the gate on work it never did.
    unverified = (None if call.event_name == "SubagentStop"
                  else _unverified_edits(engine, call.cwd))
    elapsed = int((time.perf_counter() - started) * 1_000_000)
    if not owed and unverified is None:
        return "", "", 0

    problems: List[str] = []
    found: List[str] = []
    todo: List[str] = []
    if owed:
        still = "; ".join(_still_required(status, now) for status in owed)
        problems.append(still)
        found.append("open obligations: " + still)
        todo.append("do what is still required, or tell the user why it cannot be done")
    if unverified is not None:
        root, why = unverified
        edits = "the edits in {} have not passed `interlock patch gate` ({})".format(root, why)
        problems.append(edits)
        found.append("unverified edits: " + edits)
        todo.append("run `interlock patch gate` there with the repo's test command "
                    "(`--test-cmd '...'` unless it is pytest) and fix what it reports")
    # The receipt digests what was found - action names and a flag - never
    # the agent's last message, which is model text.
    args: Dict[str, Any] = {
        "event": call.event_name,
        "obligations": [[s.obligation.when, s.obligation.then] for s in owed],
        "unverified_edits": unverified is not None,
    }
    agent_type = call.native.get("agent_type")
    if isinstance(agent_type, str) and agent_type:
        args["agent_type"] = agent_type
    event = SensorEvent(action="agent_stop", args=args, principal=call.agent,
                        span_id=call.session_id, cwd=call.cwd)
    policy_id = STOP_OBLIGATIONS_POLICY_ID if owed else STOP_PATCH_GATE_POLICY_ID
    receipt = dict(phase="stop", policy_epoch=epoch_of(engine), elapsed_us=elapsed,
                   policy_artifact=_policy_artifact(engine))
    if mode == "block" and not call.stop_hook_active:
        reason = "do not stop yet: {}. Before you finish, {}".format(
            "; ".join(problems), "; and ".join(todo))
        emit_receipt(event, Decision(Verdict.BLOCK, reason, policy_id), **receipt)
        return adapter.render(call, HookOutcome(Verdict.BLOCK, reason, policy_id))
    reason = "the agent stopped with " + " and ".join(found)
    emit_receipt(event, Decision(Verdict.ALLOW, reason, policy_id), observed=True,
                 policy_verdict="BLOCK", **receipt)
    return adapter.render(call, HookOutcome(Verdict.ALLOW, reason, policy_id, Verdict.BLOCK,
                                            observed=True))


def _still_required(status: Any, now: float) -> str:
    """``after `deploy`, `approve` is still required (opened 4 min ago, due in 6 min)``."""
    left = status.required_by - now
    due = "due in {}".format(_span(left)) if left >= 0 else "overdue by {}".format(_span(-left))
    return "after `{}`, `{}` is still required (opened {} ago, {})".format(
        status.obligation.when, status.obligation.then, _span(now - status.opened_at), due)


def _span(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 60:
        return "{} s".format(int(seconds))
    if seconds < 3600:
        return "{} min".format(int(round(seconds / 60.0)))
    hours, rest = divmod(int(round(seconds / 60.0)), 60)
    return "{} h {} min".format(hours, rest) if rest else "{} h".format(hours)


def _open_obligations(engine: Any, scope: str, now: float) -> List[Any]:
    """Every opening an ``obligations`` rule of ``engine`` still holds for ``scope``.

    A rule built in code carries the query as ``open_for``. A policy file's
    rules are wrapped (label, scope, ceiling), and a wrapper drops that
    attribute, so a declarative rule is found by its id in the engine's
    documents and asked through the same read-only query. An engine with no
    local rules (a sidecar) has nothing to ask: the stop is allowed.
    """
    from ..detectors.obligations import open_obligations

    rules = _local_rules(engine)
    if not rules:
        return []
    specs = _obligation_specs(getattr(_local_engine(engine), "documents", None))
    found: List[Any] = []
    seen = set()
    for rule in rules:
        try:
            query = getattr(rule, "open_for", None)
            if callable(query):
                statuses = query(scope, now)
            else:
                spec = specs.get(getattr(rule, "policy_id", None))
                if spec is None:
                    continue
                statuses = open_obligations(spec.get("state"), spec.get("require"), scope, now)
        except Exception:  # a stop check that cannot see an obligation lets the run stop
            continue
        for status in statuses:
            key = (status.obligation.when, status.obligation.then, status.opened_at)
            if key not in seen:
                seen.add(key)
                found.append(status)
    return sorted(found, key=lambda status: status.opened_at)


def _local_engine(engine: Any) -> Any:
    """The engine holding the rules, through the patch gate and kill wrappers."""
    for _ in range(8):
        if engine is None or isinstance(getattr(engine, "_rules", None), list):
            return engine
        engine = getattr(engine, "inner", None)
    return None


def _local_rules(engine: Any) -> List[Any]:
    local = _local_engine(engine)
    rules = getattr(local, "_rules", None) if local is not None else None
    return list(rules) if isinstance(rules, list) else []


def _obligation_specs(documents: Any) -> Dict[str, Dict[str, Any]]:
    """Rule id -> ``with`` for each ``obligations`` detector rule; the first id wins,
    as it does when the documents are compiled. A document's ``disable`` list
    removes the rules it names from the documents before it, so a child that
    disables an inherited rule and redefines the id is read with its own ``with``
    (and therefore its own ledger)."""
    specs: Dict[str, Dict[str, Any]] = {}
    for doc in documents if isinstance(documents, list) else []:
        disabled = doc.get("disable") if isinstance(doc, dict) else None
        for rule_id in disabled if isinstance(disabled, list) else []:
            if isinstance(rule_id, str):
                specs.pop(rule_id, None)
        raw_rules = doc.get("rules") if isinstance(doc, dict) else None
        for raw in raw_rules if isinstance(raw_rules, list) else []:
            if not isinstance(raw, dict) or not isinstance(raw.get("detector"), str):
                continue
            name = raw["detector"].rsplit(":", 1)[-1].rsplit(".", 1)[-1]
            rule_id, spec = raw.get("id"), raw.get("with")
            if name == "obligations" and isinstance(rule_id, str) and isinstance(spec, dict):
                specs.setdefault(rule_id, spec)
    return specs


def _unverified_edits(engine: Any, cwd: Any) -> Optional[Tuple[str, str]]:
    """``(repo root, why)`` when the patch gate is in ``block`` mode and the
    work tree at ``cwd`` holds code edits no passing gate record covers.

    Outside a git work tree, with no ``cwd``, or when git does not answer
    inside :data:`STOP_GIT_DEADLINE`, the answer is None: the stop goes ahead.
    """
    gate = _patch_gate_of(engine)
    if gate is None or getattr(gate, "mode", None) != "block":
        return None
    if not isinstance(cwd, str) or not os.path.isdir(cwd):
        return None
    return _bounded(lambda: _edits_unverified(cwd, getattr(gate, "gates_dir", None),
                                              getattr(gate, "key_path", None)),
                    STOP_GIT_DEADLINE)


def _patch_gate_of(engine: Any) -> Any:
    from ..patch_gate import PatchGateEvaluator

    for _ in range(8):
        if engine is None or isinstance(engine, PatchGateEvaluator):
            return engine
        engine = getattr(engine, "inner", None)
    return None


def _edits_unverified(cwd: str, gates_dir: Optional[str],
                      key_path: Optional[str]) -> Optional[Tuple[str, str]]:
    # ``_full_diff_text`` is the diff the gate itself judges: git's, plus the
    # untracked files an agent's patch usually adds.
    from ..patch_gate import (PASS, _full_diff_text, default_base, diff_digest,
                              is_artifact_path, parse_diff, read_record, repo_root,
                              resolve_ref)

    root = repo_root(cwd)
    if root is None:
        return None
    text = _full_diff_text(root, default_base(root), None)
    if not text.ok:
        return None
    diff = parse_diff(text.out)
    # The gate's own non-code rule: a diff that touches no code and no test
    # (docs, prose, images) cannot change behaviour.
    if not any(not is_artifact_path(f.path) for f in diff.code + diff.tests):
        return None
    record = read_record(root, gates_dir, key_path)
    if record is None:
        return root, "no signed gate record covers this working tree"
    if record.get("verdict") != PASS:
        return root, "the latest gate run failed"
    # A record is bound to the base it was judged against, which need not be
    # the default one (``--base HEAD~1``).
    base = record.get("base")
    if isinstance(base, str) and base and diff_digest(root, base) == record.get("diff_sha256"):
        return None
    # A record made for committed work (``head`` is a revision) still covers the
    # tree when HEAD is that revision and nothing that is code or a test has
    # changed since, e.g. only an untracked scratch note was added.
    head = record.get("head")
    if isinstance(head, str) and head not in ("", "WORKTREE"):
        try:
            current = resolve_ref(root, "HEAD")
        except Exception:
            current = None
        if current and current == resolve_ref(root, head):
            since = _full_diff_text(root, current, None)
            if since.ok:
                later = parse_diff(since.out)
                if not any(not is_artifact_path(f.path) for f in later.code + later.tests):
                    return None
    return root, "the recorded pass covers a different diff"


def _bounded(work: Callable[[], Any], seconds: float) -> Any:
    """``work()``, or None when it raises or is still running after ``seconds``."""
    box: List[Any] = []

    def run() -> None:
        try:
            box.append(work())
        except Exception:
            box.append(None)

    thread = threading.Thread(target=run, name="interlock-stop-check", daemon=True)
    thread.start()
    thread.join(seconds)
    return box[0] if box else None


# --- settings files -------------------------------------------------------------


def read_json(path: str) -> Dict[str, Any]:
    """A settings file as a dict; a missing file is empty, a malformed one raises."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        return {}
    if not text.strip():
        return {}
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("{} is not a JSON object".format(path))
    return data


def write_json(path: str, data: Dict[str, Any]) -> str:
    """Write a settings file atomically, keeping its mode; return the text."""
    import tempfile

    text = json.dumps(data, indent=2) + "\n"
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    mode = None
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".interlock-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return text


#: Substring that marks a hook command as interlock's own.
COMMAND_MARKER = "interlock hook --agent"


def is_ours(command: Any) -> bool:
    return isinstance(command, str) and COMMAND_MARKER in command


def merge_command_hooks(hooks: Dict[str, Any], events: Dict[str, Optional[str]],
                        command: str, timeout: Optional[int] = None,
                        with_type: bool = True) -> Dict[str, Any]:
    """Add (or replace) interlock's entry under each event, keeping others.

    ``events`` maps an event name to its matcher (None: no matcher key).
    """
    out = dict(hooks)
    for event, matcher in events.items():
        entries = [e for e in out.get(event, []) if isinstance(e, dict)]
        kept = []
        for entry in entries:
            inner = [h for h in entry.get("hooks", []) if not (isinstance(h, dict) and is_ours(h.get("command")))]
            if is_ours(entry.get("command")):
                continue
            if "hooks" in entry and not inner:
                continue
            if "hooks" in entry:
                entry = dict(entry, hooks=inner)
            kept.append(entry)
        hook: Dict[str, Any] = {"command": command}
        if with_type:
            hook = {"type": "command", "command": command}
        if timeout is not None:
            hook["timeout"] = timeout
        entry: Dict[str, Any] = {"hooks": [hook]}
        if matcher is not None:
            entry = {"matcher": matcher, "hooks": [hook]}
        kept.append(entry)
        out[event] = kept
    return out


def remove_command_hooks(hooks: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            out[event] = entries
            continue
        kept = []
        for entry in entries:
            if not isinstance(entry, dict):
                kept.append(entry)
                continue
            if is_ours(entry.get("command")):
                continue
            if "hooks" in entry:
                inner = [h for h in entry["hooks"] if not (isinstance(h, dict) and is_ours(h.get("command")))]
                if not inner:
                    continue
                entry = dict(entry, hooks=inner)
            kept.append(entry)
        if kept:
            out[event] = kept
    return out


def find_command(hooks: Any) -> Optional[str]:
    if not isinstance(hooks, dict):
        return None
    for entries in hooks.values():
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            if is_ours(entry.get("command")):
                return entry["command"]
            for hook in entry.get("hooks", []) if isinstance(entry.get("hooks"), list) else []:
                if isinstance(hook, dict) and is_ours(hook.get("command")):
                    return hook["command"]
    return None
