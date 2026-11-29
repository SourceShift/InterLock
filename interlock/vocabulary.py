"""One action vocabulary: what a call *means*, shared by every detector.

:mod:`interlock.actions` reconciles *spellings*: ``http.fetch`` and
``http_fetch`` are one action. This module reconciles *meaning* on top of it:
``send_email``, ``gmail.sendMessage`` and ``slack_post`` are all a message
leaving the host, and a rule that asks "is this call sending data somewhere?"
should not need its own list of every tool that does. Every lookup goes through
:func:`interlock.actions.canonical_action` first, so a spelling variant always
lands on the same entry.

**Classes** are dotted lowercase ids, and a class's ancestors are its dotted
prefixes: ``egress.network.message`` is inside ``egress.network``, which is
inside ``egress``. :data:`CLASSES` maps each id to a one-line description. An
action may belong to several classes (``write`` is both ``write.file`` and
``egress.sink``). An action no layer names is in the reserved class
``unclassified``, so a policy can escalate the tools nobody has classified yet.

**Layers.** A lookup consults these layers, unioned:

- the *built-in* layer, this module's table, which never changes;
- the *policy* layer, the ``"vocabulary"`` section of the running policy file,
  replaced whole by every successful :func:`~interlock.policy.declarative.load_policy_file`
  (or :func:`replace_policy_layer`) and left in force by a failed one;
- the *API* layer, filled by :func:`register` and :func:`classify_listing`;
- the *engine* layer: while a declarative policy evaluates, its own
  ``"vocabulary"`` is in force for that evaluation only (see :func:`scoped`).
  That is how a policy compiled by :func:`~interlock.policy.declarative.load_policy`
  classifies its tools for its own rules - its ``class`` conditions and the
  detectors it runs - without touching any other engine or the process: a
  linter, a compile or a replay that loads a document leaves every other
  caller's classes as they were.

A membership is only ever added: no layer can take an action out of a class
another layer put it in. Writers serialise on a module ``RLock``; each write
rebuilds one merged index (action -> classes, ancestors included) and swaps the
reference, so :func:`in_class` - which every egress detector calls on every
event - is one ``canonical_action`` and a dict lookup or two, with no lock.

**What is deliberately not here.** The coding-agent fetch tools (``web_fetch``,
``webfetch``) sit directly in ``egress`` and not in ``egress.network``: putting
them where the egress detectors look would change the coding-agent pack's
verdicts, which is its own decision. A policy that wants them scanned maps them
with ``"vocabulary": {"web_fetch": "egress.network.http"}``.
"""
from __future__ import annotations

import contextvars
import difflib
import threading
from contextlib import contextmanager
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, Iterable, Iterator, Mapping, Optional, Set, Tuple

from .actions import (
    NODE_EGRESS_ACTIONS,
    NODE_EXECUTION_ACTIONS,
    NODE_READ_ACTIONS,
    NODE_WRITE_ACTIONS,
    CanonicalActionSet,
    canonical_action,
    canonical_actions,
)

#: The reserved class of an action no layer names. Valid in a query, never as
#: a target: an action cannot be both classified and unclassified.
UNCLASSIFIED = "unclassified"

#: Every class id, mapped to what belongs in it. Ancestors are dotted prefixes.
CLASSES: Mapping[str, str] = MappingProxyType({
    "egress": "moves data out of the process",
    "egress.network": "sends data over the network to another host",
    "egress.network.http": "an HTTP request or another network fetch",
    "egress.network.message": "delivers a message: email, chat, a webhook or a notification",
    "egress.network.upload": "transfers a file or an object to remote storage",
    "egress.sink": "writes a payload to a log or a file that outlives the call",
    "egress.output": "hands a result back out: a response, an output or a tool result",
    "read": "reads local state without changing it",
    "read.file": "reads a file's contents",
    "execute": "runs code or a program",
    "execute.shell": "runs a shell command or spawns a process",
    "write": "changes local state",
    "write.file": "creates or changes a file",
    "write.delete": "deletes a file or other state",
    "payment": "moves money",
    "llm": "calls a language model, or a tool that acts under the operator's model grant",
    UNCLASSIFIED: "no layer names this action",
})

#: Deleting is a write too, but it has its own class: the Node client's
#: deleting file effects go there rather than into ``write.file``.
_DELETES = (
    "delete_file", "remove_file", "fs_rm", "fs_unlink", "fs_rmdir", "unlink",
    "rm", "rmdir", "delete",
)

#: The built-in layer, class -> names. Names are canonicalised when the index
#: is built, so they are written here the way a reader searches for them.
_BUILTIN_TABLE: Mapping[str, Iterable[str]] = {
    # The coding-agent fetch tools: egress, but not where the egress detectors
    # look (see the module docstring).
    "egress": ("web_fetch", "webfetch"),
    "egress.network.http": (
        "fetch", "http_fetch", "http_get", "http_post", "http_put", "http_patch",
        "http_delete", "http_request", "request", "net_fetch", "curl", "wget",
        "download", "browser_fetch", "httpserver",
    ) + tuple(NODE_EGRESS_ACTIONS),
    "egress.network.message": (
        "send", "send_email", "email", "sendmail", "smtp_send", "send_mail",
        "email_send", "mail", "gmail_send", "gmail_send_message",
        "outlook_send_mail", "slack_post", "slack_post_message",
        "slack_chat_post_message", "chat_post_message", "post_message",
        "send_message", "teams_send_message", "discord_send_message",
        "post_webhook", "webhook", "publish_message", "notify_external",
        "sns_publish",
    ),
    "egress.network.upload": ("upload",),
    "egress.sink": ("log", "write"),
    "egress.output": ("output", "respond", "return", "tool_result"),
    # Listing, searching and metadata: a read, but not of one file's contents.
    "read": (
        "fs_stat", "stat", "ls", "list_dir", "list_files", "glob", "grep",
        "search_files",
    ),
    "read.file": (
        "read_file", "read", "open", "cat", "load_file", "load", "fs_read",
        "get_file", "fetch_file", "readlines", "slurp", "head", "tail", "view",
        "read_text_file",
    ) + tuple(NODE_READ_ACTIONS),
    "execute.shell": (
        "bash", "run_shell", "shell", "sh", "exec", "spawn", "terminal",
        "child_process_exec", "child_process_exec_file", "child_process_spawn",
        "execute_shell", "run_command",
    ) + tuple(NODE_EXECUTION_ACTIONS),
    "write.file": (
        "write_file", "edit_file", "notebook_edit", "write_text_file",
        "apply_patch", "local_tool", "edit", "write", "multi_edit", "todo_write",
    ) + tuple(NODE_WRITE_ACTIONS.difference(_DELETES)),
    "write.delete": _DELETES,
    "payment": (
        "payment", "charge", "purchase", "pay", "transfer", "refund",
        "create_payment", "stripe_charge",
    ),
    "llm": (
        "llm_call", "model_call", "completion", "chat_completion", "inference",
        "anthropic_messages", "openai_chat", "web_search", "task",
    ),
}

_UNCLASSIFIED_SET: FrozenSet[str] = frozenset({UNCLASSIFIED})


def _ancestors(cls: str) -> FrozenSet[str]:
    parts = cls.split(".")
    return frozenset(".".join(parts[:end]) for end in range(1, len(parts) + 1))


#: Class -> the class and every ancestor, precomputed for the index build.
_CLOSURE: Mapping[str, FrozenSet[str]] = MappingProxyType(
    {cls: _ancestors(cls) for cls in CLASSES}
)

Layer = Dict[str, FrozenSet[str]]


def _layer_from_table(table: Mapping[str, Iterable[str]]) -> Layer:
    layer: Dict[str, Set[str]] = {}
    for cls, names in table.items():
        for name in canonical_actions(names):
            layer.setdefault(name, set()).add(cls)
    return {name: frozenset(classes) for name, classes in layer.items()}


def _index_of(*layers: Mapping[str, FrozenSet[str]]) -> Layer:
    merged: Dict[str, Set[str]] = {}
    for layer in layers:
        for name, classes in layer.items():
            bucket = merged.setdefault(name, set())
            for cls in classes:
                bucket.update(_CLOSURE[cls])
    return {name: frozenset(classes) for name, classes in merged.items()}


_BUILTIN: Mapping[str, FrozenSet[str]] = MappingProxyType(_layer_from_table(_BUILTIN_TABLE))
_BUILTIN_INDEX: Mapping[str, FrozenSet[str]] = MappingProxyType(_index_of(_BUILTIN))

#: Serialises writes to the policy and API layers and the index swap. An
#: ``RLock``, as ``TOOL_SCHEMAS`` uses, so a writer may call another writer.
_lock = threading.RLock()
_policy: Layer = {}
_api: Layer = {}
#: The merged index readers use. Rebuilt and rebound whole under ``_lock``,
#: never mutated in place, so a lock-free read always sees a complete index.
_index: Mapping[str, FrozenSet[str]] = _BUILTIN_INDEX


#: The engine layer in force for the current evaluation, ancestors included, or
#: None outside one. A context variable, so each thread (and each task) sees
#: only the policy it is evaluating.
_scope: "contextvars.ContextVar[Optional[Mapping[str, FrozenSet[str]]]]" = (
    contextvars.ContextVar("interlock_vocabulary_scope", default=None))


def _rebuild() -> None:
    global _index
    _index = _index_of(_BUILTIN, _policy, _api)


def _found(name: str) -> Optional[FrozenSet[str]]:
    """Every class *name* (already canonical) is in across the layers, or None."""
    found = _index.get(name)
    scope = _scope.get()
    if scope is None:
        return found
    extra = scope.get(name)
    if extra is None:
        return found
    return extra if found is None else found | extra


# --- checking class ids ----------------------------------------------------------


def _unknown(cls: Any) -> str:
    close = difflib.get_close_matches(cls, sorted(CLASSES), n=1) if isinstance(cls, str) else []
    return "unknown class {!r}{}".format(
        cls, " (did you mean {!r}?)".format(close[0]) if close else "")


def check_class(cls: Any) -> str:
    """Return *cls* if it is a class id, or raise ``ValueError`` naming the
    closest one. ``"unclassified"`` is valid: it is a class a query may ask
    about."""
    if not isinstance(cls, str) or cls not in CLASSES:
        raise ValueError(_unknown(cls))
    return cls


def _check_target(cls: Any) -> str:
    """A class an action may be put in: any class but ``unclassified``."""
    check_class(cls)
    if cls == UNCLASSIFIED:
        raise ValueError(
            "'unclassified' is reserved for actions no layer names; "
            "it cannot be assigned")
    return cls


# --- lookups ---------------------------------------------------------------------


def classes_of(action: object) -> FrozenSet[str]:
    """Every class *action* belongs to, ancestors included.

    An action no layer names, and a non-string or empty one, returns
    ``frozenset({"unclassified"})``. Never raises.
    """
    found = _found(canonical_action(action))
    return _UNCLASSIFIED_SET if found is None else found


def in_class(action: object, *classes: str) -> bool:
    """Whether *action* belongs to any of *classes*, or to a descendant of one.

    ``in_class(x, "unclassified")`` is true exactly when no layer names ``x``.
    This is the membership test the egress detectors make on every event, so it
    is a dict lookup and never raises: an unknown class id, or a value that is
    not a class id at all, simply matches nothing.
    """
    found = _found(canonical_action(action))
    if found is None:
        return UNCLASSIFIED in classes
    try:
        return not found.isdisjoint(classes)
    except TypeError:  # an unhashable "class" in the query
        return False


def members(cls: str) -> CanonicalActionSet:
    """The actions currently in *cls* or a descendant, across every layer.

    A snapshot, for docs, tests and backwards-compatible constants; a rule
    should ask :func:`in_class` at evaluate time instead. ``unclassified``
    cannot be enumerated and returns an empty set. An unknown class raises
    ``ValueError`` naming the closest one.
    """
    check_class(cls)
    index = _index
    scope = _scope.get() or {}
    return CanonicalActionSet(
        name for layer in (index, scope) for name, classes in layer.items() if cls in classes)


def builtin_members(*classes: str) -> CanonicalActionSet:
    """The built-in layer's members of any of *classes* (or a descendant).

    What a detector's module-level constant is built from: it ignores the
    policy and API layers, so the constant is the same in every process no
    matter what was registered before the module was imported.
    """
    for cls in classes:
        check_class(cls)
    wanted = frozenset(classes)
    return CanonicalActionSet(
        name for name, found in _BUILTIN_INDEX.items() if not found.isdisjoint(wanted)
    )


# --- the API layer ---------------------------------------------------------------


def register(action: str, cls: str) -> None:
    """Add *action* to *cls* in the API layer.

    Additive and idempotent: registering a membership that exists is a no-op,
    and registering never removes one. The action name is canonicalised. An
    unknown class raises ``ValueError`` naming the closest one;
    ``"unclassified"`` cannot be assigned, and an empty or non-string action is
    refused too.
    """
    name = canonical_action(action)
    if not name:
        raise ValueError("an action name must be a non-empty string, got {!r}".format(action))
    _check_target(cls)
    with _lock:
        current = _api.get(name, frozenset())
        if cls in current:
            return
        _api[name] = current | {cls}
        _rebuild()


def _hint(obj: Any, key: str) -> Any:
    """Read *key* from a mapping or an object's attribute; None when absent."""
    if obj is None:
        return None
    try:
        if isinstance(obj, Mapping):
            return obj.get(key)
        return getattr(obj, key, None)
    except Exception:  # a hostile __getattr__ or mapping is a missing hint
        return None


def classify_listing(tools: Any) -> Dict[str, FrozenSet[str]]:
    """Register memberships from an MCP ``tools/list`` result's explicit hints.

    *tools* is the listing's list of tools (dicts, or objects with ``name`` and
    ``annotations`` attributes), or the result itself carrying them under
    ``tools``. Only an explicit ``true`` counts, and a hint may only add
    scrutiny:

    - ``openWorldHint: true`` puts the tool in ``egress.network``;
    - ``destructiveHint: true``, unless ``readOnlyHint`` is also true, puts it
      in ``write.delete``;
    - ``readOnlyHint: true`` adds nothing and removes nothing;
    - an absent hint is not read as its protocol default.

    Returns the canonical name of each tool it registered, with the classes
    from its hints. A malformed entry is skipped; this never raises.
    """
    listing = _hint(tools, "tools") if not isinstance(tools, (list, tuple)) else tools
    if not isinstance(listing, (list, tuple)):
        return {}
    registered: Dict[str, FrozenSet[str]] = {}
    for entry in listing:
        name = _hint(entry, "name")
        if not isinstance(name, str) or not canonical_action(name):
            continue
        annotations = _hint(entry, "annotations")
        found: Set[str] = set()
        if _hint(annotations, "openWorldHint") is True:
            found.add("egress.network")
        if (_hint(annotations, "destructiveHint") is True
                and _hint(annotations, "readOnlyHint") is not True):
            found.add("write.delete")
        if not found:
            continue
        for cls in sorted(found):
            register(name, cls)
        key = canonical_action(name)
        registered[key] = registered.get(key, frozenset()) | frozenset(found)
    return registered


# --- the policy layer ------------------------------------------------------------


def compile_layer(mapping: Any) -> Dict[str, FrozenSet[str]]:
    """Validate a ``{action: class | [classes]}`` map into a layer.

    Keys are canonicalised (two spellings of one action merge). Raises
    ``ValueError`` naming the first problem: a map that is not one, an empty or
    non-string action, a value that is not a class or a non-empty list of them,
    an unknown class (with the closest one), or ``unclassified``.
    """
    if not isinstance(mapping, Mapping):
        raise ValueError("'vocabulary' must map an action name to a class or a list of classes")
    layer: Dict[str, FrozenSet[str]] = {}
    for action, value in mapping.items():
        name = canonical_action(action)
        if not name:
            raise ValueError("vocabulary key {!r} is not an action name".format(action))
        if isinstance(value, str):
            wanted: Tuple[Any, ...] = (value,)
        elif isinstance(value, (list, tuple, set, frozenset)) and value:
            wanted = tuple(value)
        else:
            raise ValueError(
                "vocabulary[{!r}] must be a class or a non-empty list of classes".format(action))
        for cls in wanted:
            try:
                _check_target(cls)
            except ValueError as exc:
                raise ValueError("vocabulary[{!r}]: {}".format(action, exc)) from None
        layer[name] = layer.get(name, frozenset()) | frozenset(wanted)
    return layer


def replace_policy_layer(mapping: Optional[Mapping[str, Any]]) -> None:
    """Replace the whole policy layer with *mapping* (None or ``{}`` clears it).

    What a successful :func:`~interlock.policy.declarative.load_policy_file`
    calls; :func:`~interlock.policy.declarative.load_policy` does not. The map
    is validated first, so a bad one raises ``ValueError`` and the layer in
    force is untouched.
    """
    layer = compile_layer(mapping) if mapping else {}
    global _policy
    with _lock:
        _policy = layer
        _rebuild()


def closed(layer: Optional[Mapping[str, Any]]) -> Mapping[str, FrozenSet[str]]:
    """*layer* - a ``{action: class | [classes]}`` map, validated by
    :func:`compile_layer` - with every class's ancestors added: the form
    :func:`scoped` puts in force. Build it once and reuse it."""
    return MappingProxyType(_index_of(compile_layer(layer))) if layer else MappingProxyType({})


def _enter(index: Mapping[str, FrozenSet[str]]) -> "contextvars.Token[Any]":
    """Put a :func:`closed` layer in force; hand the token to :func:`_exit`."""
    return _scope.set(index)


def _exit(token: "contextvars.Token[Any]") -> None:
    _scope.reset(token)


@contextmanager
def scoped(layer: Optional[Mapping[str, Any]]) -> Iterator[None]:
    """Put *layer* in force as the engine layer for the ``with`` block only.

    *layer* is a ``{action: class | [classes]}`` map (validated: a bad one
    raises ``ValueError`` before the block runs) or what :func:`closed`
    returned. Nested blocks replace, not stack: the innermost policy is the one
    evaluating. A declarative policy does this around each evaluation; use it
    to ask what a policy's map makes of an action without installing it::

        with vocabulary.scoped(engine.vocabulary):
            vocabulary.classes_of("acme_mailer")
    """
    token = _enter(closed(layer))
    try:
        yield
    finally:
        _exit(token)


def _snapshot() -> Tuple[Layer, Layer]:
    """The policy and API layers, for a test to restore afterwards."""
    with _lock:
        return dict(_policy), dict(_api)


def _restore(state: Tuple[Layer, Layer]) -> None:
    """Put back layers captured by :func:`_snapshot`."""
    global _policy, _api
    with _lock:
        _policy, _api = dict(state[0]), dict(state[1])
        _rebuild()


__all__ = [
    "CLASSES",
    "UNCLASSIFIED",
    "builtin_members",
    "check_class",
    "classes_of",
    "classify_listing",
    "closed",
    "compile_layer",
    "in_class",
    "members",
    "register",
    "replace_policy_layer",
    "scoped",
]
