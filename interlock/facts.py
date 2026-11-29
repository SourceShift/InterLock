"""Facts: questions a policy rule may ask a source the operator registered.

A business invariant often needs something the event does not carry: who owns
order ``ORD-1``, what the order cost, whether a customer is on hold. A
declarative rule asks with a ``fact`` condition (see
:mod:`interlock.policy.declarative`)::

    {"not": {"fact": "order_owner", "of": {"arg": "order_id"},
             "eq": {"field": "principal"}}}

and the answer comes from one of two places, first match wins:

- the *API* layer: a callable registered with :func:`register_fact`, called as
  ``fn(*operands)``;
- the *policy* layer: a static table a policy declares under ``"facts"``,
  ``{"order_owner": {"table": {"ORD-1": "acme/agent1"}}}``, looked up by its
  one string operand. Like a policy's vocabulary and contracts, the tables
  belong to the engine that loaded them and are in force only while it
  evaluates (see :func:`scoped`); no load publishes them.

A registered callable therefore wins over a table of the same name;
:func:`shadowed` names the tables that lose, and ``interlock policy check
--json`` reports them as ``facts_shadowed``.

**Answers.** :func:`lookup` returns an :class:`Answer` whose ``status`` is one
of :data:`ANSWERED`, :data:`NO_ANSWER` (the callable returned ``None``, or the
table has no row), :data:`UNREGISTERED`, :data:`FAILED` (the callable raised;
``detail`` is the exception's type name, never its message),
:data:`TIMED_OUT` or :data:`BAD_OPERAND` (a table asked with anything but one
string). The first two are answers; a rule that gets any other one is
*unresolved* and escalates. An answer is compared and dropped: it is never
written into a receipt, a reason or a log line.

**Timeouts.** A callable runs on a daemon worker thread, and :func:`lookup`
stops waiting after its ``timeout_s``. The thread is *abandoned, not killed*:
Python cannot stop a thread, so a lookup that hangs keeps its thread (and
whatever it holds) until it returns on its own. Once
:data:`MAX_ABANDONED` lookups of one fact are still running after their
timeout, the next lookup of that fact times out at once instead of starting
another thread. The count belongs to the name, so registering the fact again
does not reset it. The worker runs in a copy of the caller's context, so the
callable sees the span and principal of the call being judged.

**Memoised per event.** Inside :func:`memoized` - a declarative engine opens it
around each evaluation - one fact asked with the same operands is called
once, whatever it answered, so two rules on one fact never wait twice. The
memo lives for the block only and each thread or task keeps its own.

**The call a result answers.** A result-phase rule may read the arguments of
the call its result answers (``{"call": "amount"}``). The interception site
says what they were with :func:`call_arguments` while the engine judges the
result; :func:`arguments_of` returns them for an event with the same
``call_id``, and None otherwise. An in-process site holds a call's arguments
only once something has asked for them with :func:`hold_call_arguments` - a
declarative policy does when it compiles a ``{"call": ...}`` reference - so a
process whose rules never read their call copies and holds nothing.
"""
from __future__ import annotations

import contextvars
import copy
import inspect
import json
import math
import re
import threading
from contextlib import contextmanager
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Tuple

#: The fact had an answer, or had none (``None``, or no row in its table).
ANSWERED = "answered"
NO_ANSWER = "no answer"
#: No callable is registered and no table in force carries the name.
UNREGISTERED = "is not registered"
#: The callable raised; :attr:`Answer.detail` is the exception's type name.
FAILED = "failed"
#: The callable did not return within its ``timeout_s``.
TIMED_OUT = "timed out"
#: A table was asked with anything but exactly one string operand.
BAD_OPERAND = "takes one string operand from its table"

#: The statuses a rule can compare; any other one leaves the rule unresolved.
RESOLVED = frozenset({ANSWERED, NO_ANSWER})

#: Lookups of one fact still running after their timeout; past this many, a
#: new lookup of that fact times out without starting a thread.
MAX_ABANDONED = 16

#: What a fact may be called: the characters of a rule id.
_NAME = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
#: The keys a policy's fact declaration may carry.
_TABLE_KEYS = frozenset({"table", "description"})


class Answer(NamedTuple):
    """What one lookup came back with. ``value`` is set only when answered."""

    status: str
    value: Any = None
    detail: str = ""

    @property
    def resolved(self) -> bool:
        return self.status in RESOLVED

    def missing(self, name: str) -> str:
        """What was missing, for an unresolved reason: names, never values."""
        if self.status == FAILED:
            return "fact {} failed ({})".format(name, self.detail or "error")
        return "fact {} {}".format(name, self.status)


class _Hung:
    """How many lookups of one fact are still running after their timeout.

    Kept per name, not per callable: a re-registered or unregistered fact's
    hung threads still run, so registering it again must not reset the bound.
    """

    __slots__ = ("abandoned", "lock")

    def __init__(self) -> None:
        self.abandoned = 0
        self.lock = threading.Lock()


class _Source:
    """One registered callable and its fact's :class:`_Hung` count."""

    __slots__ = ("fn", "timeout_s", "hung")

    def __init__(self, fn: Callable[..., Any], timeout_s: float, hung: _Hung) -> None:
        self.fn = fn
        self.timeout_s = timeout_s
        self.hung = hung


#: Serialises writers; a write rebinds the whole map, so readers take no lock.
_lock = threading.RLock()
_api: Dict[str, _Source] = {}
#: One :class:`_Hung` per fact name ever registered, never dropped.
_hung: Dict[str, _Hung] = {}

#: The policy layer in force: the evaluating engine's tables, or None.
_scope: "contextvars.ContextVar[Optional[Mapping[str, Mapping[str, Any]]]]" = (
    contextvars.ContextVar("interlock_facts_scope", default=None))
#: The per-event memo :func:`memoized` opens.
_memo: "contextvars.ContextVar[Optional[Dict[Tuple[Any, ...], Answer]]]" = (
    contextvars.ContextVar("interlock_facts_memo", default=None))


def _check_name(name: Any) -> str:
    if not isinstance(name, str) or not _NAME.match(name):
        raise ValueError("a fact name must be 1-128 characters of [A-Za-z0-9_.:/-]")
    return name


def valid_name(name: Any) -> bool:
    """Whether ``name`` may name a fact."""
    return isinstance(name, str) and bool(_NAME.match(name))


# --- the API layer ---------------------------------------------------------------


def register_fact(name: str, fn: Callable[..., Any], *, timeout_s: float = 1.0) -> None:
    """Answer the fact ``name`` with ``fn(*operands)``, replacing any callable
    registered under that name.

    ``fn`` runs on a daemon worker thread for at most ``timeout_s`` seconds per
    lookup; a lookup that is still running then is unresolved, and its thread
    is abandoned, not killed. Replacing a callable keeps the count of the
    name's hung lookups, so the bound still holds. ``None`` means "no
    answer". A registered
    callable wins over a policy table of the same name. Raises ``ValueError``
    for a bad name, a coroutine function or a ``timeout_s`` that is not a
    positive number, and ``TypeError`` when ``fn`` is not callable.
    """
    global _api
    _check_name(name)
    if not callable(fn):
        raise TypeError("a fact needs a callable, got {}".format(type(fn).__name__))
    if inspect.iscoroutinefunction(fn):
        raise ValueError("a fact cannot be a coroutine function: nothing would await it")
    if (isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float))
            or not math.isfinite(timeout_s) or timeout_s <= 0):
        raise ValueError("'timeout_s' must be a positive number of seconds")
    with _lock:
        hung = _hung.setdefault(name, _Hung())
        _api = {**_api, name: _Source(fn, float(timeout_s), hung)}


def unregister_fact(name: str) -> bool:
    """Forget the callable registered for ``name``; True if there was one."""
    global _api
    with _lock:
        if name not in _api:
            return False
        _api = {key: value for key, value in _api.items() if key != name}
    return True


def registered() -> List[str]:
    """The names a callable is registered for, sorted."""
    return sorted(_api)


def shadowed(names: Iterable[str]) -> List[str]:
    """Which of ``names`` (a policy's table names) a registered callable
    answers instead, sorted."""
    current = _api
    return sorted({name for name in names if name in current})


# --- the policy layer ------------------------------------------------------------


def compile_tables(raw: Any) -> Dict[str, Mapping[str, Any]]:
    """Validate a policy's ``"facts"`` section into ``{name: table}``.

    Each entry is ``{"table": {KEY: VALUE}}`` (plus an optional
    ``"description"``): data only, copied, so a later change to the caller's
    document cannot change a loaded table. Raises ``ValueError`` naming the
    problem.
    """
    if not isinstance(raw, Mapping):
        raise ValueError("'facts' must map a fact name to {\"table\": {...}}")
    out: Dict[str, Mapping[str, Any]] = {}
    for name, spec in raw.items():
        if not valid_name(name):
            raise ValueError("facts: {!r} is not a fact name (1-128 characters of "
                             "[A-Za-z0-9_.:/-])".format(name))
        if not isinstance(spec, Mapping):
            raise ValueError("facts[{!r}] must be an object with a 'table'".format(name))
        unknown = sorted(set(spec) - _TABLE_KEYS)
        if unknown:
            raise ValueError("facts[{!r}]: unknown key(s) {}; valid: {}".format(
                name, ", ".join(repr(k) for k in unknown), ", ".join(sorted(_TABLE_KEYS))))
        table = spec.get("table")
        if not isinstance(table, Mapping):
            raise ValueError("facts[{!r}] needs a 'table' object of key -> answer".format(name))
        if "description" in spec and not isinstance(spec["description"], str):
            raise ValueError("facts[{!r}]: 'description' must be a string".format(name))
        out[name] = MappingProxyType(copy.deepcopy(dict(table)))
    return out


def closed(tables: Optional[Mapping[str, Any]]) -> Mapping[str, Mapping[str, Any]]:
    """``tables`` as the read-only map :func:`scoped` puts in force: either
    what :func:`compile_tables` returned or a raw ``"facts"`` section."""
    if not tables:
        return MappingProxyType({})
    if all(isinstance(table, MappingProxyType) for table in tables.values()):
        return MappingProxyType(dict(tables))
    return MappingProxyType(compile_tables(tables))


def _enter(index: Mapping[str, Mapping[str, Any]]) -> "contextvars.Token[Any]":
    """Put a :func:`closed` layer in force; hand the token to :func:`_exit`."""
    return _scope.set(index)


def _exit(token: "contextvars.Token[Any]") -> None:
    _scope.reset(token)


@contextmanager
def scoped(tables: Optional[Mapping[str, Any]]) -> Iterator[None]:
    """Put ``tables`` in force as the policy layer for the ``with`` block only.

    Nested blocks replace, not stack. A declarative policy does this around
    each evaluation with its own tables.
    """
    token = _enter(closed(tables))
    try:
        yield
    finally:
        _exit(token)


# --- asking ----------------------------------------------------------------------


@contextmanager
def memoized() -> Iterator[None]:
    """Ask each fact once per operands for the duration of the block.

    Nesting reuses the outer memo. A table answer is keyed by the layer that
    gave it, so an inner engine with other tables never reads an outer one's
    answer.
    """
    if _memo.get() is not None:
        yield
        return
    token = _memo.set({})
    try:
        yield
    finally:
        _memo.reset(token)


def _unkeyable(value: Any) -> Any:
    raise TypeError("not a JSON value")


def _memo_key(source: Any, name: str, operands: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    # JSON keeps true apart from 1 and 1 apart from 1.0, which hashing does
    # not; operands that are not JSON are simply not memoised.
    try:
        text = json.dumps(list(operands), sort_keys=True, default=_unkeyable)
    except (TypeError, ValueError):
        return None
    return (source, name, text)


def lookup(name: str, operands: Tuple[Any, ...] = ()) -> Answer:
    """Ask the fact ``name`` about ``operands``. Never raises."""
    source = _api.get(name)
    layer = _scope.get()
    origin: Any = "api" if source is not None else id(layer)
    memo = _memo.get()
    key = _memo_key(origin, name, operands) if memo is not None else None
    if key is not None and memo is not None:
        found = memo.get(key)
        if found is not None:
            return found
    if source is not None:
        answer = _call(name, source, operands)
    else:
        answer = _from_table(layer.get(name) if layer else None, operands)
    if key is not None and memo is not None:
        memo[key] = answer
    return answer


def _from_table(table: Optional[Mapping[str, Any]], operands: Tuple[Any, ...]) -> Answer:
    if table is None:
        return Answer(UNREGISTERED)
    if len(operands) != 1 or not isinstance(operands[0], str):
        return Answer(BAD_OPERAND)
    value = table.get(operands[0])
    return Answer(NO_ANSWER) if value is None else Answer(ANSWERED, value)


def _call(name: str, source: _Source, operands: Tuple[Any, ...]) -> Answer:
    hung = source.hung
    with hung.lock:
        if hung.abandoned >= MAX_ABANDONED:
            return Answer(TIMED_OUT)
    box: Dict[str, Any] = {}
    state = {"abandoned": False}
    context = contextvars.copy_context()

    def work() -> None:
        try:
            box["value"] = context.run(source.fn, *operands)
        except BaseException as exc:  # noqa: BLE001 - reported, never raised
            box["error"] = type(exc).__name__
        finally:
            with hung.lock:
                if state["abandoned"]:
                    hung.abandoned -= 1
                state["done"] = True

    worker = threading.Thread(target=work, name="interlock-fact", daemon=True)
    try:
        worker.start()
    except RuntimeError:  # no thread to spare: the lookup cannot run
        return Answer(FAILED, detail="RuntimeError")
    worker.join(source.timeout_s)
    with hung.lock:
        if not state.get("done"):
            state["abandoned"] = True
            hung.abandoned += 1
            return Answer(TIMED_OUT)
    if "error" in box:
        return Answer(FAILED, detail=str(box["error"]))
    value = box.get("value")
    if inspect.isawaitable(value):
        close = getattr(value, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
        return Answer(FAILED, detail="awaitable")
    return Answer(NO_ANSWER) if value is None else Answer(ANSWERED, value)


# --- the call a result answers ---------------------------------------------------


class _Called(NamedTuple):
    call_id: Any
    arguments: Mapping[str, Any]


_called: "contextvars.ContextVar[Optional[_Called]]" = (
    contextvars.ContextVar("interlock_facts_called", default=None))

#: Whether a rule that reads its call has been compiled in this process. Only
#: ever set: a call made before it was set is not held, and its result's
#: ``{"call": ...}`` is unresolved.
_hold_calls = False


def hold_call_arguments() -> None:
    """Ask the in-process interception sites to hold each permitted call's
    arguments until its result is decided, for :func:`arguments_of`. A
    declarative policy asks when it compiles a ``{"call": ...}`` reference;
    an engine of your own that reads :func:`arguments_of` asks before its
    first call. It lasts for the process."""
    global _hold_calls
    _hold_calls = True


def call_arguments_held() -> bool:
    """Whether the sites hold a call's arguments (:func:`hold_call_arguments`)."""
    return _hold_calls


@contextmanager
def call_arguments(call_id: Any, arguments: Optional[Mapping[str, Any]]) -> Iterator[None]:
    """Say, for the ``with`` block, what arguments the call ``call_id`` was
    made with, so a result rule judging its result can read them. ``None``
    arguments (the call is not known) state nothing."""
    if not isinstance(arguments, Mapping):
        yield
        return
    token = _called.set(_Called(call_id, arguments))
    try:
        yield
    finally:
        _called.reset(token)


def arguments_of(event: Any) -> Optional[Mapping[str, Any]]:
    """The arguments of the call ``event`` (a result) answers, or None.

    Matched by ``call_id``, so a result event rebuilt by a rewrite keeps them,
    and an event of another call never inherits them."""
    found = _called.get()
    if found is None or getattr(event, "call_id", None) != found.call_id:
        return None
    return found.arguments


# --- tests -----------------------------------------------------------------------


def _snapshot() -> Dict[str, _Source]:
    """The API layer, for a test to restore afterwards."""
    with _lock:
        return dict(_api)


def _restore(state: Mapping[str, _Source]) -> None:
    """Put back an API layer captured by :func:`_snapshot`."""
    global _api
    with _lock:
        _api = dict(state)


__all__ = [
    "ANSWERED",
    "BAD_OPERAND",
    "FAILED",
    "MAX_ABANDONED",
    "NO_ANSWER",
    "RESOLVED",
    "TIMED_OUT",
    "UNREGISTERED",
    "Answer",
    "arguments_of",
    "call_arguments",
    "call_arguments_held",
    "closed",
    "compile_tables",
    "hold_call_arguments",
    "lookup",
    "memoized",
    "register_fact",
    "registered",
    "scoped",
    "shadowed",
    "unregister_fact",
    "valid_name",
]
