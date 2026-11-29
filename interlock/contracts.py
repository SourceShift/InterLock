"""Tool contracts: the shape a tool's arguments and its result must have.

A model hallucinates arguments - a ``refund_id`` in the wrong format, a
negative amount, an ``is_admin`` nobody asked for - and a tool returns the
wrong shape or ten thousand rows. A *contract* states the shape in a closed
subset of JSON Schema, and
:func:`~interlock.detectors.tool_contract_guard.tool_contract_guard` refuses a
call, or a result, that does not fit it. A contract never allows anything: a
value that fits is simply not refused by it.

**The subset.** ``type`` (``string``, ``number``, ``integer``, ``boolean``,
``array``, ``object``, ``null``, or a list of them; ``true`` and ``false`` are
not integers or numbers, ``1.0`` is an integer as JSON Schema says), ``enum``,
``const``, ``pattern`` (an unanchored search), ``minLength``, ``maxLength``,
``minimum``, ``maximum``, ``exclusiveMinimum``, ``exclusiveMaximum``,
``minItems``, ``maxItems``, ``items`` (one schema for every item),
``properties``, ``required`` and ``additionalProperties`` (a boolean or a
schema). Any other keyword - ``$ref``, ``format``, ``oneOf`` ... - is *not
checked*, and :func:`unchecked` names it so tooling can show what a contract
does not enforce. The annotations (``title``, ``description``, ``default``,
``examples``, ``$schema`` ...) constrain nothing and are not reported. Next to
``patternProperties``, ``additionalProperties`` is not checked either (which
fields are extra depends on the patterns), and :func:`unchecked` names it.

**Never raises, never leaks.** :func:`validate` returns a list of
:class:`Violation`; an empty list means the value conforms. A schema it cannot
read is one violation, an unexpected error is one violation, and a value
deeper than :data:`MAX_DEPTH` levels or needing more than :data:`MAX_NODES`
checks is the one violation ``"value too large to check"``. A message names
the path and the rule, never a string value (a value may be a secret):
``"refund_id: does not match the required pattern"``, ``"amount: 900 is above
the maximum 500"`` (numbers are fine), ``"is_admin: not an allowed field"``.
A field name in a path is clipped and escaped, since the caller chose it.

**Patterns.** Python's ``re`` has no timeout and a hostile pattern can
backtrack for hours, so ``trust_patterns=False`` skips ``pattern`` and
:func:`unchecked` reports it. Every server-declared schema is checked that way.
A trusted pattern is at most :data:`MAX_PATTERN` characters, and a string
longer than :data:`MAX_SCAN` is refused rather than searched in part.

**Contracts and layers.** A contract is ``{"input": schema, "output": schema,
"on_violation": "block" | "escalate" | "modify"}``, each part optional,
``block`` by default. :func:`lookup` consults three layers, first match wins,
on canonical action names (see :func:`interlock.actions.canonical_action`):

- the *policy* layer: the ``"tools"`` contracts of the declarative policy that
  is evaluating, put in force by that engine for that evaluation only (see
  :func:`scoped`), so loading a document to lint, preview or replay it never
  changes another engine's contracts;
- the *API* layer, filled by :func:`register_contract`;
- the *server* layer, filled from MCP ``tools/list`` listings by
  :func:`~interlock.interceptors.mcp.guard_mcp_session`, keyed by the
  session's ``origin`` as well, so one server cannot replace another's
  contract. Patterns in it are never run.

An operator's contract (policy or API) therefore wins over a server's for the
same action. The guard enforces the policy and API layers; a server's
contract is enforced by the session that listed it, under its ``contracts=``
mode. Writers serialise on a module ``RLock`` and rebind whole maps, so a
lookup - which the guard makes on every call - takes no lock.
"""
from __future__ import annotations

import copy

import contextvars
import json
import math
import re
import threading
from contextlib import contextmanager
from types import MappingProxyType
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Set,
    Tuple,
)

from .actions import canonical_action

#: The type names ``type`` accepts.
TYPES: FrozenSet[str] = frozenset(
    {"string", "number", "integer", "boolean", "array", "object", "null"})
#: The keywords :func:`validate` checks. Every other keyword is reported by
#: :func:`unchecked`, except the :data:`ANNOTATIONS`.
KEYWORDS: FrozenSet[str] = frozenset({
    "type", "enum", "const", "pattern", "minLength", "maxLength", "minimum",
    "maximum", "exclusiveMinimum", "exclusiveMaximum", "minItems", "maxItems",
    "items", "properties", "required", "additionalProperties",
})
#: Keywords that describe a value without constraining it.
ANNOTATIONS: FrozenSet[str] = frozenset({
    "title", "description", "default", "examples", "$schema", "$id", "$comment",
    "deprecated", "readOnly", "writeOnly",
})
#: What a contract may do with a violation.
ON_VIOLATION: FrozenSet[str] = frozenset({"block", "escalate", "modify"})

#: Deepest value (or schema) checked, and the most checks one validation makes.
MAX_DEPTH = 32
MAX_NODES = 10_000
#: Longest trusted ``pattern``, and the longest string one is run against.
MAX_PATTERN = 512
MAX_SCAN = 64 * 1024
#: Most tools one ``tools/list`` listing may register; a bigger one registers none.
MAX_LISTING = 1024
#: The one violation a value beyond the bounds gets.
TOO_LARGE = "value too large to check"

#: The ``modified_args`` key listing top-level arguments a rewrite removes. Only
#: an interception site that says so (see :func:`site`) honours it; every other
#: site merges a MODIFY into the call, where a field cannot be removed, so the
#: guard refuses there instead of reporting a rewrite it cannot make.
DROP_ARGS = "__interlock_drop__"

_FIELD_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ABSENT = object()


class Violation(NamedTuple):
    """One way a value does not fit a schema.

    ``path`` locates the value (``""`` is the value itself, ``"address.city"``,
    ``"rows[3]"``), ``keyword`` is the rule it broke, and ``message`` says so
    in a line that names the path and the rule, never a string value.
    """

    path: str
    keyword: str
    message: str


# --- compiling a schema ----------------------------------------------------------


class _Node:
    """One compiled schema: each keyword's value, checked and converted."""

    __slots__ = (
        "types", "enum", "const", "pattern", "min_length", "max_length", "minimum",
        "maximum", "exclusive_minimum", "exclusive_maximum", "min_items", "max_items",
        "items", "properties", "required", "additional",
    )

    def __init__(self) -> None:
        self.types: Optional[Tuple[str, ...]] = None
        self.enum: Optional[Tuple[Any, ...]] = None
        self.const: Any = _ABSENT
        self.pattern: Optional["re.Pattern[str]"] = None
        self.min_length: Optional[int] = None
        self.max_length: Optional[int] = None
        self.minimum: Optional[float] = None
        self.maximum: Optional[float] = None
        self.exclusive_minimum: Optional[float] = None
        self.exclusive_maximum: Optional[float] = None
        self.min_items: Optional[int] = None
        self.max_items: Optional[int] = None
        self.items: Optional["_Node"] = None
        self.properties: Optional[Dict[str, "_Node"]] = None
        self.required: Optional[Tuple[str, ...]] = None
        #: None (any extra field), False (none allowed) or a schema for them.
        self.additional: Any = None


class _SchemaError(Exception):
    pass


class _Compiler:
    """Compile a schema, strictly (a problem raises) or leniently (a problem is
    skipped and its keyword recorded as unchecked)."""

    def __init__(self, *, trust_patterns: bool, strict: bool) -> None:
        self.trust_patterns = trust_patterns
        self.strict = strict
        self.unchecked: Set[str] = set()
        self.nodes = 0

    def problem(self, keyword: str, where: str, text: str) -> None:
        if self.strict:
            raise _SchemaError("{}{}".format("{}: ".format(where) if where else "", text))
        self.unchecked.add(keyword)

    def compile(self, schema: Any, where: str = "", depth: int = 0) -> Optional[_Node]:
        self.nodes += 1
        if depth > MAX_DEPTH or self.nodes > MAX_NODES:
            raise _SchemaError("schema too large: deeper than {} levels or more than {} "
                               "schemas".format(MAX_DEPTH, MAX_NODES))
        if not isinstance(schema, Mapping):
            if self.strict:
                raise _SchemaError("{}a schema must be an object".format(
                    "{}: ".format(where) if where else ""))
            return None
        node = _Node()
        for keyword, value in schema.items():
            if not isinstance(keyword, str):
                self.problem("<non-string keyword>", where, "a keyword must be a string")
                continue
            if keyword not in KEYWORDS:
                if keyword not in ANNOTATIONS:
                    self.unchecked.add(keyword)
                continue
            self._keyword(node, keyword, value, where, depth)
        if node.additional is not None and "patternProperties" in schema:
            # A field matching a pattern is not "additional", and patterns are
            # not checked here: which fields are extra is unknown, so a closed
            # object would refuse fields the schema allows.
            node.additional = None
            self.unchecked.add("additionalProperties")
        return node

    def _keyword(self, node: _Node, keyword: str, value: Any, where: str, depth: int) -> None:
        here = "{}.{}".format(where, keyword) if where else keyword
        if keyword == "type":
            names = (value,) if isinstance(value, str) else value
            if (not isinstance(names, (list, tuple)) or not names
                    or not all(isinstance(n, str) and n in TYPES for n in names)):
                self.problem(keyword, where, "'type' must be one of {} or a non-empty list of "
                             "them".format(", ".join(sorted(TYPES))))
                return
            node.types = tuple(dict.fromkeys(names))
        elif keyword == "enum":
            if not isinstance(value, (list, tuple)):
                self.problem(keyword, where, "'enum' must be a list of values")
                return
            # Copies, so a caller who mutates its schema later cannot change
            # what is enforced.
            node.enum = tuple(copy.deepcopy(list(value)))
        elif keyword == "const":
            node.const = copy.deepcopy(value)
        elif keyword == "pattern":
            if not self.trust_patterns:
                self.unchecked.add("pattern")
                return
            if not isinstance(value, str) or len(value) > MAX_PATTERN:
                self.problem(keyword, where, "'pattern' must be a regex of at most {} "
                             "characters".format(MAX_PATTERN))
                return
            try:
                node.pattern = re.compile(value)
            except re.error as exc:
                self.problem(keyword, where, "'pattern' is not a valid regex ({})".format(exc))
        elif keyword in ("minLength", "maxLength", "minItems", "maxItems"):
            count = _count(value)
            if count is None:
                self.problem(keyword, where, "{!r} must be a non-negative integer".format(keyword))
                return
            setattr(node, {"minLength": "min_length", "maxLength": "max_length",
                           "minItems": "min_items", "maxItems": "max_items"}[keyword], count)
        elif keyword in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
            if not _is_number(value) or not math.isfinite(value):
                self.problem(keyword, where, "{!r} must be a finite number".format(keyword))
                return
            setattr(node, {"minimum": "minimum", "maximum": "maximum",
                           "exclusiveMinimum": "exclusive_minimum",
                           "exclusiveMaximum": "exclusive_maximum"}[keyword], value)
        elif keyword == "items":
            if not isinstance(value, Mapping):
                self.problem(keyword, where, "'items' must be one schema")
                return
            node.items = self._sub(keyword, value, here, depth)
        elif keyword == "properties":
            if not isinstance(value, Mapping):
                self.problem(keyword, where, "'properties' must map a field name to a schema")
                return
            properties: Dict[str, _Node] = {}
            for name, sub in value.items():
                if not isinstance(name, str):
                    self.problem(keyword, where, "a property name must be a string")
                    continue
                compiled = self._sub(keyword, sub, "{}.{}".format(here, _segment(name)), depth)
                if compiled is not None:
                    properties[name] = compiled
            node.properties = properties
        elif keyword == "required":
            if not isinstance(value, (list, tuple)) or not all(isinstance(n, str) for n in value):
                self.problem(keyword, where, "'required' must be a list of field names")
                return
            node.required = tuple(dict.fromkeys(value))
        elif keyword == "additionalProperties":
            if isinstance(value, bool):
                node.additional = None if value else False
            elif isinstance(value, Mapping):
                node.additional = self._sub(keyword, value, here, depth)
            else:
                self.problem(keyword, where, "'additionalProperties' must be a boolean or a schema")

    def _sub(self, keyword: str, schema: Any, where: str, depth: int) -> Optional[_Node]:
        if not isinstance(schema, Mapping):
            self.problem(keyword, where, "a schema must be an object")
            return None
        return self.compile(schema, where, depth + 1)


def _count(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer() and value >= 0:
        return int(value)
    return None


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _compile(schema: Any, *, trust_patterns: bool, strict: bool) -> Tuple[Optional[_Node], FrozenSet[str]]:
    compiler = _Compiler(trust_patterns=trust_patterns, strict=strict)
    node = compiler.compile(schema)
    return node, frozenset(compiler.unchecked)


# --- checking a value ------------------------------------------------------------


class _TooLarge(Exception):
    pass


class _Found(NamedTuple):
    """A violation and the raw path to it (keys and indices), for the guard."""

    violation: Violation
    trail: Tuple[Any, ...]


def _segment(key: Any) -> str:
    """A field name as a path shows it: plain when short and simple, else
    escaped and clipped, since the caller chose it."""
    if isinstance(key, str) and _FIELD_NAME.match(key):
        return key
    if isinstance(key, bool) or not isinstance(key, (str, int)):
        return "[<{}>]".format(type(key).__name__)
    text = str(key)
    clipped = text[:32] + ("..." if len(text) > 32 else "")
    return "[{}]".format(json.dumps(clipped))


def _render(trail: Tuple[Any, ...]) -> str:
    out = ""
    for step in trail:
        if isinstance(step, _Index):
            out += "[{}]".format(int(step))
        else:
            seg = _segment(step)
            out += seg if not out or seg.startswith("[") else "." + seg
    return out


class _Index(int):
    """An array index in a trail, told apart from an integer dict key."""


def _num(value: Any) -> str:
    if isinstance(value, int):
        return str(value) if -10 ** 15 < value < 10 ** 15 else "a number too large to show"
    return "{:.15g}".format(value)


def _kind(value: Any) -> str:
    """The JSON type a value has, as a message names it."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        if not math.isfinite(value):
            return "a non-finite number"
        return "integer" if value.is_integer() else "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return "an unsupported value"


def _type_ok(types: Tuple[str, ...], kind: str) -> bool:
    if kind in types:
        return True
    return kind == "integer" and "number" in types


def _equal(a: Any, b: Any, depth: int = 0) -> bool:
    """JSON equality: ``true`` is not ``1``, ``1`` is ``1.0``."""
    if depth > MAX_DEPTH:
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_number(a) and _is_number(b):
        return a == b
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_equal(x, y, depth + 1) for x, y in zip(a, b))
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        if len(a) != len(b):
            return False
        for key, value in a.items():
            if key not in b or not _equal(value, b[key], depth + 1):
                return False
        return True
    return False


class _Checker:
    def __init__(self) -> None:
        self.nodes = 0
        self.found: List[_Found] = []

    def add(self, trail: Tuple[Any, ...], keyword: str, text: str) -> None:
        path = _render(trail)
        self.found.append(_Found(
            Violation(path, keyword, "{}: {}".format(path or "value", text)), trail))

    def check(self, node: _Node, value: Any, trail: Tuple[Any, ...]) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES or len(trail) > MAX_DEPTH:
            raise _TooLarge()
        kind = _kind(value)
        if node.types is not None and not _type_ok(node.types, kind):
            self.add(trail, "type", "expected {}, got {}".format(" or ".join(node.types), kind))
            return
        if node.enum is not None and not any(_equal(value, option) for option in node.enum):
            self.add(trail, "enum", "not one of the allowed values")
        if node.const is not _ABSENT and not _equal(value, node.const):
            self.add(trail, "const", "does not equal the required value")
        if kind == "string":
            self._string(node, value, trail)
        elif kind == "a non-finite number":
            if (node.minimum is not None or node.maximum is not None
                    or node.exclusive_minimum is not None or node.exclusive_maximum is not None):
                self.add(trail, "type", "not a finite number")
        elif kind in ("integer", "number"):
            self._number(node, value, trail)
        elif kind == "array":
            self._array(node, value, trail)
        elif kind == "object":
            self._object(node, value, trail)

    def _string(self, node: _Node, value: str, trail: Tuple[Any, ...]) -> None:
        if node.min_length is not None and len(value) < node.min_length:
            self.add(trail, "minLength", "shorter than the minimum length {}".format(node.min_length))
        if node.max_length is not None and len(value) > node.max_length:
            self.add(trail, "maxLength", "longer than the maximum length {}".format(node.max_length))
        if node.pattern is not None:
            if len(value) > MAX_SCAN:
                self.add(trail, "pattern", "too long to check against the required pattern")
            elif node.pattern.search(value) is None:
                self.add(trail, "pattern", "does not match the required pattern")

    def _number(self, node: _Node, value: Any, trail: Tuple[Any, ...]) -> None:
        if node.minimum is not None and value < node.minimum:
            self.add(trail, "minimum", "{} is below the minimum {}".format(
                _num(value), _num(node.minimum)))
        if node.maximum is not None and value > node.maximum:
            self.add(trail, "maximum", "{} is above the maximum {}".format(
                _num(value), _num(node.maximum)))
        if node.exclusive_minimum is not None and value <= node.exclusive_minimum:
            self.add(trail, "exclusiveMinimum", "{} is not above the exclusive minimum {}".format(
                _num(value), _num(node.exclusive_minimum)))
        if node.exclusive_maximum is not None and value >= node.exclusive_maximum:
            self.add(trail, "exclusiveMaximum", "{} is not below the exclusive maximum {}".format(
                _num(value), _num(node.exclusive_maximum)))

    def _array(self, node: _Node, value: Any, trail: Tuple[Any, ...]) -> None:
        count = len(value)
        if node.min_items is not None and count < node.min_items:
            self.add(trail, "minItems", "{} items, below the minimum {}".format(count, node.min_items))
        if node.max_items is not None and count > node.max_items:
            self.add(trail, "maxItems", "{} items, above the maximum {}".format(count, node.max_items))
            return  # already refused; walking every one of too many items is wasted work
        if node.items is not None:
            for index, item in enumerate(value):
                self.check(node.items, item, trail + (_Index(index),))

    def _object(self, node: _Node, value: Mapping, trail: Tuple[Any, ...]) -> None:
        if node.required is not None:
            for name in node.required:
                self.nodes += 1
                if name not in value:
                    self.add(trail + (name,), "required", "required field is missing")
        properties = node.properties or {}
        for key, item in value.items():
            self.nodes += 1
            if self.nodes > MAX_NODES:
                raise _TooLarge()
            sub = properties.get(key) if isinstance(key, str) else None
            if sub is not None:
                self.check(sub, item, trail + (key,))
            elif node.additional is False:
                self.add(trail + (key,), "additionalProperties", "not an allowed field")
            elif isinstance(node.additional, _Node):
                self.check(node.additional, item, trail + (key,))


def _run(node: Optional[_Node], value: Any) -> List[_Found]:
    """Check ``value`` against a compiled schema; never raises."""
    if node is None:
        return []
    checker = _Checker()
    try:
        checker.check(node, value, ())
    except (_TooLarge, RecursionError):
        return [_Found(Violation("", "bounds", TOO_LARGE), ())]
    except Exception:  # a hostile mapping or sequence is a value that does not fit
        return [_Found(Violation("", "bounds", "value could not be checked"), ())]
    return checker.found


def validate(schema: Any, value: Any, *, trust_patterns: bool = True) -> List[Violation]:
    """Check ``value`` against ``schema``; an empty list means it conforms.

    ``schema`` is a dict in the closed subset this module documents; a keyword
    outside it is not checked (see :func:`unchecked`). A schema that cannot be
    read - not an object, or a keyword with a value of the wrong kind - is one
    violation with keyword ``"schema"``, so a broken contract refuses rather
    than passes. ``trust_patterns=False`` skips every ``pattern``, for a schema
    from a source that must not run a regex here. Never raises.
    """
    try:
        node, _ = _compile(schema, trust_patterns=trust_patterns, strict=True)
    except _SchemaError as exc:
        return [Violation("", "schema", "schema cannot be read: {}".format(exc))]
    except Exception:
        return [Violation("", "schema", "schema cannot be read")]
    return [found.violation for found in _run(node, value)]


def unchecked(schema: Any, *, trust_patterns: bool = True) -> FrozenSet[str]:
    """The keywords in ``schema`` that :func:`validate` does not check.

    Every keyword outside the subset, at any depth (``$ref``, ``format``,
    ``oneOf``, ``$defs`` ...), ``pattern`` when ``trust_patterns`` is False,
    and a keyword whose value cannot be read. The annotations (``title``,
    ``description`` ...) are not listed. A value that is not a schema has no
    keywords and returns an empty set. Never raises.
    """
    try:
        _, skipped = _compile(schema, trust_patterns=trust_patterns, strict=False)
    except Exception:
        return frozenset()
    return skipped


# --- contracts -------------------------------------------------------------------


class Contract:
    """One action's contract, compiled.

    ``layer`` is ``"policy"``, ``"api"`` or ``"server"``; ``source`` says
    where it came from (the policy file, the label :func:`register_contract`
    was given, or the server's origin). ``input`` and ``output`` are the
    schemas as written (None when absent), ``on_violation`` what a violation
    becomes, and ``unchecked`` the keywords neither part checks (for a
    server's schema that could not be read at all, ``"input"`` or
    ``"output"`` itself).
    """

    __slots__ = ("action", "input", "output", "on_violation", "layer", "source",
                 "trust_patterns", "unchecked", "_input", "_output")

    def __init__(self, action: str, *, input: Optional[Mapping[str, Any]],
                 output: Optional[Mapping[str, Any]], on_violation: str, layer: str,
                 source: str, trust_patterns: bool, unchecked: FrozenSet[str],
                 compiled: Tuple[Optional[_Node], Optional[_Node]]) -> None:
        self.action = action
        self.input = input
        self.output = output
        self.on_violation = on_violation
        self.layer = layer
        self.source = source
        self.trust_patterns = trust_patterns
        self.unchecked = unchecked
        self._input, self._output = compiled

    def check_input(self, value: Any) -> List[Violation]:
        """The violations of ``value`` (a call's arguments) against ``input``."""
        return [found.violation for found in _run(self._input, value)]

    def check_output(self, value: Any) -> List[Violation]:
        """The violations of ``value`` (a result's shape) against ``output``."""
        return [found.violation for found in _run(self._output, value)]

    def _found(self, phase: str, value: Any) -> List[_Found]:
        return _run(self._input if phase == "call" else self._output, value)

    def __repr__(self) -> str:
        return "Contract({!r}, layer={!r}, input={}, output={}, on_violation={!r})".format(
            self.action, self.layer, self.input is not None, self.output is not None,
            self.on_violation)


_CONTRACT_KEYS = frozenset({"input", "output", "on_violation"})


def compile_contract(action: Any, spec: Any, *, layer: str = "api",
                     source: str = "api") -> Contract:
    """Validate an operator's contract into a :class:`Contract`.

    ``spec`` is ``{"input": schema, "output": schema, "on_violation": ...}``.
    Raises ``ValueError`` naming the first problem: an empty action name, an
    unknown key, an unknown ``on_violation``, or a schema that cannot be read.
    """
    name = canonical_action(action)
    if not name:
        raise ValueError("a contract needs a non-empty action name, got {!r}".format(action))
    if not isinstance(spec, Mapping):
        raise ValueError("the contract for {!r} must be an object with 'input', 'output' "
                         "and 'on_violation'".format(action))
    unknown = sorted(str(key) for key in spec if key not in _CONTRACT_KEYS)
    if unknown:
        raise ValueError("the contract for {!r} has unknown key(s) {}; valid: {}".format(
            action, ", ".join(repr(k) for k in unknown), ", ".join(sorted(_CONTRACT_KEYS))))
    on_violation = spec.get("on_violation", "block")
    if on_violation not in ON_VIOLATION:
        raise ValueError("the contract for {!r}: 'on_violation' must be one of {}".format(
            action, ", ".join(sorted(ON_VIOLATION))))
    parts: List[Optional[_Node]] = []
    skipped: Set[str] = set()
    for part in ("input", "output"):
        schema = spec.get(part)
        if schema is None:
            parts.append(None)
            continue
        try:
            node, missed = _compile(schema, trust_patterns=True, strict=True)
        except _SchemaError as exc:
            raise ValueError("the contract for {!r}: {} {}".format(action, part, exc)) from None
        parts.append(node)
        skipped.update(missed)
    return Contract(
        name, input=_frozen(spec.get("input")), output=_frozen(spec.get("output")),
        on_violation=on_violation, layer=layer, source=source, trust_patterns=True,
        unchecked=frozenset(skipped), compiled=(parts[0], parts[1]),
    )


def _frozen(schema: Any) -> Optional[Mapping[str, Any]]:
    """A private copy of a schema, so a caller editing theirs changes nothing."""
    if schema is None:
        return None
    try:
        return json.loads(json.dumps(schema))
    except (TypeError, ValueError):
        return dict(schema) if isinstance(schema, Mapping) else None


def _server_contract(name: str, input_schema: Any, output_schema: Any,
                     source: str) -> Optional[Contract]:
    """A server-declared contract: patterns are never run, and a schema that
    cannot be read is ignored and recorded as unchecked. None when neither
    part is usable."""
    parts: List[Optional[_Node]] = []
    skipped: Set[str] = set()
    kept: List[Optional[Mapping[str, Any]]] = []
    for part, schema in (("input", input_schema), ("output", output_schema)):
        if schema is None:
            parts.append(None)
            kept.append(None)
            continue
        try:
            node, missed = _compile(schema, trust_patterns=False, strict=False)
        except Exception:  # too large, or hostile: the whole part is ignored
            node, missed = None, frozenset()
        if node is None:
            skipped.add(part)
            parts.append(None)
            kept.append(None)
            continue
        parts.append(node)
        kept.append(_frozen(schema))
        skipped.update(missed)
    if parts[0] is None and parts[1] is None:
        return None
    return Contract(
        name, input=kept[0], output=kept[1], on_violation="block", layer="server",
        source=source, trust_patterns=False, unchecked=frozenset(skipped),
        compiled=(parts[0], parts[1]),
    )


# --- the layers ------------------------------------------------------------------

#: Serialises writes to the API and server layers. Each write rebinds a whole
#: new map, so a lock-free :func:`lookup` always sees a complete one.
_lock = threading.RLock()
_api: Dict[str, Contract] = {}
#: (origin or "", canonical action) -> the contract that server declared.
_server: Dict[Tuple[str, str], Contract] = {}

#: The policy layer in force for the current evaluation, or None outside one. A
#: context variable, so each thread (and each task) sees only the policy it is
#: evaluating.
_scope: "contextvars.ContextVar[Optional[Mapping[str, Contract]]]" = (
    contextvars.ContextVar("interlock_contract_scope", default=None))


def lookup(action: Any, *, origin: Optional[str] = None,
           policy: Optional[Mapping[str, Contract]] = None) -> Optional[Contract]:
    """The contract in force for ``action``, or None: the policy layer, then
    the API layer, then what the server named by ``origin`` declared.

    ``policy`` is a policy layer to consult instead of the one in force (an
    engine's :attr:`~interlock.policy.declarative.DeclarativeEngine.contracts`).
    Never raises.
    """
    name = canonical_action(action)
    if not name:
        return None
    layer = policy if policy is not None else _scope.get()
    if layer is not None:
        found = layer.get(name)
        if found is not None:
            return found
    found = _api.get(name)
    if found is not None:
        return found
    return _server.get((origin if isinstance(origin, str) else "", name))


def register_contract(action: str, input: Optional[Mapping[str, Any]] = None,
                      output: Optional[Mapping[str, Any]] = None,
                      on_violation: str = "block", source: str = "api") -> Contract:
    """Put a contract for ``action`` in the API layer, replacing any there.

    ``input`` is the schema a call's arguments must fit, ``output`` the one its
    result must fit; ``on_violation`` is ``"block"``, ``"escalate"`` or
    ``"modify"`` (drop the fields ``additionalProperties: false`` does not
    allow, and keep the call; every other violation blocks). ``source`` is a
    label kept on the contract, saying who registered it. An API contract wins
    over any server's for the same action, and a policy's wins over it.

    It is enforced by
    :func:`~interlock.detectors.tool_contract_guard.tool_contract_guard`:
    install that rule (a policy that declares a contract installs it for you).
    Raises ``ValueError`` for an empty action name, an unknown
    ``on_violation`` or a schema that cannot be read.
    """
    global _api
    if not isinstance(source, str) or not source:
        raise ValueError("'source' must be a non-empty label")
    contract = compile_contract(
        action, {"input": input, "output": output, "on_violation": on_violation},
        layer="api", source=source)
    with _lock:
        _api = {**_api, contract.action: contract}
    return contract


def _field(obj: Any, *keys: str) -> Any:
    """The first of ``keys`` a mapping or an object carries; None when absent."""
    for key in keys:
        try:
            value = obj.get(key) if isinstance(obj, Mapping) else getattr(obj, key, None)
        except Exception:  # a hostile __getattr__ or mapping is a missing field
            return None
        if value is not None:
            return value
    return None


def register_listing(tools: Any, *, origin: Optional[str] = None) -> Dict[str, Contract]:
    """Register each tool's ``inputSchema`` / ``outputSchema`` in the server layer.

    ``tools`` is an MCP ``tools/list`` result's list of tools (dicts, or
    objects with ``name`` and the schema attributes), or the result carrying
    them under ``tools``. Each tool replaces the contract the same server
    (``origin``) declared for it before; a tool the listing leaves out keeps
    its earlier one, since a listing may be one page of several. Patterns are
    never run, and a schema that cannot be read is ignored. A listing that is
    not one, or that names more than :data:`MAX_LISTING` tools, registers
    nothing. Returns what it registered, by canonical name; never raises.
    """
    global _server
    try:
        listing = tools if isinstance(tools, (list, tuple)) else _field(tools, "tools")
        if not isinstance(listing, (list, tuple)) or len(listing) > MAX_LISTING:
            return {}
        key = origin if isinstance(origin, str) else ""
        found: Dict[str, Contract] = {}
        for entry in listing:
            name = _field(entry, "name")
            canonical = canonical_action(name) if isinstance(name, str) else ""
            if not canonical:
                continue
            contract = _server_contract(
                canonical, _field(entry, "inputSchema", "input_schema"),
                _field(entry, "outputSchema", "output_schema"), key or "server")
            if contract is not None:
                found[canonical] = contract
        if found:
            with _lock:
                _server = {**_server, **{(key, name): c for name, c in found.items()}}
        return found
    except Exception:  # a malformed listing registers nothing
        return {}


# --- the policy layer ------------------------------------------------------------


def closed(layer: Optional[Mapping[str, Any]], *, source: str = "policy") -> Mapping[str, Contract]:
    """``layer`` - ``{action: contract}``, each validated by
    :func:`compile_contract` - as the read-only map :func:`scoped` puts in
    force. Two spellings of one action must declare the same contract. Build
    it once and reuse it; a map of :class:`Contract` passes through."""
    if not layer:
        return MappingProxyType({})
    if not isinstance(layer, Mapping):
        raise ValueError("contracts must map an action name to a contract")
    out: Dict[str, Contract] = {}
    raw: Dict[str, Any] = {}
    for action, spec in layer.items():
        contract = spec if isinstance(spec, Contract) else compile_contract(
            action, spec, layer="policy", source=source)
        if contract.action in out and raw[contract.action] != spec:
            raise ValueError("two different contracts for the action {!r}".format(contract.action))
        out[contract.action] = contract
        raw[contract.action] = spec
    return MappingProxyType(out)


def _enter(index: Mapping[str, Contract]) -> "contextvars.Token[Any]":
    """Put a :func:`closed` layer in force; hand the token to :func:`_exit`."""
    return _scope.set(index)


def _exit(token: "contextvars.Token[Any]") -> None:
    _scope.reset(token)


@contextmanager
def scoped(layer: Optional[Mapping[str, Any]]) -> Iterator[None]:
    """Put ``layer`` in force as the policy layer for the ``with`` block only.

    ``layer`` is a ``{action: contract}`` map (validated first: a bad one
    raises ``ValueError`` before the block runs) or what :func:`closed`
    returned. Nested blocks replace, not stack. A declarative policy does this
    around each evaluation with its own contracts.
    """
    token = _enter(closed(layer))
    try:
        yield
    finally:
        _exit(token)


# --- what the interception site offers -------------------------------------------


class _Site(NamedTuple):
    args: Any
    can_drop: bool
    result: Any


#: Set by an interception site while the engine judges one of its events: that
#: event's ``args`` object (matched by identity, so a rewritten working copy or
#: a nested evaluation of another event does not inherit it), whether the site
#: removes the arguments :data:`DROP_ARGS` names, and the tool's own return
#: value on a result event. Event fields stay what every rule already sees.
_site: "contextvars.ContextVar[Optional[_Site]]" = (
    contextvars.ContextVar("interlock_contract_site", default=None))


@contextmanager
def site(args: Any, *, can_drop: bool = False, result: Any = _ABSENT) -> Iterator[None]:
    """Tell the guard, for the ``with`` block, what the interception site
    judging the event whose ``args`` object is ``args`` offers: ``can_drop``
    when it removes the arguments a rewrite lists under :data:`DROP_ARGS`, and
    ``result``, the tool's own return value, when the event is its result."""
    token = _site.set(_Site(args, can_drop, result))
    try:
        yield
    finally:
        _site.reset(token)


def _site_of(event: Any) -> Optional[_Site]:
    found = _site.get()
    if found is None or getattr(event, "args", None) is not found.args:
        return None
    return found


# --- a result's shape ------------------------------------------------------------

#: What :func:`result_value` returns for a result no output contract applies to.
SKIP = object()


def result_value(result: Any) -> Any:
    """The part of a tool result an output contract describes, or :data:`SKIP`.

    An MCP result's ``structuredContent`` (or ``structured_content``) when it
    carries one; :data:`SKIP` for an MCP error result (``isError: true``),
    which owes no shape. An MCP result *object* without structured content
    returns None, which no object schema accepts: a server that declares an
    output schema promises structured content. Any other value - a dict, a
    list, a string - is checked as itself. Never raises.
    """
    structured = _field(result, "structuredContent", "structured_content")
    if isinstance(structured, Mapping):
        return structured
    if _field(result, "isError", "is_error") is True:
        return SKIP
    if isinstance(result, (Mapping, list, tuple, str, int, float)) or result is None:
        return result
    if _field(result, "content") is not None:
        return None
    return result


# --- tests -----------------------------------------------------------------------


def _snapshot() -> Tuple[Dict[str, Contract], Dict[Tuple[str, str], Contract]]:
    """The API and server layers, for a test to restore afterwards."""
    with _lock:
        return dict(_api), dict(_server)


def _restore(state: Tuple[Dict[str, Contract], Dict[Tuple[str, str], Contract]]) -> None:
    """Put back layers captured by :func:`_snapshot`."""
    global _api, _server
    with _lock:
        _api, _server = dict(state[0]), dict(state[1])


__all__ = [
    "ANNOTATIONS",
    "KEYWORDS",
    "MAX_DEPTH",
    "MAX_NODES",
    "ON_VIOLATION",
    "TOO_LARGE",
    "TYPES",
    "Contract",
    "Violation",
    "closed",
    "compile_contract",
    "lookup",
    "register_contract",
    "register_listing",
    "result_value",
    "scoped",
    "site",
    "unchecked",
    "validate",
]
