"""``interlock policy starter``: draft a reviewable policy from tool listings.

Writing a first policy means naming every tool, deciding what each one does and
knowing the action vocabulary. An MCP server already publishes most of that:
its ``tools/list`` answer carries each tool's name, ``inputSchema``, optional
``outputSchema`` and optional ``annotations``. :func:`draft` turns recorded
listings into a policy document a person reads, edits and installs on purpose:

- ``"vocabulary"`` places each tool the built-in vocabulary does not already
  classify but whose **explicit** hints do, exactly as
  :func:`interlock.vocabulary.classify_listing` reads them
  (``openWorldHint: true`` -> ``egress.network``; ``destructiveHint: true``
  without ``readOnlyHint: true`` -> ``write.delete``). A tool neither
  classifies stays unclassified and is listed in the notes.
- ``"tools"`` holds a contract per tool that published a schema
  (``inputSchema`` -> ``input``, ``outputSchema`` -> ``output``,
  ``on_violation: "block"``), in the subset :mod:`interlock.contracts` checks.
- ``"rules"`` escalates every unclassified tool, then every destructive one.

It is the top-down half: ``interlock scope suggest`` and ``interlock learn``
tighten the draft from real traffic afterwards. Nothing here installs, enables
or trusts anything, and nothing launches a server: it reads listings someone
already recorded.

Design notes:

- *A drafted contract only ever loosens the server's schema.* A server-supplied
  ``pattern`` is never trusted - the guard runs a policy contract's patterns,
  and a hostile regex can backtrack for hours - so every ``pattern`` in a kept
  schema position is stripped and listed in the notes for the operator to add
  back after review. A keyword the validator does not check (``$ref``,
  ``format``, ``oneOf`` ...) is dropped and counted, a pattern inside one goes
  with it, and the annotations (``title``, ``description`` ...) are dropped
  too, so no server prose lands in the operator's file. A supported keyword
  whose value the validator cannot read is dropped and noted, and so is one
  whose meaning depends on a dropped keyword (``additionalProperties`` next to
  ``patternProperties``, ``items`` next to ``prefixItems``); ``nullable: true``
  adds ``"null"`` to the ``type`` it sits next to. A part that ends up empty,
  or that is beyond the validator's bounds, is dropped whole.
- *Names are the guard's names.* Each tool is keyed by
  :func:`interlock.actions.canonical_action`, so two spellings of one tool are
  one action, and a duplicate is resolved once.
- *Deterministic.* Tools are sorted by name, the notes by what they describe,
  and a duplicate tool keeps the entry of the first server by name - a listing
  with no server name sorts before every named one, and two entries that tie
  are ordered by their content. The same listings in any order give the same
  document and the same notes; serialise with ``sort_keys=True``.
- *Pure.* :func:`draft` reads only the built-in vocabulary layer, writes no
  process-wide layer and never changes its input.
"""
from __future__ import annotations

import json
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from . import contracts, vocabulary
from .actions import canonical_action
from .policy.declarative import SCHEMA_VERSION

#: The two rules every starter carries, in this order.
RULES: Tuple[Dict[str, Any], ...] = (
    {"id": "unclassified-escalate", "verdict": "escalate",
     "reason": "no class for this tool yet: classify it in \"vocabulary\"",
     "when": {"class": "unclassified"}},
    {"id": "destructive-escalate", "verdict": "escalate", "reason": "destructive tool",
     "when": {"class": "write.delete"}},
)

#: What a contract does with a violation in a starter.
ON_VIOLATION = "block"

Listing = Tuple[Optional[str], Any]
Entry = Tuple[Optional[str], Dict[str, Any]]


# --- reading listings ------------------------------------------------------------


def _server_key(server: Optional[str]) -> Tuple[int, str]:
    """Server-name order: an unnamed server sorts before every named one."""
    return (0, "") if server is None else (1, server)


def _named(server: Any) -> Optional[str]:
    return server if isinstance(server, str) and server else None


def _tool_list(payload: Any) -> Optional[List[Any]]:
    """The tools of a ``tools/list`` result (or its JSON-RPC envelope), or a
    bare list of tools; None when *payload* is neither."""
    if isinstance(payload, (list, tuple)):
        return list(payload)
    if not isinstance(payload, Mapping):
        return None
    tools = payload.get("tools")
    if isinstance(tools, (list, tuple)):
        return list(tools)
    result = payload.get("result")
    if isinstance(result, Mapping) and isinstance(result.get("tools"), (list, tuple)):
        return list(result["tools"])
    return None


def _entries_of(server: Optional[str], tools: List[Any], where: str,
                found: List[Entry], skipped: List[Dict[str, Any]]) -> None:
    for index, item in enumerate(tools):
        here = "{}[{}]".format(where, index)
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, Mapping):
            skipped.append({"server": server, "where": here, "why": "not a tool object"})
            continue
        name = item.get("name")
        if not isinstance(name, str) or not canonical_action(name):
            skipped.append({"server": server, "where": here,
                            "why": "a tool needs a non-empty string 'name'"})
            continue
        found.append((server, dict(item)))


def _read(server: Optional[str], payload: Any) -> Tuple[List[Optional[str]], List[Entry],
                                                      List[Dict[str, Any]]]:
    """:func:`tools_in`, plus the servers the listing names (None for one it
    does not name)."""
    server = _named(server)
    found: List[Entry] = []
    skipped: List[Dict[str, Any]] = []
    surfaces = payload.get("surfaces") if isinstance(payload, Mapping) else None
    if isinstance(surfaces, (list, tuple)):
        if server is not None:
            skipped.append({"server": server, "where": "surfaces",
                            "why": "a drift corpus names its own servers; this name is not used"})
        servers: List[Optional[str]] = []
        for index, surface in enumerate(surfaces):
            here = "surfaces[{}]".format(index)
            name = surface.get("name") if isinstance(surface, Mapping) else None
            tools = surface.get("tools") if isinstance(surface, Mapping) else None
            if not isinstance(name, str) or not name or not isinstance(tools, (list, tuple)):
                skipped.append({"server": None, "where": here,
                                "why": "a surface needs a non-empty 'name' and a 'tools' list"})
                continue
            servers.append(name)
            _entries_of(name, list(tools), here + ".tools", found, skipped)
        return servers, found, skipped
    tools = _tool_list(payload)
    if tools is None:
        skipped.append({"server": server, "where": "listing",
                        "why": "not a tools/list result, a list of tools or a drift corpus"})
        return [server], found, skipped
    _entries_of(server, tools, "tools", found, skipped)
    return [server], found, skipped


def tools_in(server: Optional[str], payload: Any) -> Tuple[List[Entry], List[Dict[str, Any]]]:
    """The usable tool entries in one listing, and the parts it skipped.

    *payload* is an MCP ``tools/list`` result (``{"tools": [...]}``, or the
    JSON-RPC response carrying it under ``result``), a bare list of tools, or a
    drift corpus (``{"surfaces": [{"name", "tools"}]}``), each of whose surfaces
    is a server under its own name. A tool is an object with a non-empty string
    ``name`` or, as a corpus records it, a bare name. Returns
    ``([(server, entry), ...], [skipped, ...])``; never raises.
    """
    _, found, skipped = _read(server, payload)
    return found, skipped


# --- classifying -----------------------------------------------------------------


def _builtin_classes() -> Dict[str, FrozenSet[str]]:
    """Canonical name -> its built-in classes, ancestors included. The built-in
    layer only: what another caller registered never changes a draft."""
    out: Dict[str, Set[str]] = {}
    for cls in vocabulary.CLASSES:
        if cls == vocabulary.UNCLASSIFIED:
            continue
        for name in vocabulary.builtin_members(cls):
            out.setdefault(name, set()).add(cls)
    return {name: frozenset(found) for name, found in out.items()}


def _hinted(entry: Mapping[str, Any]) -> FrozenSet[str]:
    """The classes an entry's explicit hints name, as ``classify_listing`` reads them."""
    annotations = entry.get("annotations")
    if not isinstance(annotations, Mapping):
        return frozenset()
    found: Set[str] = set()
    if annotations.get("openWorldHint") is True:
        found.add("egress.network")
    if annotations.get("destructiveHint") is True and annotations.get("readOnlyHint") is not True:
        found.add("write.delete")
    return frozenset(found)


def _implied(classes: FrozenSet[str]) -> FrozenSet[str]:
    """*classes* with their ancestors."""
    out: Set[str] = set()
    for cls in classes:
        parts = cls.split(".")
        out.update(".".join(parts[:end]) for end in range(1, len(parts) + 1))
    return frozenset(out)


def _leaves(classes: FrozenSet[str]) -> List[str]:
    """The most specific of *classes*: none that is an ancestor of another."""
    return sorted(cls for cls in classes
                  if not any(other.startswith(cls + ".") for other in classes))


# --- sanitising a schema ---------------------------------------------------------


class _TooLarge(Exception):
    pass


def _pointer(path: str, *steps: str) -> str:
    """*path* (a JSON Pointer) extended by *steps*, each escaped."""
    for step in steps:
        path += "/" + step.replace("~", "~0").replace("/", "~1")
    return path


def _plain(value: Any) -> Any:
    """*value* as plain JSON, or raise ``ValueError``."""
    try:
        return json.loads(json.dumps(value, allow_nan=False))
    except (TypeError, ValueError, RecursionError):
        raise ValueError("not plain JSON") from None


def _shown(value: Any) -> Any:
    """*value* for the notes: itself when it is plain JSON, else its ``str``."""
    try:
        return _plain(value)
    except ValueError:
        return str(value)


def _readable(keyword: str, value: Any) -> bool:
    """Whether the validator reads ``{keyword: value}`` the way a policy load does."""
    try:
        contracts.compile_contract("starter", {"input": {keyword: value}})
    except (ValueError, RecursionError):
        return False
    return True


class _Sanitiser:
    """Keep the checked subset of one schema part, recording what went."""

    def __init__(self, tool: str, part: str) -> None:
        self.tool = tool
        self.part = part
        self.nodes = 0
        self.patterns: List[Dict[str, Any]] = []
        self.dropped: List[Dict[str, Any]] = []
        self.unchecked: Dict[str, int] = {}
        self.annotations: Dict[str, int] = {}

    def drop(self, path: str, why: str) -> None:
        self.dropped.append({"tool": self.tool, "part": self.part, "path": path, "why": why})

    def schema(self, schema: Mapping[str, Any], path: str, depth: int) -> Dict[str, Any]:
        self.nodes += 1
        if depth > contracts.MAX_DEPTH or self.nodes > contracts.MAX_NODES:
            raise _TooLarge()
        out: Dict[str, Any] = {}
        for keyword, value in schema.items():
            if not isinstance(keyword, str):
                self.drop(path, "a keyword that is not a string")
                continue
            here = _pointer(path, keyword)
            if keyword == "pattern":
                self.patterns.append({"tool": self.tool, "part": self.part, "path": here,
                                      "pattern": _shown(value)})
            elif keyword in contracts.ANNOTATIONS:
                self.annotations[keyword] = self.annotations.get(keyword, 0) + 1
            elif keyword not in contracts.KEYWORDS:
                self.unchecked[keyword] = self.unchecked.get(keyword, 0) + 1
            elif keyword == "properties":
                if isinstance(value, Mapping):
                    out[keyword] = self.properties(value, here, depth)
                else:
                    self.drop(here, "'properties' must map a field name to a schema")
            elif keyword in ("items", "additionalProperties"):
                if isinstance(value, Mapping):
                    out[keyword] = self.schema(value, here, depth + 1)
                elif keyword == "additionalProperties" and isinstance(value, bool):
                    out[keyword] = value
                else:
                    self.drop(here, "{!r} must be {}".format(
                        keyword, "one schema" if keyword == "items" else "a boolean or a schema"))
            else:
                try:
                    plain = _plain(value)
                except ValueError:
                    self.drop(here, "its value is not plain JSON")
                    continue
                if _readable(keyword, plain):
                    out[keyword] = plain
                else:
                    self.drop(here, "the validator cannot read its value")
        self._loosen(schema, out, path)
        return out

    def properties(self, properties: Mapping[str, Any], path: str,
                   depth: int) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for name, sub in properties.items():
            if not isinstance(name, str):
                self.drop(path, "a property name that is not a string")
                continue
            here = _pointer(path, name)
            if isinstance(sub, Mapping):
                out[name] = self.schema(sub, here, depth + 1)
            else:
                # Not a schema the validator reads: accept any value, so a
                # closed object still admits the field.
                out[name] = {}
                self.drop(here, "not a schema object; any value is accepted")
        return out

    def _remove(self, out: Dict[str, Any], path: str, keyword: str, why: str) -> None:
        """Drop ``keyword`` from the draft, and forget the patterns recorded
        under it: the notes must not ask the operator to restore a pattern at a
        path the draft no longer has."""
        del out[keyword]
        pointer = _pointer(path, keyword)
        self.patterns = [p for p in self.patterns
                         if not (p["tool"] == self.tool and p["part"] == self.part
                                 and _under(p["path"], pointer))]
        self.drop(pointer, why)

    def _loosen(self, schema: Mapping[str, Any], out: Dict[str, Any], path: str) -> None:
        """Undo what dropping a keyword would tighten."""
        if "patternProperties" in schema and "additionalProperties" in out:
            self._remove(out, path, "additionalProperties",
                         "which fields are extra depends on 'patternProperties', which is not checked")
        if "properties" in schema and "properties" not in out and "additionalProperties" in out:
            # The fields were dropped as unreadable, so every field would now
            # count as extra: keeping the closure would refuse what the server allows.
            self._remove(out, path, "additionalProperties",
                         "'properties' was dropped, so it would refuse every field")
        if "prefixItems" in schema and "items" in out:
            self._remove(out, path, "items",
                         "it covers the items after 'prefixItems', which is not checked")
        if schema.get("nullable") is True and "type" in out:
            types = [out["type"]] if isinstance(out["type"], str) else list(out["type"])
            if "null" not in types:
                out["type"] = types + ["null"]


def _under(path: str, pointer: str) -> bool:
    return path == pointer or path.startswith(pointer + "/")


class _Notes:
    """What a draft found, accumulated, then rendered sorted."""

    def __init__(self) -> None:
        self.skipped: List[Dict[str, Any]] = []
        self.duplicates: List[Dict[str, Any]] = []
        self.patterns: List[Dict[str, Any]] = []
        self.dropped: List[Dict[str, Any]] = []
        self.unchecked: Dict[str, int] = {}
        self.annotations: Dict[str, int] = {}

    def absorb(self, sanitiser: _Sanitiser) -> None:
        self.patterns += sanitiser.patterns
        self.dropped += sanitiser.dropped
        for into, counts in ((self.unchecked, sanitiser.unchecked),
                             (self.annotations, sanitiser.annotations)):
            for keyword, count in counts.items():
                into[keyword] = into.get(keyword, 0) + count


def _schema_field(entry: Mapping[str, Any], *keys: str) -> Any:
    """The first of *keys* the entry carries (MCP or drift-corpus spelling)."""
    for key in keys:
        value = entry.get(key)
        if value is not None:
            return value
    return None


def _contract(tool: str, entry: Mapping[str, Any], notes: _Notes) -> Optional[Dict[str, Any]]:
    """The drafted contract for one tool, or None when it published no usable schema."""
    spec: Dict[str, Any] = {}
    for part, keys in (("input", ("inputSchema", "input_schema")),
                       ("output", ("outputSchema", "output_schema"))):
        schema = _schema_field(entry, *keys)
        if schema is None:
            continue
        drop = {"tool": tool, "part": part, "path": ""}
        if not isinstance(schema, Mapping):
            notes.dropped.append(dict(drop, why="not a schema object; the part is dropped"))
            continue
        sanitiser = _Sanitiser(tool, part)
        try:
            clean = sanitiser.schema(schema, "", 0)
        except (_TooLarge, RecursionError):
            notes.dropped.append(dict(drop, why="deeper than {} levels or more than {} schemas; "
                                                "the part is dropped".format(
                                                    contracts.MAX_DEPTH, contracts.MAX_NODES)))
            continue
        notes.absorb(sanitiser)
        if not clean:
            notes.dropped.append(dict(drop, why="it constrains nothing once the unchecked "
                                                "keywords are dropped; the part is dropped"))
            continue
        try:
            contracts.compile_contract(tool, {part: clean, "on_violation": ON_VIOLATION})
        except (ValueError, RecursionError) as exc:
            notes.dropped.append(dict(drop, why="the validator cannot read it ({}); the part "
                                                "is dropped".format(exc)))
            continue
        spec[part] = clean
    if not spec:
        return None
    spec["on_violation"] = ON_VIOLATION
    return spec


# --- the draft -------------------------------------------------------------------


def _digest(value: Any) -> str:
    """A content key that orders two entries the same way in any process."""
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError, RecursionError):
        return repr(value)


def _facts(entry: Mapping[str, Any]) -> str:
    """What a duplicate is compared on: its schemas and its hints."""
    return _digest({"input": _schema_field(entry, "inputSchema", "input_schema"),
                    "output": _schema_field(entry, "outputSchema", "output_schema"),
                    "annotations": entry.get("annotations")})


def _plural(count: int, word: str) -> str:
    return "{} {}{}".format(count, word, "" if count == 1 else "s")


def _description(servers: int, tools: int, stripped: int) -> str:
    text = ("A generated starter policy, drafted by interlock policy starter from the tool "
            "listings of {} ({}). It is not reviewed and not enforced: check it with "
            "interlock policy check and interlock policy lint before installing it, then "
            "tighten it from real traffic with interlock scope suggest and interlock "
            "learn.".format(_plural(servers, "server"), _plural(tools, "tool")))
    if stripped:
        text += (" {} stripped from the servers' schemas; rerun the command with --json to "
                 "list {}.".format("1 pattern was" if stripped == 1
                                   else "{} patterns were".format(stripped),
                                   "it" if stripped == 1 else "them"))
    return text


def draft(listings: Sequence[Listing]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Draft a starter policy from recorded tool listings.

    *listings* is a sequence of ``(server_name_or_None, payload)``; see
    :func:`tools_in` for the payloads it reads. Returns ``(document, notes)``:
    the policy document, and a JSON-ready dict of sorted lists and counts
    saying what the draft did:

    - ``servers`` and ``tools``: how many of each (every distinct server name,
      a corpus surface's included, plus one per listing with no server name;
      every distinct tool by canonical name);
    - ``classes``: a histogram of each tool's most specific class under the
      draft (``unclassified`` included); ``builtin``, ``hinted`` and
      ``unclassified``: the tools the built-in vocabulary classifies, the ones
      the ``"vocabulary"`` section classifies from their hints, and the rest;
      ``unapplied_hints``: hint classes on a built-in tool that its built-in
      classes do not imply (not written: the vocabulary section only places
      tools the built-in layer leaves unclassified);
    - ``contracts``: the tools with a drafted contract; ``stripped_patterns``:
      each ``pattern`` removed (``tool``, ``part``, ``path`` - a JSON Pointer
      into that part - and the regex itself); ``unchecked_keywords`` and
      ``annotations``: how many times each keyword was dropped; ``dropped``:
      each checked keyword, or whole part, dropped and why;
    - ``skipped``: listing entries that were not used, and why;
      ``duplicates``: each tool published more than once, which server's entry
      was kept and whether the others carried the same schemas and hints.

    Never raises on a malformed listing, and changes neither its input nor
    any process-wide layer.
    """
    notes = _Notes()
    named: Set[str] = set()
    unnamed = 0
    candidates: Dict[str, List[Entry]] = {}
    for server, payload in listings:
        servers, found, skipped = _read(server, payload)
        notes.skipped += skipped
        for name in servers:
            if name is None:
                unnamed += 1
            else:
                named.add(name)
        for entry in found:
            candidates.setdefault(canonical_action(entry[1]["name"]), []).append(entry)

    builtin = _builtin_classes()
    vocab: Dict[str, Any] = {}
    tools: Dict[str, Any] = {}
    histogram: Dict[str, int] = {}
    builtin_tools: List[str] = []
    hinted_tools: List[str] = []
    unclassified: List[str] = []
    unapplied: List[Dict[str, Any]] = []
    for name in sorted(candidates):
        ranked = sorted(candidates[name],
                        key=lambda item: (_server_key(item[0]), _digest(item[1])))
        kept_server, entry = ranked[0]
        for other_server, other in ranked[1:]:
            notes.duplicates.append({"tool": name, "kept": kept_server, "dropped": other_server,
                                     "same": _facts(other) == _facts(entry)})
        hints = _hinted(entry)
        known = builtin.get(name, frozenset())
        if known:
            classes = known
            builtin_tools.append(name)
            extra = sorted(hints - known)
            if extra:
                unapplied.append({"tool": name, "classes": extra})
        elif hints:
            classes = _implied(hints)
            ordered = sorted(hints)
            vocab[name] = ordered[0] if len(ordered) == 1 else ordered
            hinted_tools.append(name)
        else:
            classes = frozenset({vocabulary.UNCLASSIFIED})
            unclassified.append(name)
        for cls in _leaves(classes):
            histogram[cls] = histogram.get(cls, 0) + 1
        contract = _contract(name, entry, notes)
        if contract is not None:
            tools[name] = contract

    servers = len(named) + unnamed
    stripped = sorted(notes.patterns,
                      key=lambda item: (item["tool"], item["part"], item["path"],
                                        _digest(item["pattern"])))
    document: Dict[str, Any] = {
        "version": SCHEMA_VERSION,
        "name": "generated-starter-{}-{}".format(
            _plural(servers, "server").replace(" ", "-"),
            _plural(len(candidates), "tool").replace(" ", "-")),
        "description": _description(servers, len(candidates), len(stripped)),
        "rules": [json.loads(json.dumps(rule)) for rule in RULES],
    }
    if vocab:
        document["vocabulary"] = vocab
    if tools:
        document["tools"] = tools
    result = {
        "servers": servers,
        "tools": len(candidates),
        "classes": histogram,
        "builtin": builtin_tools,
        "hinted": hinted_tools,
        "unclassified": unclassified,
        "unapplied_hints": unapplied,
        "contracts": sorted(tools),
        "stripped_patterns": stripped,
        "unchecked_keywords": dict(sorted(notes.unchecked.items())),
        "annotations": dict(sorted(notes.annotations.items())),
        "dropped": sorted(notes.dropped,
                          key=lambda item: (item["tool"], item["part"], item["path"], item["why"])),
        "skipped": sorted(notes.skipped,
                          key=lambda item: (_server_key(item["server"]), item["where"],
                                            item["why"])),
        "duplicates": sorted(notes.duplicates,
                             key=lambda item: (item["tool"], _server_key(item["kept"]),
                                               _server_key(item["dropped"]), item["same"])),
    }
    return document, result


__all__ = ["ON_VIOLATION", "RULES", "draft", "tools_in"]
