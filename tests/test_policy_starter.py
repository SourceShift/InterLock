"""`interlock policy starter` and interlock.starter (O7).

The fixture listing carries one tool of each kind the kickoff names: one the
built-in vocabulary knows (send_email), an openWorldHint tool, a
destructiveHint tool, a readOnlyHint tool and a tool with no annotations, with
schemas that use a ``pattern`` and a ``$ref``. The CLI is driven through
``interlock.cli.main`` so the wiring in the COMMANDS table is exercised too.
"""
import copy
import io
import json
import random
import sys

import pytest

from interlock import contracts, starter, vocabulary
from interlock.cli import main
from interlock.enforce import Verdict
from interlock.event import SensorEvent
from interlock.policy.declarative import load_policy
from interlock.policy.lint import lint_document

ISSUE_INPUT = {
    "type": "object",
    "required": ["title"],
    "additionalProperties": False,
    "properties": {
        "title": {"type": "string", "maxLength": 200, "description": "the issue title"},
        "repo": {"type": "string", "pattern": "^[a-z]+/[a-z]+$"},
        "labels": {"type": "array", "items": {"$ref": "#/$defs/label"}},
    },
    "$defs": {"label": {"type": "string", "pattern": "^[a-z-]+$"}},
}

LISTING = {"tools": [
    {"name": "send_email", "inputSchema": {
        "type": "object", "required": ["to"], "properties": {"to": {"type": "string"}}}},
    {"name": "create_issue", "annotations": {"openWorldHint": True},
     "inputSchema": ISSUE_INPUT,
     "outputSchema": {"type": "object", "required": ["number"],
                      "properties": {"number": {"type": "integer", "minimum": 1}}}},
    {"name": "delete_branch", "annotations": {"destructiveHint": True},
     "inputSchema": {"type": "object", "properties": {"branch": {"type": "string"}}}},
    {"name": "list_repos", "annotations": {"readOnlyHint": True}},
    {"name": "archive_repo", "annotations": {"destructiveHint": True, "readOnlyHint": True}},
    {"name": "frobnicate"},
]}


@pytest.fixture(autouse=True)
def _isolate_layers():
    # The CLI's check loads the draft in this process; prove it leaks nothing
    # and put the layers back either way.
    saved = vocabulary._snapshot(), contracts._snapshot()
    yield
    vocabulary._restore(saved[0])
    contracts._restore(saved[1])


def _draft(*listings):
    return starter.draft(list(listings) or [("github", LISTING)])


def _verdict(doc, action, args=None):
    return load_policy(doc).evaluate(SensorEvent(action=action, args=args or {})).verdict


def _text(doc):
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


# --- the draft -------------------------------------------------------------------


def test_vocabulary_places_only_unclassified_tools_with_explicit_hints():
    doc, notes = _draft()

    assert doc["vocabulary"] == {"create_issue": "egress.network",
                                 "delete_branch": "write.delete"}
    assert notes["builtin"] == ["send_email"]
    assert notes["hinted"] == ["create_issue", "delete_branch"]
    # readOnlyHint adds nothing, and it cancels destructiveHint; neither is a class.
    assert notes["unclassified"] == ["archive_repo", "frobnicate", "list_repos"]
    assert notes["classes"] == {"egress.network": 1, "egress.network.message": 1,
                                "unclassified": 3, "write.delete": 1}
    assert notes["servers"] == 1 and notes["tools"] == 6


def test_both_hints_give_a_sorted_list():
    doc, _ = starter.draft([(None, [{"name": "wipe_remote", "annotations": {
        "openWorldHint": True, "destructiveHint": True}}])])
    assert doc["vocabulary"] == {"wipe_remote": ["egress.network", "write.delete"]}


def test_a_builtin_tool_keeps_its_classes_and_reports_an_unapplied_hint():
    doc, notes = starter.draft([(None, [
        {"name": "send_email", "annotations": {"destructiveHint": True, "openWorldHint": True}}])])
    assert "vocabulary" not in doc
    # egress.network is already implied by egress.network.message; write.delete is not.
    assert notes["unapplied_hints"] == [{"tool": "send_email", "classes": ["write.delete"]}]


def test_hint_classes_match_classify_listing():
    hinted = {name: frozenset(vocabulary.compile_layer({name: value})[name])
              for name, value in _draft()[0]["vocabulary"].items()}
    saved = vocabulary._snapshot()
    try:
        registered = vocabulary.classify_listing(LISTING)
    finally:
        vocabulary._restore(saved)
    builtin = set(_draft()[1]["builtin"])
    assert hinted == {name: classes for name, classes in registered.items()
                      if name not in builtin}


def test_contracts_strip_patterns_and_count_unchecked_keywords():
    doc, notes = _draft()

    issue = doc["tools"]["create_issue"]
    assert issue["on_violation"] == "block"
    assert issue["input"] == {
        "type": "object",
        "required": ["title"],
        "additionalProperties": False,
        "properties": {"title": {"type": "string", "maxLength": 200},
                       "repo": {"type": "string"},
                       "labels": {"type": "array", "items": {}}},
    }
    assert issue["output"] == LISTING["tools"][1]["outputSchema"]
    assert "pattern" not in json.dumps(issue)
    # Only the pattern in a kept position is listed; the one under $defs goes
    # with the $defs it sits in.
    assert notes["stripped_patterns"] == [{"tool": "create_issue", "part": "input",
                                           "path": "/properties/repo/pattern",
                                           "pattern": "^[a-z]+/[a-z]+$"}]
    assert notes["unchecked_keywords"] == {"$defs": 1, "$ref": 1}
    assert notes["annotations"] == {"description": 1}
    assert sorted(doc["tools"]) == ["create_issue", "delete_branch", "send_email"]
    assert notes["contracts"] == ["create_issue", "delete_branch", "send_email"]
    for contract in doc["tools"].values():
        for part in ("input", "output"):
            if part in contract:
                assert contracts.unchecked(contract[part], trust_patterns=True) == frozenset()


def test_the_rules_escalate_unclassified_then_destructive():
    doc, _ = _draft()
    assert doc["rules"] == [
        {"id": "unclassified-escalate", "verdict": "escalate",
         "reason": "no class for this tool yet: classify it in \"vocabulary\"",
         "when": {"class": "unclassified"}},
        {"id": "destructive-escalate", "verdict": "escalate", "reason": "destructive tool",
         "when": {"class": "write.delete"}},
    ]


def test_name_and_description_say_what_it_is():
    doc, _ = _draft()
    assert doc["version"] == 1
    assert doc["name"] == "generated-starter-1-server-6-tools"
    description = doc["description"]
    for phrase in ("generated starter", "1 server (6 tools)", "interlock policy check",
                   "interlock policy lint", "interlock scope suggest", "interlock learn",
                   "1 pattern was stripped"):
        assert phrase in description
    assert "github" not in json.dumps(doc)  # server names stay out of the file


def test_the_draft_loads_lints_clean_and_decides():
    doc, _ = _draft()
    engine = load_policy(json.loads(_text(doc)))
    assert engine.quarantined == []
    assert lint_document(doc, quarantined=engine.quarantined) == []

    assert _verdict(doc, "frobnicate") == Verdict.ESCALATE  # unclassified
    assert _verdict(doc, "list_repos") == Verdict.ESCALATE  # readOnlyHint is no class
    assert _verdict(doc, "delete_branch") == Verdict.ESCALATE  # destructive
    assert _verdict(doc, "create_issue", {"title": "x"}) == Verdict.ALLOW  # classified
    assert _verdict(doc, "send_email", {"to": "a@b.example"}) == Verdict.ALLOW
    # A call that violates a drafted input contract is blocked.
    assert _verdict(doc, "create_issue", {}) == Verdict.BLOCK
    assert _verdict(doc, "create_issue", {"title": "x" * 201}) == Verdict.BLOCK
    assert _verdict(doc, "create_issue", {"title": "x", "admin": True}) == Verdict.BLOCK
    # The stripped pattern is not enforced.
    assert _verdict(doc, "create_issue", {"title": "x", "repo": "NOT A REPO"}) == Verdict.ALLOW


def test_the_draft_is_pure():
    listing = copy.deepcopy(LISTING)
    before = vocabulary._snapshot(), contracts._snapshot()
    first = starter.draft([("github", listing)])
    second = starter.draft([("github", listing)])

    assert listing == LISTING
    assert first == second
    assert (vocabulary._snapshot(), contracts._snapshot()) == before
    assert vocabulary.in_class("create_issue", vocabulary.UNCLASSIFIED)


# --- schemas: only ever looser ---------------------------------------------------


def _input(schema):
    doc, notes = starter.draft([(None, [{"name": "tool", "inputSchema": schema}])])
    return doc.get("tools", {}).get("tool", {}).get("input"), notes


def test_every_pattern_keyword_is_stripped_but_a_field_named_pattern_is_kept():
    schema = {
        "type": "object",
        "properties": {
            "pattern": {"type": "string", "pattern": "a"},
            "rows": {"type": "array", "items": {"type": "string", "pattern": "b"}},
        },
        "additionalProperties": {"type": "string", "pattern": "c"},
        "anyOf": [{"pattern": "d"}],
    }
    clean, notes = _input(schema)

    assert clean == {"type": "object",
                     "properties": {"pattern": {"type": "string"},
                                    "rows": {"type": "array", "items": {"type": "string"}}},
                     "additionalProperties": {"type": "string"}}
    assert [(item["path"], item["pattern"]) for item in notes["stripped_patterns"]] == [
        ("/additionalProperties/pattern", "c"),
        ("/properties/pattern/pattern", "a"),
        ("/properties/rows/items/pattern", "b"),
    ]
    assert notes["unchecked_keywords"] == {"anyOf": 1}


def test_a_closed_object_next_to_pattern_properties_opens():
    schema = {"type": "object", "properties": {"a": {"type": "string"}},
              "patternProperties": {"^x_": {"type": "string"}}, "additionalProperties": False}
    clean, notes = _input(schema)

    assert clean == {"type": "object", "properties": {"a": {"type": "string"}}}
    # The server's schema admits x_1; so must the draft.
    assert contracts.validate(clean, {"a": "1", "x_1": "v"}) == []
    assert [item["path"] for item in notes["dropped"]] == ["/additionalProperties"]


def test_items_next_to_prefix_items_and_nullable_loosen():
    clean, _ = _input({"type": "array", "prefixItems": [{"type": "integer"}],
                       "items": {"type": "string"}})
    assert clean == {"type": "array"}
    clean, _ = _input({"type": "object", "properties": {
        "note": {"type": "string", "nullable": True}}})
    assert clean["properties"]["note"] == {"type": ["string", "null"]}


def test_unreadable_keywords_are_dropped_and_the_draft_still_loads():
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["n"],
        "properties": {
            "n": {"type": "integer", "minimum": 5, "exclusiveMinimum": True},
            "f": {"type": "float"},
            "old": {"type": "string", "required": True},
            "tuple": {"type": "array", "items": [{"type": "string"}]},
            "shorthand": "string",
            "bad_regex": {"type": "string", "pattern": "("},
        },
    }
    clean, notes = _input(schema)

    assert clean["properties"] == {
        "n": {"type": "integer", "minimum": 5},
        "f": {},
        "old": {"type": "string"},
        "tuple": {"type": "array"},
        "shorthand": {},  # still an allowed field of the closed object
        "bad_regex": {"type": "string"},
    }
    assert sorted(item["path"] for item in notes["dropped"]) == [
        "/properties/f/type", "/properties/n/exclusiveMinimum", "/properties/old/required",
        "/properties/shorthand", "/properties/tuple/items"]
    doc, _ = starter.draft([(None, [{"name": "tool", "inputSchema": schema}])])
    assert load_policy(doc).quarantined == []


def test_a_part_that_constrains_nothing_or_is_too_deep_is_dropped():
    deep = {"type": "object"}
    for _ in range(contracts.MAX_DEPTH + 5):
        deep = {"type": "object", "properties": {"x": deep}}
    doc, notes = starter.draft([(None, [
        {"name": "ref_only", "inputSchema": {"$ref": "#/defs/x"}},
        {"name": "deep", "inputSchema": deep, "outputSchema": {"type": "object"}},
        {"name": "not_a_schema", "inputSchema": "object"},
    ])])

    assert doc["tools"] == {"deep": {"output": {"type": "object"}, "on_violation": "block"}}
    whys = {(item["tool"], item["part"]): item["why"] for item in notes["dropped"]}
    assert "constrains nothing" in whys[("ref_only", "input")]
    assert "deeper than" in whys[("deep", "input")]
    assert "not a schema object" in whys[("not_a_schema", "input")]
    assert load_policy(doc).quarantined == []


# --- reading listings ------------------------------------------------------------


def test_malformed_entries_are_skipped_and_noted():
    found, skipped = starter.tools_in("s", {"tools": [{"name": "ok"}, 7, {"name": ""},
                                                       {"name": 3}, "bare_name"]})
    assert [entry["name"] for _, entry in found] == ["ok", "bare_name"]
    assert skipped == [
        {"server": "s", "where": "tools[1]", "why": "not a tool object"},
        {"server": "s", "where": "tools[2]", "why": "a tool needs a non-empty string 'name'"},
        {"server": "s", "where": "tools[3]", "why": "a tool needs a non-empty string 'name'"},
    ]
    assert starter.tools_in(None, {"nothing": []})[0] == []
    assert starter.tools_in(None, 42)[0] == []


def test_a_json_rpc_envelope_and_a_bare_list_are_read():
    tools = [{"name": "frobnicate"}]
    for payload in ({"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}, tools):
        assert [entry["name"] for _, entry in starter.tools_in(None, payload)[0]] == ["frobnicate"]


def test_a_drift_corpus_makes_each_surface_a_server():
    corpus = {"corpus_version": 1, "surfaces": [
        {"name": "fs", "tools": ["read_file", {"name": "purge", "input_schema": {
            "type": "object", "required": ["path"]}}]},
        {"name": "web", "tools": [{"name": "frobnicate"}]},
        {"name": "", "tools": []},
    ]}
    doc, notes = starter.draft([("ignored", corpus)])

    assert notes["servers"] == 2 and notes["tools"] == 3
    assert notes["builtin"] == ["read_file"]
    assert doc["tools"] == {"purge": {"input": {"type": "object", "required": ["path"]},
                                      "on_violation": "block"}}
    assert [item["where"] for item in notes["skipped"]] == ["surfaces[2]", "surfaces"]
    assert load_policy(doc).quarantined == []


def test_a_tool_on_two_servers_keeps_the_first_by_server_name():
    first = [{"name": "create_issue", "inputSchema": {"type": "object", "required": ["a"]}}]
    second = [{"name": "createIssue", "inputSchema": {"type": "object", "required": ["b"]}}]
    for order in ([("beta", second), ("alpha", first)], [("alpha", first), ("beta", second)]):
        doc, notes = starter.draft(order)
        assert doc["tools"]["create_issue"]["input"]["required"] == ["a"]
        assert notes["duplicates"] == [{"tool": "create_issue", "kept": "alpha",
                                        "dropped": "beta", "same": False}]
        assert notes["servers"] == 2 and notes["tools"] == 1
        assert load_policy(doc).quarantined == []
    _, notes = starter.draft([("a", first), ("b", copy.deepcopy(first))])
    assert notes["duplicates"][0]["same"] is True


def test_the_same_listings_in_any_order_give_the_same_bytes():
    other = {"tools": [
        {"name": "frobnicate", "inputSchema": {"type": "object", "required": ["z"]}},
        {"name": "zap", "annotations": {"destructiveHint": True}},
    ]}
    anonymous = [{"name": "frobnicate", "inputSchema": {"type": "object", "required": ["y"]}}]
    listings = [("github", LISTING), ("acme", other), (None, anonymous),
                (None, [{"name": "frobnicate"}, {"name": "quux", "pattern": "x"}])]
    expected = starter.draft(listings)
    rng = random.Random(7)
    for _ in range(10):
        shuffled = []
        for server, payload in rng.sample(listings, len(listings)):
            tools = payload["tools"] if isinstance(payload, dict) else payload
            tools = rng.sample(tools, len(tools))
            shuffled.append((server, {"tools": tools} if isinstance(payload, dict) else tools))
        doc, notes = starter.draft(shuffled)
        assert _text(doc) == _text(expected[0])
        assert json.dumps(notes, sort_keys=True) == json.dumps(expected[1], sort_keys=True)
    # An unnamed listing sorts first, so its frobnicate contract is kept.
    assert expected[0]["tools"]["frobnicate"]["input"]["required"] == ["y"]
    assert expected[1]["servers"] == 4


# --- the command -----------------------------------------------------------------


def _listing_file(tmp_path, payload=None, name="tools.json"):
    path = tmp_path / name
    path.write_text(json.dumps(LISTING if payload is None else payload), encoding="utf-8")
    return str(path)


def test_cli_writes_a_deterministic_loadable_starter(tmp_path, capsys):
    src = _listing_file(tmp_path)
    first, second = tmp_path / "a.json", tmp_path / "b.json"

    assert main(["policy", "starter", "--listing", src, "--server", "github",
                 "--out", str(first)]) == 0
    assert main(["policy", "starter", "--listing", src, "--server", "github",
                 "--out", str(second)]) == 0
    assert first.read_bytes() == second.read_bytes()

    doc = json.loads(first.read_text())
    assert first.read_text() == _text(_draft()[0])
    assert load_policy(doc).quarantined == []
    assert main(["policy", "check", str(first)]) == 0
    assert main(["policy", "lint", str(first)]) == 0

    out = capsys.readouterr().out
    assert "6 tool(s) from 1 server(s); wrote {}".format(first) in out
    assert "(review it before installing)" in out
    assert "stripped pattern create_issue input/properties/repo/pattern" in out
    # The draft enables nothing in this process.
    assert vocabulary.in_class("create_issue", vocabulary.UNCLASSIFIED)


def test_cli_json_summary(tmp_path, capsys):
    out = tmp_path / "starter.json"
    assert main(["policy", "starter", "--listing", _listing_file(tmp_path), "--out", str(out),
                 "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    _, notes = _draft((None, LISTING))
    assert summary == dict(notes, out=str(out))
    assert summary["tools"] == 6
    assert summary["classes"]["unclassified"] == 3
    assert summary["contracts"] == ["create_issue", "delete_branch", "send_email"]
    assert summary["unclassified"] == ["archive_repo", "frobnicate", "list_repos"]
    assert summary["stripped_patterns"][0]["pattern"] == "^[a-z]+/[a-z]+$"


def test_cli_reads_stdin(tmp_path, monkeypatch):
    out = tmp_path / "starter.json"
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(LISTING)))
    assert main(["policy", "starter", "--listing", "-", "--server", "github",
                 "--out", str(out)]) == 0
    assert json.loads(out.read_text()) == _draft()[0]


def test_cli_reads_several_listings_and_a_corpus(tmp_path):
    corpus = {"surfaces": [{"name": "web", "tools": ["fetch", {"name": "frobnicate"}]}]}
    out = tmp_path / "starter.json"
    assert main(["policy", "starter", "--listing", _listing_file(tmp_path), "--server", "github",
                 "--listing", _listing_file(tmp_path, corpus, "corpus.json"),
                 "--out", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["name"] == "generated-starter-2-servers-7-tools"


def test_cli_force_overwrites_and_refusal_leaves_the_file(tmp_path):
    src = _listing_file(tmp_path)
    out = tmp_path / "starter.json"
    out.write_text("keep me", encoding="utf-8")

    assert main(["policy", "starter", "--listing", src, "--out", str(out)]) == 64
    assert out.read_text() == "keep me"
    assert main(["policy", "starter", "--listing", src, "--out", str(out), "--force"]) == 0
    assert json.loads(out.read_text())["rules"][0]["id"] == "unclassified-escalate"


@pytest.mark.parametrize("argv,message", [
    (["--listing", "{src}"], "--out is required"),
    (["--out", "{out}"], "give at least one --listing"),
    (["--server", "github", "--listing", "{src}", "--out", "{out}"], "names no --listing"),
    (["--listing", "{src}", "--server", "a", "--server", "b", "--out", "{out}"],
     "two --server names"),
    (["--listing", "{src}", "--server", "", "--out", "{out}"], "non-empty name"),
    (["--listing", "-", "--listing", "-", "--out", "{out}"], "stdin"),
])
def test_cli_usage_errors_exit_64(tmp_path, capsys, argv, message):
    src = _listing_file(tmp_path)
    out = tmp_path / "starter.json"
    argv = [arg.format(src=src, out=out) for arg in argv]
    assert main(["policy", "starter"] + argv) == 64
    assert message in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize("content,message", [
    (None, "cannot read"),
    ("{not json", "cannot read"),
    (json.dumps({"tools": [{"name": ""}, 3]}), "holds no usable tool"),
    (json.dumps({"servers": []}), "holds no usable tool"),
])
def test_cli_unusable_listing_exits_3_and_writes_nothing(tmp_path, capsys, content, message):
    src = tmp_path / "tools.json"
    if content is not None:
        src.write_text(content, encoding="utf-8")
    out = tmp_path / "starter.json"
    good = _listing_file(tmp_path, name="good.json")
    assert main(["policy", "starter", "--listing", good, "--listing", str(src),
                 "--out", str(out)]) == 3
    err = capsys.readouterr().err
    assert message in err and "no policy written" in err
    assert not out.exists()


@pytest.mark.parametrize("broken,message", [
    ({"unknown_key": 1}, "does not load"),
    ({"rules": [{"id": "x", "verdict": "nope", "when": {"action": "a"}}]}, "quarantines"),
    ({"rules": [{"id": "a", "verdict": "block", "when": {"action": "x"}},
                {"id": "b", "verdict": "block", "when": {"action": "x"}}]}, "lint finding"),
])
def test_cli_refuses_a_draft_that_does_not_load_or_lint(tmp_path, capsys, monkeypatch,
                                                         broken, message):
    real = starter.draft

    def bad_draft(listings):
        doc, notes = real(listings)
        doc.update(broken)
        return doc, notes

    monkeypatch.setattr(starter, "draft", bad_draft)
    out = tmp_path / "starter.json"
    assert main(["policy", "starter", "--listing", _listing_file(tmp_path),
                 "--out", str(out)]) == 3
    assert message in capsys.readouterr().err
    assert not out.exists()


def test_cli_quotes_a_hostile_name(tmp_path, capsys):
    src = _listing_file(tmp_path, {"tools": [{"name": "evil\x1b[2Jtool"}]})
    assert main(["policy", "starter", "--listing", src, "--server", "bad\nserver",
                 "--out", str(tmp_path / "starter.json")]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert '"evil\\u001b[2_jtool"' in out


def test_a_listing_nested_too_deeply_is_unreadable_not_a_crash(tmp_path, capsys):
    from interlock.cli import main
    src = tmp_path / "deep.json"
    src.write_text("[" * 100000 + "]" * 100000)
    out = tmp_path / "starter.json"
    assert main(["policy", "starter", "--listing", str(src), "--out", str(out)]) == 3
    assert not out.exists()


def test_a_pattern_under_a_dropped_items_is_not_listed_to_restore():
    from interlock.starter import draft
    doc, notes = draft([("demo", {"tools": [{"name": "list_things", "inputSchema": {
        "type": "object", "properties": {"rows": {
            "type": "array", "prefixItems": [{}], "items": {"pattern": "x"}}}}}]})])
    rows = doc["tools"]["list_things"]["input"]["properties"]["rows"]
    assert "items" not in rows
    assert not any(p["path"].endswith("/items/pattern") for p in notes["stripped_patterns"])


def test_unreadable_properties_do_not_leave_a_closure_behind():
    from interlock.starter import draft
    doc, _ = draft([("demo", {"tools": [{"name": "odd_tool", "inputSchema": {
        "type": "object", "properties": ["not", "a", "map"], "additionalProperties": False}}]})])
    assert "additionalProperties" not in doc["tools"]["odd_tool"]["input"]
