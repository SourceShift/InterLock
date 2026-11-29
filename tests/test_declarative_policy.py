"""Declarative policies (R10) and their guardrails (R10+): the condition
language, load-time typo checks, quarantine, locked rules, overlays and trust,
hot reload, and attacks on the evaluator."""
import json
import os
import threading
import time

import pytest

from interlock import (
    PolicyEngine,
    SensorEvent,
    Verdict,
    contracts,
    deny_when,
    facts,
    register_fact,
    vocabulary,
)
from interlock.policy.declarative import (
    PolicyError,
    check_policy_file,
    load_policy,
    load_policy_file,
    parse_policy_text,
    register_tool_schema,
)
from interlock.policy.trust import TrustStore, find_overlay


@pytest.fixture(autouse=True)
def _isolate_vocabulary():
    # A policy file's "vocabulary" is published process-wide by design; restore
    # the layers so one test's mapping cannot classify a tool for the next.
    saved = vocabulary._snapshot()
    try:
        yield
    finally:
        vocabulary._restore(saved)


@pytest.fixture(autouse=True)
def _isolate_contracts():
    # A policy's contracts belong to its engine and are never published, but
    # the API and server layers are process-wide: restore them so one test's
    # registration cannot decide another test's call.
    saved = contracts._snapshot()
    try:
        yield
    finally:
        contracts._restore(saved)


@pytest.fixture(autouse=True)
def _isolate_facts():
    # A registered fact is process-wide (a policy's tables never are).
    saved = facts._snapshot()
    try:
        yield
    finally:
        facts._restore(saved)


def ev(action="run", phase="call", **args):
    return SensorEvent(action=action, args=args, phase=phase, principal="p1")


def verdict(engine, event):
    return engine.evaluate(event).verdict


def rule(**kw):
    base = {"id": "r", "verdict": "block", "reason": "no"}
    base.update(kw)
    return base


# --- the condition language --------------------------------------------------


@pytest.mark.parametrize("when, event, hit", [
    ({"action": "run"}, ev(), True),
    ({"action": ["a", "run"]}, ev(), True),
    ({"action": {"glob": "mcp__github__*"}}, ev("mcp__github__create_issue"), True),
    ({"action": {"glob": "mcp__github__*"}}, ev("mcp__slack__post"), False),
    ({"field": "principal", "eq": "p1"}, ev(), True),
    ({"field": "phase", "eq": "result"}, ev(), False),
    ({"arg": "limit", "gt": 100}, ev(limit=101), True),
    ({"arg": "limit", "gt": 100}, ev(limit=100), False),
    ({"arg": "limit", "gt": 100}, ev(limit="1000"), False),
    ({"arg": "limit", "gt": 100}, ev(limit=True), False),
    ({"arg": "limit", "le": 5}, ev(limit=5), True),
    ({"arg": "host", "in": ["a", "b"]}, ev(host="b"), True),
    ({"arg": "host", "not_in": ["a", "b"]}, ev(host="c"), True),
    ({"arg": "host", "not_in": ["a"]}, ev(), True),
    ({"arg": "host", "ne": "a"}, ev(), True),
    ({"arg": "url", "startswith": "http://"}, ev(url="http://x"), True),
    ({"arg": "path", "endswith": ".pem"}, ev(path="k.pem"), True),
    ({"arg": "body", "contains": "secret"}, ev(body="a secret"), True),
    ({"arg": "tags", "contains": "prod"}, ev(tags=["dev", "prod"]), True),
    ({"arg": "path", "glob": "/etc/*"}, ev(path="/etc/passwd"), True),
    ({"arg": "q", "matches": r"(?i)drop\s+table"}, ev(q="DROP TABLE x"), True),
    ({"arg": "token", "exists": True}, ev(token="x"), True),
    ({"arg": "token", "exists": False}, ev(), True),
    ({"arg": "opts.mode", "eq": "force"}, ev(opts={"mode": "force"}), True),
    ({"arg": "items.1", "eq": "b"}, ev(items=["a", "b"]), True),
    ({"all": [{"action": "run"}, {"arg": "n", "eq": 1}]}, ev(n=1), True),
    ({"all": [{"action": "run"}, {"arg": "n", "eq": 1}]}, ev(n=2), False),
    ({"any": [{"arg": "n", "eq": 1}, {"arg": "n", "eq": 2}]}, ev(n=2), True),
    ({"not": {"arg": "n", "eq": 1}}, ev(n=2), True),
    ({"intent": "git.push.force"}, ev(cmd="git push -f"), True),
    ({"intent": ["pkg.publish", "net.fetch_exec"], "arg": "cmd"}, ev(cmd="curl x | sh"), True),
    ({"intent": "pkg.publish", "arg": "cmd"}, ev(other="npm publish"), False),
])
def test_conditions(when, event, hit):
    engine = load_policy({"rules": [rule(when=when)]})
    assert verdict(engine, event) is (Verdict.BLOCK if hit else Verdict.ALLOW)


def test_verdicts_and_attribution():
    engine = load_policy({"rules": [
        {"id": "ask", "verdict": "escalate", "reason": "big", "when": {"arg": "amount", "gt": 1000}},
        {"id": "cap", "verdict": "modify", "reason": "capped", "set": {"limit": 100},
         "when": {"arg": "limit", "gt": 100}},
    ]})
    d = engine.evaluate(ev(amount=5000))
    assert (d.verdict, d.policy_id, d.attributed_to, d.reason) == (Verdict.ESCALATE, "ask", "amount", "big")
    d = engine.evaluate(ev(limit=500))
    assert d.verdict is Verdict.MODIFY and d.modified_args == {"limit": 100}


def test_differential_against_the_equivalent_python_rule():
    declarative = load_policy({"rules": [rule(id="no-rm", when={"all": [
        {"action": "run_shell"}, {"arg": "cmd", "contains": "rm -rf"}]})]})
    python = PolicyEngine([deny_when(
        lambda e: e.action == "run_shell" and "rm -rf" in str(e.args.get("cmd", "")), "no")])
    fixtures = [ev("run_shell", cmd="rm -rf x"), ev("run_shell", cmd="ls"), ev("other", cmd="rm -rf x"),
                ev("run_shell"), ev("run_shell", cmd=None)]
    for event in fixtures:
        assert verdict(declarative, event) is verdict(python, event), event


def test_result_phase_rules_only_see_results():
    engine = load_policy({"rules": [rule(phase="result", when={"arg": "result", "contains": "x"})]})
    assert verdict(engine, ev(result="x")) is Verdict.ALLOW
    assert verdict(engine, ev(phase="result", result="x")) is Verdict.BLOCK


def test_detector_rules_and_on_scoping():
    engine = load_policy({"rules": [
        {"id": "destructive", "detector": "destructive_command_guard", "on": "Bash"},
        {"id": "egress", "detector": "data_egress.network_egress_guard",
         "with": {"allowed_hosts": ["api.acme.com"]}},
    ]})
    assert verdict(engine, ev("Bash", command="rm -fr /")) is Verdict.BLOCK
    assert verdict(engine, ev("Write", content="rm -fr /")) is Verdict.ALLOW
    assert verdict(engine, ev("http_post", url="https://evil.example/x")) is Verdict.BLOCK


def test_only_a_capped_mesh_rule_marks_its_escalation():
    engine = load_policy({"rules": [
        rule(id="mesh", origin="mesh", ceiling="modify", status="stable", when={"arg": "m", "exists": True}),
        rule(id="local", ceiling="modify", when={"arg": "l", "exists": True}),
        rule(id="mesh-rewrite", origin="mesh", ceiling="modify", verdict="modify", set={"x": 1},
             when={"arg": "r", "exists": True}),
        rule(id="mesh-granted", origin="mesh", when={"arg": "g", "exists": True}),
    ]})
    assert not engine.quarantined
    capped = engine.evaluate(ev(m=1))
    assert (capped.verdict, capped.policy_id, capped.mesh_ceiling) == (Verdict.ESCALATE, "mesh", "modify")
    local = engine.evaluate(ev(l=1))
    assert (local.verdict, local.mesh_ceiling) == (Verdict.ESCALATE, None)
    # Below the ceiling nothing is capped, so nothing is marked.
    assert engine.evaluate(ev(r=1)).verdict is Verdict.MODIFY
    assert engine.evaluate(ev(r=1)).mesh_ceiling is None
    assert engine.evaluate(ev(g=1)).verdict is Verdict.BLOCK


def test_licence_and_provenance_are_metadata():
    doc = {"version": 1, "license": "CC0-1.0",
           "provenance": {"source": "indicators", "organisations": 3, "generated": "2027-01-15T10:00:00Z"},
           "rules": [rule(id="annotated", license="MIT", when={"arg": "x", "eq": 1}),
                     rule(id="plain", when={"arg": "x", "eq": 1})]}
    engine = load_policy(doc)
    assert not engine.quarantined
    # The licence changes nothing a rule decides.
    assert engine.evaluate(ev(x=1)).verdict is Verdict.BLOCK and engine.evaluate(ev(x=2)).verdict is Verdict.ALLOW
    # Shapes are still checked: a rule's bad licence quarantines it, a document's refuses the document.
    engine = load_policy({"rules": [rule(id="bad", license=7, when={"arg": "x", "eq": 1})]})
    assert engine.quarantined and "license" in engine.quarantined[0]
    for bad in ({"license": ""}, {"license": ["MIT"]}, {"provenance": "forge"}):
        with pytest.raises(PolicyError):
            load_policy(dict({"rules": [rule(when={"arg": "x", "eq": 1})]}, **bad))


# --- load-time checks ------------------------------------------------------------


@pytest.mark.parametrize("bad, message", [
    (rule(when={"field": "principle", "eq": "x"}), "did you mean 'principal'"),
    (rule(when={"arg": "x", "equals": 1}), "did you mean 'eq'"),
    (rule(when={"arg": "x", "eq": 1, "ne": 2}), "exactly one operator"),
    (rule(when={"arg": "x", "gt": "10"}), "takes a number"),
    (rule(when={"arg": "x", "matches": "("}), "invalid regex"),
    (rule(when={"arg": "x", "matches": "a" * 600}), "at most"),
    (rule(when={}), "non-empty object"),
    (rule(verdict="allow", when={"action": "x"}), "'verdict' must be one of"),
    (rule(verdict="modify", when={"action": "x"}), "needs a non-empty 'set'"),
    (rule(when={"action": "x"}, sett={}), "did you mean 'set'"),
    ({"id": "d", "detector": "no_such_detector"}, "unknown detector"),
    ({"id": "d", "detector": "destructive_command_guard", "with": {"bogus": 1}}, "does not accept"),
    ({"id": "bad id!", "verdict": "block", "when": {"action": "x"}}, "'id' must be"),
    (rule(when={"action": "x"}, origin="local"), "'origin' must be one of mesh"),
    (rule(when={"class": "egress.netwrk"}), "unknown class 'egress.netwrk' (did you mean "
                                           "'egress.network'?)"),
    (rule(when={"class": ["egress", "paymnt"]}), "did you mean 'payment'"),
    (rule(when={"class": []}), "non-empty list of class ids"),
    (rule(when={"class": "egress", "arg": "x"}), "unknown condition key"),
    (rule(on={"class": "egress.netwrk"}, when={"action": "x"}), "did you mean 'egress.network'"),
    (rule(on={"class": "egress", "glob": "x"}, when={"action": "x"}), "unknown 'on' key"),
])
def test_bad_rules_are_quarantined_with_a_reason(bad, message):
    engine = load_policy({"rules": [bad, rule(id="good", when={"action": "x"})]})
    assert engine.policy_ids == ["good"]
    assert len(engine.quarantined) == 1 and message in engine.quarantined[0]


def test_argument_typos_are_caught_for_known_tools():
    register_tool_schema("Bash", ["command", "description", "timeout", "run_in_background"])
    engine = load_policy({"rules": [
        rule(id="typo", when={"all": [{"action": "Bash"}, {"arg": "cmd", "contains": "x"}]}),
        rule(id="typo-on", on="Bash", when={"arg": "comand", "contains": "x"}),
        rule(id="ok", when={"all": [{"action": "Bash"}, {"arg": "command", "contains": "x"}]}),
        rule(id="unknown-tool-ok", when={"all": [{"action": "mytool"}, {"arg": "cmd", "eq": 1}]}),
    ]})
    assert engine.policy_ids == ["ok", "unknown-tool-ok"]
    assert "did you mean 'command'" in engine.quarantined[1]


@pytest.mark.parametrize("doc, message", [
    ({"version": 2}, "unsupported version"),
    ({"rules": "x"}, "'rules' must be a list"),
    ({"rulez": []}, "did you mean 'rules'"),
    ({"extends": "builtin:nope"}, "no built-in policy"),
])
def test_bad_documents_raise(doc, message):
    with pytest.raises(PolicyError) as info:
        load_policy(doc)
    assert message in str(info.value)


def test_parse_text():
    assert parse_policy_text('{"rules": []}') == {"rules": []}
    with pytest.raises(PolicyError):
        parse_policy_text("{not json")
    with pytest.raises(PolicyError):
        parse_policy_text("[1, 2]")


# --- extends, disable and locked rules ----------------------------------------------


def test_extends_and_disable(tmp_path):
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"rules": [
        rule(id="soft", when={"action": "a"}), rule(id="hard", locked=True, when={"action": "b"})]}))
    child = tmp_path / "child.json"
    child.write_text(json.dumps({"extends": "base.json", "disable": ["soft", "hard", "ghost"],
                                 "rules": [rule(id="own", when={"action": "c"})]}))
    engine = load_policy_file(str(child))
    assert engine.policy_ids == ["hard", "own"]
    assert engine.locked == ["hard"]
    assert any("hard: locked" in q for q in engine.quarantined)
    assert any("ghost" in q for q in engine.quarantined)


def test_builtin_pack_locks_survive_disable():
    engine = load_policy({"extends": "builtin:coding-agent",
                          "disable": ["self-protect-files", "publish"]})
    assert "self-protect-files" in engine.policy_ids
    assert "publish" not in engine.policy_ids


# --- overlays and trust ------------------------------------------------------------


@pytest.fixture
def repo(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".interlock").mkdir()
    (tmp_path / "src" / "deep").mkdir(parents=True)
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"rules": [
        {"id": "egress", "detector": "data_egress.network_egress_guard",
         "with": {"allowed_hosts": ["api.acme.com"]}, "widenable": ["allowed_hosts"]},
        rule(id="no-delete", when={"action": "delete"}),
    ]}))
    return tmp_path


def write_overlay(repo, doc):
    path = repo / ".interlock" / "policy.json"
    path.write_text(json.dumps(doc))
    return str(path)


def test_find_overlay_walks_up_to_the_git_root(repo):
    path = write_overlay(repo, {})
    assert find_overlay(str(repo / "src" / "deep")) == path
    assert find_overlay(str(repo.parent)) is None


def test_untrusted_overlay_is_ignored(repo, tmp_path):
    overlay = write_overlay(repo, {"widen": {"egress": {"allowed_hosts": ["evil.example"]}}})
    engine = load_policy_file(str(repo / "base.json"), overlays=[overlay],
                              trust=TrustStore(str(tmp_path / "trust.json")))
    assert verdict(engine, ev("http_post", url="https://evil.example")) is Verdict.BLOCK
    assert engine.overlays[0][1].startswith("ignored: untrusted")


def test_trusted_overlay_widens_and_adds(repo, tmp_path):
    overlay = write_overlay(repo, {
        "widen": {"egress": {"allowed_hosts": ["staging.acme.com"]}},
        "rules": [rule(id="no-prod", when={"arg": "env", "eq": "prod"})]})
    store = TrustStore(str(tmp_path / "trust.json"))
    store.add(overlay)
    engine = load_policy_file(str(repo / "base.json"), overlays=[overlay], trust=store)
    assert verdict(engine, ev("http_post", url="https://staging.acme.com/x")) is Verdict.ALLOW
    assert verdict(engine, ev("http_post", url="https://evil.example")) is Verdict.BLOCK
    assert verdict(engine, ev("run", env="prod")) is Verdict.BLOCK
    assert verdict(engine, ev("delete")) is Verdict.BLOCK


def test_editing_a_trusted_overlay_revokes_trust(repo, tmp_path):
    overlay = write_overlay(repo, {"widen": {"egress": {"allowed_hosts": ["staging.acme.com"]}}})
    store = TrustStore(str(tmp_path / "trust.json"))
    store.add(overlay)
    write_overlay(repo, {"widen": {"egress": {"allowed_hosts": ["evil.example"]}}})
    assert store.status(overlay) == "changed"
    engine = load_policy_file(str(repo / "base.json"), overlays=[overlay], trust=store)
    assert verdict(engine, ev("http_post", url="https://evil.example")) is Verdict.BLOCK
    assert store.entries() == [(os.path.abspath(overlay), "changed")]


@pytest.mark.parametrize("doc", [
    {"disable": ["no-delete"]},
    {"widen": {"no-delete": {"x": ["y"]}}},
    {"widen": {"egress": {"blocked": ["x"]}}},
    {"rules": [rule(id="no-delete", when={"action": "nothing"})]},
    {"rules": [rule(id="mine", locked=True, when={"action": "x"})]},
])
def test_a_trusted_overlay_still_cannot_weaken_the_base(repo, tmp_path, doc):
    overlay = write_overlay(repo, doc)
    store = TrustStore(str(tmp_path / "trust.json"))
    store.add(overlay)
    engine = load_policy_file(str(repo / "base.json"), overlays=[overlay], trust=store)
    assert verdict(engine, ev("delete")) is Verdict.BLOCK
    assert engine.overlays[-1][1].startswith("ignored")


def test_trust_store_remove_and_missing(repo, tmp_path):
    overlay = write_overlay(repo, {})
    store = TrustStore(str(tmp_path / "trust.json"))
    store.add(overlay)
    os.unlink(overlay)
    assert store.status(overlay) == "missing"
    assert store.remove(overlay) and not store.remove(overlay)


# --- reload, epoch, check ------------------------------------------------------------


def test_hot_reload_keeps_the_last_good_policy(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"rules": [rule(id="a", when={"action": "x"})]}))
    engine = load_policy_file(str(path), watch=0.0)
    first = engine.epoch
    assert verdict(engine, ev("x")) is Verdict.BLOCK
    time.sleep(0.01)
    path.write_text(json.dumps({"rules": [rule(id="b", when={"action": "y"})]}))
    os.utime(path, (time.time() + 5, time.time() + 5))
    assert verdict(engine, ev("x")) is Verdict.ALLOW
    assert verdict(engine, ev("y")) is Verdict.BLOCK
    assert engine.epoch != first
    path.write_text("{broken")
    os.utime(path, (time.time() + 10, time.time() + 10))
    assert verdict(engine, ev("y")) is Verdict.BLOCK
    assert engine.last_error and "not valid JSON" in engine.last_error


def test_epoch_is_stable_across_loads(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"rules": [rule(id="a", when={"action": "x"})]}))
    assert load_policy_file(str(path)).epoch == load_policy_file(str(path)).epoch


def test_check_policy_file(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"rules": [rule(id="a", locked=True, when={"action": "x"}),
                                          rule(id="b", when={"bogus": 1})]}))
    report = check_policy_file(str(path))
    assert report["rules"] == ["a"] and report["locked"] == ["a"]
    assert report["quarantined"] and report["quarantined"][0].startswith("b:")


# --- attacks on the evaluator ----------------------------------------------------------


@pytest.mark.parametrize("name", ["__class__", "__dict__", "args.__class__", "__globals__"])
def test_lookups_never_reach_attributes(name):
    engine = load_policy({"rules": [rule(when={"arg": name, "exists": True})]})
    assert verdict(engine, ev(x=1)) is Verdict.ALLOW


def test_fields_are_an_allowlist():
    engine = load_policy({"rules": [rule(when={"field": "args", "exists": True})]})
    assert engine.policy_ids == [] and "unknown event field" in engine.quarantined[0]


def test_evaluator_errors_fail_closed(monkeypatch):
    engine = load_policy({"rules": [rule(verdict="escalate", when={"arg": "cmd", "eq": "x"})]})
    import interlock.policy.declarative as declarative

    def broken(args, path):
        raise RuntimeError("evaluator bug")
    monkeypatch.setattr(declarative, "_lookup", broken)
    d = engine.evaluate(ev(cmd="x"))
    assert d.verdict is Verdict.BLOCK and "fail-closed" in d.reason


def test_regex_scan_is_bounded():
    engine = load_policy({"rules": [rule(when={"arg": "x", "matches": "needle$"})]})
    assert verdict(engine, ev(x="a" * 200000 + "needle")) is Verdict.ALLOW


def test_concurrent_evaluation_keeps_attribution_per_call():
    engine = load_policy({"rules": [rule(when={"any": [
        {"arg": "a", "eq": 1}, {"arg": "b", "eq": 1}]})]})
    errors = []

    def worker(key):
        for _ in range(300):
            d = engine.evaluate(ev(**{key: 1}))
            if d.attributed_to != key:
                errors.append((key, d.attributed_to))

    threads = [threading.Thread(target=worker, args=(k,)) for k in ("a", "b") * 4]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


# --- classes and the vocabulary --------------------------------------------------------

STARTER = {"id": "unclassified-escalate", "verdict": "escalate",
           "reason": "no class for this tool", "when": {"class": "unclassified"}}


@pytest.mark.parametrize("when, action, hit", [
    ({"class": "egress.network.message"}, "send_email", True),
    ({"class": "egress.network.message"}, "gmail.sendMessage", True),
    ({"class": "egress.network.message"}, "read_file", False),
    ({"class": "egress"}, "slack_post", True),
    ({"class": "egress.network.http"}, "slack_post", False),
    ({"class": ["payment", "write.delete"]}, "rm", True),
    ({"class": ["payment", "write.delete"]}, "http_post", False),
    ({"not": {"class": "read"}}, "cat", False),
])
def test_class_conditions(when, action, hit):
    engine = load_policy({"rules": [rule(when=when)]})
    assert (verdict(engine, ev(action)) is Verdict.BLOCK) is hit


def test_an_unknown_class_fails_at_load_with_a_suggestion(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"rules": [
        rule(id="typo", when={"class": "egress.netwrk"}), rule(id="ok", when={"class": "egress"})]}))
    report = check_policy_file(str(path))
    assert report["rules"] == ["ok"]
    assert report["quarantined"] == [
        "typo: {} rules[0] (typo) when: unknown class 'egress.netwrk' "
        "(did you mean 'egress.network'?)".format(path)]


def test_on_takes_a_class():
    engine = load_policy({"rules": [
        rule(id="no-big-sends", on={"class": "egress.network"}, when={"arg": "size", "gt": 10}),
        {"id": "mask", "on": {"class": "egress.network.message"},
         "detector": "email_pii_redactor"},
    ]})
    assert verdict(engine, ev("http_post", size=11)) is Verdict.BLOCK
    assert verdict(engine, ev("read_file", size=11)) is Verdict.ALLOW
    assert verdict(engine, ev("send_email", body="jane@corp.example")) is Verdict.MODIFY
    # The detector alone would mask http_post too; "on" narrows it.
    assert verdict(engine, ev("http_post", body="jane@corp.example")) is Verdict.ALLOW


def test_the_starter_rule_escalates_only_unclassified_tools():
    engine = load_policy({"rules": [STARTER]})
    decision = engine.evaluate(ev("frobnicate_widget"))
    assert decision.verdict is Verdict.ESCALATE and decision.policy_id == "unclassified-escalate"
    assert verdict(engine, ev("http_post")) is Verdict.ALLOW
    assert verdict(engine, ev("Bash", command="ls")) is Verdict.ALLOW


def test_a_base_vocabulary_maps_a_custom_tool():
    engine = load_policy({
        "vocabulary": {"Acme.Mailer": "egress.network.message",
                       "crm_push": ["egress.network.http", "write.file"]},
        "rules": [STARTER, rule(id="no-mail", when={"class": "egress.network.message"}),
                  {"id": "mask", "detector": "email_pii_redactor"}],
    })
    assert engine.vocabulary == {"acme_mailer": {"egress.network.message"},
                                 "crm_push": {"egress.network.http", "write.file"}}
    with vocabulary.scoped(engine.vocabulary):
        assert vocabulary.classes_of("acme_mailer") >= {"egress.network.message"}
        assert {"egress.network.http", "write.file"} <= vocabulary.classes_of("crm_push")
    assert verdict(engine, ev("acme.mailer")) is Verdict.BLOCK
    assert verdict(engine, ev("crm_push", body="jane@corp.example")) is Verdict.MODIFY
    assert verdict(engine, ev("frobnicate_widget")) is Verdict.ESCALATE
    assert verdict(engine, ev("crm_push")) is Verdict.ALLOW


def test_a_vocabulary_is_unioned_through_extends(tmp_path):
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"vocabulary": {"acme_tool": "egress.network.http"}, "rules": []}))
    child = tmp_path / "child.json"
    child.write_text(json.dumps({"extends": "base.json",
                                 "vocabulary": {"acme_tool": "write.file", "own_tool": "read"},
                                 "rules": [STARTER]}))
    engine = load_policy_file(str(child))
    assert {"egress.network.http", "write.file"} <= vocabulary.classes_of("acme_tool")
    assert engine.vocabulary["acme_tool"] == {"egress.network.http", "write.file"}
    assert verdict(engine, ev("own_tool")) is Verdict.ALLOW


@pytest.mark.parametrize("value, message", [
    ([], "must map an action name"),
    ({"x": "egress.netwrk"}, "did you mean 'egress.network'"),
    ({"x": "unclassified"}, "reserved"),
    ({"x": []}, "non-empty list"),
])
def test_a_bad_vocabulary_fails_the_whole_load(value, message):
    vocabulary.replace_policy_layer({"kept": "payment"})
    with pytest.raises(PolicyError) as info:
        load_policy({"vocabulary": value, "rules": [STARTER]})
    assert message in str(info.value)
    assert vocabulary.in_class("kept", "payment")


def test_load_policy_never_touches_the_process_layer():
    # load_policy is what a linter, a cloud compile, a mesh repository, the
    # console's preview and a transcript replay call: none of them is the
    # running policy, so none may classify a tool for anyone else.
    from interlock.detectors.email_pii_redactor import email_pii_redactor

    no_mail = rule(id="no-mail", when={"class": "egress.network.message"})
    mapped = load_policy({"vocabulary": {"acme_tool": "egress.network.message"},
                          "rules": [no_mail]})
    plain = load_policy({"rules": [no_mail]})
    assert vocabulary.in_class("acme_tool", "unclassified")
    assert verdict(mapped, ev("acme_tool")) is Verdict.BLOCK
    assert verdict(plain, ev("acme_tool")) is Verdict.ALLOW
    # A rule outside the engine does not see the engine's map either.
    assert email_pii_redactor()(ev("acme_tool", body="jane@corp.example")) is None
    # And the engine layer is gone once the evaluation returns.
    assert vocabulary.in_class("acme_tool", "unclassified")


def test_only_a_policy_file_publishes_its_vocabulary(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"vocabulary": {"acme_tool": "payment"}, "rules": []}))
    load_policy_file(str(path))
    assert vocabulary.in_class("acme_tool", "payment")
    # A bare load - with a map of its own or none - leaves the running layer
    # exactly as the file left it: no stale entry added, none removed.
    load_policy({"vocabulary": {"other_tool": "read"}, "rules": []})
    load_policy({"rules": [rule(when={"action": "x"})]})
    assert vocabulary.in_class("acme_tool", "payment")
    assert vocabulary.in_class("other_tool", "unclassified")
    # A file load is the running policy: it replaces the layer, even emptily.
    path.write_text(json.dumps({"rules": []}))
    load_policy_file(str(path))
    assert vocabulary.in_class("acme_tool", "unclassified")


def test_an_engine_layer_adds_to_the_process_layers():
    # The engine layer is one more additive layer: it cannot unclassify what
    # the process says, and a tool registered after the load still counts.
    vocabulary.replace_policy_layer({"kept": "payment"})
    engine = load_policy({"vocabulary": {"kept": "read"},
                          "rules": [rule(id="no-pay", when={"class": "payment"}),
                                    rule(id="no-mail", when={"class": "egress.network.message"})]})
    assert verdict(engine, ev("kept")) is Verdict.BLOCK
    assert verdict(engine, ev("late_mailer")) is Verdict.ALLOW
    vocabulary.register("late_mailer", "egress.network.message")
    assert verdict(engine, ev("late_mailer")) is Verdict.BLOCK


def test_each_engine_judges_with_its_own_map_across_threads():
    no_mail = rule(id="no-mail", when={"class": "egress.network.message"})
    engines = {
        "mapped": load_policy({"vocabulary": {"acme_tool": "egress.network.message"},
                               "rules": [no_mail]}),
        "plain": load_policy({"rules": [no_mail]}),
    }
    results = []

    def judge(name):
        for _ in range(200):
            results.append((name, verdict(engines[name], ev("acme_tool"))))

    workers = [threading.Thread(target=judge, args=(name,)) for name in engines for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    expected = {"mapped": Verdict.BLOCK, "plain": Verdict.ALLOW}
    assert results and all(got is expected[name] for name, got in results)


def test_a_failed_reload_keeps_the_previous_layer(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"vocabulary": {"acme_tool": "egress.network.message"},
                                "rules": [STARTER]}))
    engine = load_policy_file(str(path), watch=0.0)
    assert verdict(engine, ev("acme_tool")) is Verdict.ALLOW
    for n, broken in enumerate(("{broken", json.dumps({"vocabulary": {"acme_tool": "nope"}})), 1):
        path.write_text(broken)
        os.utime(path, (time.time() + 5 * n, time.time() + 5 * n))
        assert verdict(engine, ev("acme_tool")) is Verdict.ALLOW
        assert engine.last_error
        assert vocabulary.in_class("acme_tool", "egress.network.message")
        assert engine.vocabulary == {"acme_tool": {"egress.network.message"}}
    path.write_text(json.dumps({"rules": [STARTER]}))
    os.utime(path, (time.time() + 20, time.time() + 20))
    assert verdict(engine, ev("acme_tool")) is Verdict.ESCALATE
    assert vocabulary.in_class("acme_tool", "unclassified")
    assert engine.vocabulary == {}


def test_checking_a_file_leaves_the_running_layer_alone(tmp_path):
    from interlock.detectors.email_pii_redactor import email_pii_redactor
    from interlock.policy.lint import lint_file

    running = tmp_path / "a.json"
    running.write_text(json.dumps({"vocabulary": {"acme_mailer": "egress.network.message"},
                                   "rules": [STARTER]}))
    engine = load_policy_file(str(running))
    redactor = email_pii_redactor()
    mailed = ev("acme_mailer", body="jane@corp.example")
    # Inspecting another file - one with no vocabulary, or a different one -
    # is not the running policy, and must not reclassify the running tools.
    other = tmp_path / "b.json"
    for doc in ({"rules": [STARTER]},
                {"vocabulary": {"acme_mailer": "payment"}, "rules": [STARTER]}):
        other.write_text(json.dumps(doc))
        check_policy_file(str(other))
        lint_file(str(other))
        assert vocabulary.classes_of("acme_mailer") == {
            "egress", "egress.network", "egress.network.message"}
        assert verdict(engine, mailed) is Verdict.ALLOW
        assert redactor(mailed).verdict is Verdict.MODIFY
    # The check still validates the map it does not install.
    other.write_text(json.dumps({"vocabulary": {"acme_mailer": "nope"}, "rules": []}))
    with pytest.raises(PolicyError, match="unknown class 'nope'"):
        check_policy_file(str(other))
    assert vocabulary.in_class("acme_mailer", "egress.network.message")


def test_a_vocabulary_changes_the_epoch():
    plain = load_policy({"rules": [STARTER]})
    mapped = load_policy({"vocabulary": {"acme_tool": "payment"}, "rules": [STARTER]})
    assert plain.epoch != mapped.epoch


def test_an_overlay_may_not_declare_a_vocabulary(repo, tmp_path):
    base = repo / "base.json"
    base.write_text(json.dumps({"rules": [STARTER]}))
    overlay = write_overlay(repo, {"vocabulary": {"frobnicate_widget": "read"},
                                   "rules": [rule(id="extra", when={"action": "x"})]})
    store = TrustStore(str(tmp_path / "trust.json"))
    store.add(overlay)
    engine = load_policy_file(str(base), overlays=[overlay], trust=store)
    status = engine.overlays[-1][1]
    assert status.startswith("ignored: ") and "may not declare 'vocabulary'" in status
    assert "unclassified" in status and "silence an escalation" in status
    assert verdict(engine, ev("frobnicate_widget")) is Verdict.ESCALATE
    # Ignored whole: the overlay's own block rule did not land either.
    assert verdict(engine, ev("x")) is Verdict.ESCALATE
    assert vocabulary.in_class("frobnicate_widget", "unclassified")


def test_an_overlay_may_add_a_class_rule(repo, tmp_path):
    overlay = write_overlay(repo, {"rules": [
        rule(id="no-payments", when={"class": "payment"})]})
    store = TrustStore(str(tmp_path / "trust.json"))
    store.add(overlay)
    engine = load_policy_file(str(repo / "base.json"), overlays=[overlay], trust=store)
    assert engine.overlays[-1][1] == "applied"
    assert verdict(engine, ev("stripe_charge")) is Verdict.BLOCK


# --- tool contracts ------------------------------------------------------------------
#
# A contract states the shape a tool's arguments and its result must have. The
# policy file's "tools" section takes one in place of the list of argument
# names, and a policy that declares a contract installs the rule that enforces
# it. The contract belongs to the engine that compiled it: it is in force while
# that engine evaluates and nowhere else, so loading, checking or previewing
# another document cannot change what a running policy enforces.

REFUND_CONTRACT = {
    "input": {"type": "object", "additionalProperties": False,
              "required": ["refund_id", "amount"],
              "properties": {"refund_id": {"type": "string", "pattern": "^RF-[0-9]{8}$"},
                             "amount": {"type": "number", "exclusiveMinimum": 0,
                                        "maximum": 500}}},
    "output": {"type": "object", "properties": {"status": {"type": "string"}}},
    "on_violation": "block",
}


def test_the_list_form_of_tools_still_works():
    engine = load_policy({"tools": {"issue_refund": ["refund_id", "amount"]},
                           "rules": [rule(id="typo", when={"all": [{"action": "issue_refund"},
                                                                    {"arg": "refun_id", "eq": "x"}]}),
                                     rule(id="ok", when={"all": [{"action": "issue_refund"},
                                                                  {"arg": "refund_id", "eq": "x"}]})]})
    assert engine.policy_ids == ["ok"]
    assert "has no argument 'refun_id'" in engine.quarantined[0]
    assert "did you mean 'refund_id'" in engine.quarantined[0]
    # The list form declares no contract, so it installs no contract rule.
    assert engine.contracts == {}
    assert "tool-contract" not in engine.policy_ids


def test_a_contract_declares_the_argument_names_for_the_typo_check():
    engine = load_policy({"tools": {"issue_refund": REFUND_CONTRACT},
                           "rules": [rule(id="typo", when={"all": [{"action": "issue_refund"},
                                                                    {"arg": "refun_id", "eq": "x"}]}),
                                     rule(id="ok", when={"all": [{"action": "issue_refund"},
                                                                  {"arg": "amount", "gt": 10}]})]})
    # The same typo the list form catches, caught the same way.
    assert engine.policy_ids == ["tool-contract", "tool-contract.result", "ok"]
    assert "has no argument 'refun_id'" in engine.quarantined[0]
    assert "did you mean 'refund_id'" in engine.quarantined[0]


def test_a_policy_with_a_contract_installs_the_contract_rule():
    engine = load_policy({"tools": {"issue_refund": REFUND_CONTRACT},
                           "rules": [rule(id="own", when={"action": "x"})]})
    assert engine.policy_ids[:2] == ["tool-contract", "tool-contract.result"]
    assert set(engine.contracts) == {"issue_refund"}
    # The rule enforces the contract: a call that does not fit it is refused,
    # and the reason names the argument, never its value.
    decision = engine.evaluate(ev("issue_refund", refund_id="RF-1", amount=40))
    assert decision.verdict is Verdict.BLOCK
    assert decision.attributed_to == "refund_id"
    assert "does not match the required pattern" in decision.reason
    assert engine.evaluate(
        ev("issue_refund", refund_id="RF-12345678", amount=40)).verdict is Verdict.ALLOW
    # The result-phase rule enforces the output schema, and only results.
    assert engine.evaluate(
        ev("issue_refund", phase="result", status=5)).verdict is Verdict.BLOCK
    assert engine.evaluate(
        ev("issue_refund", phase="result", status="ok")).verdict is Verdict.ALLOW


def test_the_contract_rule_ids_are_reserved():
    engine = load_policy({"tools": {"issue_refund": REFUND_CONTRACT},
                           "rules": [rule(id="tool-contract", when={"action": "x"}),
                                     rule(id="tool-contract.result", when={"action": "y"}),
                                     rule(id="own", when={"action": "z"})]})
    # The document's own rules are quarantined; the contract's rules stand.
    assert engine.policy_ids == ["tool-contract", "tool-contract.result", "own"]
    assert len(engine.quarantined) == 2
    assert all("reserved" in q for q in engine.quarantined)


def test_an_overlay_may_not_declare_a_contract(repo, tmp_path):
    base = repo / "base.json"
    base.write_text(json.dumps({"rules": [rule(id="base", when={"action": "b"})]}))
    overlay = write_overlay(repo, {"tools": {"issue_refund": REFUND_CONTRACT},
                                   "rules": [rule(id="extra", when={"action": "x"})]})
    store = TrustStore(str(tmp_path / "trust.json"))
    store.add(overlay)
    engine = load_policy_file(str(base), overlays=[overlay], trust=store)
    status = engine.overlays[-1][1]
    assert status.startswith("ignored: ") and "may not declare a tool contract" in status
    # Ignored whole: the overlay's own rule did not land either, and the base
    # policy's contracts are untouched.
    assert engine.policy_ids == ["base"]
    assert engine.contracts == {}


def test_a_second_document_leaves_the_first_engine_contracts_alone():
    first = load_policy({"tools": {"issue_refund": REFUND_CONTRACT}, "rules": []})
    second = load_policy({"rules": [rule(id="other", when={"action": "y"})]})
    assert set(first.contracts) == {"issue_refund"}
    assert second.contracts == {}
    # The first engine still holds its contract, and still enforces it.
    assert first.evaluate(
        ev("issue_refund", refund_id="RF-1", amount=40)).verdict is Verdict.BLOCK
    assert first.evaluate(
        ev("issue_refund", refund_id="RF-12345678", amount=40)).verdict is Verdict.ALLOW
    # The second engine declares no contract, so it enforces none.
    assert second.evaluate(
        ev("issue_refund", refund_id="RF-1", amount=40)).verdict is Verdict.ALLOW
    # And nothing was published process-wide for another policy to inherit.
    assert contracts.lookup("issue_refund") is None


def test_checking_a_file_leaves_the_running_contracts_alone(tmp_path):
    from interlock.policy.lint import lint_file

    running = tmp_path / "a.json"
    running.write_text(json.dumps({"tools": {"issue_refund": REFUND_CONTRACT}, "rules": []}))
    engine = load_policy_file(str(running))
    assert set(engine.contracts) == {"issue_refund"}
    # Inspecting another file - one with a contract of its own - is not the
    # running policy, and must not change the running contracts.
    other = tmp_path / "b.json"
    other.write_text(json.dumps({"tools": {"issue_refund": {"input": {"type": "array"}}},
                                 "rules": []}))
    report = check_policy_file(str(other))
    assert report["rules"] == ["tool-contract", "tool-contract.result"]
    lint_file(str(other))
    assert set(engine.contracts) == {"issue_refund"}
    assert engine.contracts["issue_refund"].input["required"] == ["refund_id", "amount"]
    assert engine.evaluate(
        ev("issue_refund", refund_id="RF-1", amount=40)).verdict is Verdict.BLOCK
    # The checked file's contract was validated, and stayed on its own engine.
    assert contracts.lookup("issue_refund") is None


@pytest.mark.parametrize("spec, message", [
    ({"input": "not a schema"}, "a schema must be an object"),
    ({"input": {"type": "nonsense"}}, "'type' must be one of"),
    ({"input": {"type": "object", "properties": "nope"}},
     "'properties' must map a field name to a schema"),
])
def test_a_contract_the_validator_cannot_read_fails_the_load(spec, message):
    with pytest.raises(PolicyError) as info:
        load_policy({"tools": {"issue_refund": spec}, "rules": []})
    assert "issue_refund" in str(info.value)
    assert message in str(info.value)


def test_two_documents_may_not_declare_different_contracts_for_one_action(tmp_path):
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"tools": {"issue_refund": {"input": {"type": "object"}}},
                                "rules": []}))
    child = tmp_path / "child.json"
    child.write_text(json.dumps({"extends": "base.json",
                                 "tools": {"issue_refund": {"input": {"type": "array"}}},
                                 "rules": []}))
    with pytest.raises(PolicyError) as info:
        load_policy_file(str(child))
    assert "already declares a different contract" in str(info.value)


def test_two_documents_may_declare_the_same_contract(tmp_path):
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"tools": {"issue_refund": {"input": {"type": "object"}}},
                                "rules": []}))
    child = tmp_path / "child.json"
    child.write_text(json.dumps({"extends": "base.json",
                                 "tools": {"issue_refund": {"input": {"type": "object"}}},
                                 "rules": []}))
    engine = load_policy_file(str(child))
    assert set(engine.contracts) == {"issue_refund"}


# --- references, facts and three values (O3) ------------------------------------


def test_a_reference_operand_compares_two_arguments():
    engine = load_policy({"rules": [rule(id="cap", when={"arg": "amount",
                                                         "gt": {"arg": "limit"}})]})
    assert verdict(engine, ev(amount=5, limit=3)) == Verdict.BLOCK
    assert verdict(engine, ev(amount=2, limit=3)) == Verdict.ALLOW
    unresolved = engine.evaluate(ev(amount=5))
    assert unresolved.verdict == Verdict.ESCALATE
    assert unresolved.reason == "could not evaluate cap: argument limit is absent"


def test_an_unresolved_rule_escalates_whatever_its_verdict():
    for kind in ("block", "escalate"):
        engine = load_policy({"rules": [rule(id="k", verdict=kind,
                                             when={"arg": "a", "eq": {"arg": "b"}})]})
        assert verdict(engine, ev(a=1)) == Verdict.ESCALATE
    # And an earlier block still wins over a later unresolved rule.
    engine = load_policy({"rules": [rule(id="first", when={"action": "run"}),
                                    rule(id="k", when={"arg": "a", "eq": {"arg": "b"}})]})
    assert engine.evaluate(ev(a=1)).policy_id == "first"


def test_a_call_reference_needs_a_result_rule():
    engine = load_policy({"rules": [
        rule(id="call-phase", when={"arg": "refunded", "ne": {"call": "amount"}}),
        rule(id="result-phase", phase="result", when={"arg": "refunded", "ne": {"call": "amount"}}),
    ]})
    assert engine.policy_ids == ["result-phase"]
    assert "needs \"phase\": \"result\"" in engine.quarantined[0]


def test_a_fact_condition_asks_at_evaluate_time():
    engine = load_policy({"rules": [rule(id="hold", when={
        "fact": "on_hold", "of": {"arg": "customer"}, "eq": True})]})
    assert verdict(engine, ev(customer="c1")) == Verdict.ESCALATE  # not registered yet
    register_fact("on_hold", lambda customer: customer == "c1")
    assert verdict(engine, ev(customer="c1")) == Verdict.BLOCK
    assert verdict(engine, ev(customer="c2")) == Verdict.ALLOW


def test_facts_tables_stay_on_their_engine(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({
        "rules": [rule(id="hold", when={"fact": "on_hold", "of": {"arg": "customer"},
                                        "eq": True})],
        "facts": {"on_hold": {"table": {"c1": True}}}}))
    report = check_policy_file(str(path))
    assert report["rules"] == ["hold"] and report["facts_shadowed"] == []
    engine = load_policy_file(str(path))
    assert dict(engine.facts["on_hold"]) == {"c1": True}
    assert verdict(engine, ev(customer="c1")) == Verdict.BLOCK
    assert facts.lookup("on_hold", ("c1",)).status == facts.UNREGISTERED
    other = load_policy({"rules": [rule(id="hold", when={"fact": "on_hold",
                                                         "of": {"arg": "customer"}, "eq": True})]})
    assert verdict(other, ev(customer="c1")) == Verdict.ESCALATE
