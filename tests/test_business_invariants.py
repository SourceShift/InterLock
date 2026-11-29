"""Business invariants (O3): references as operands, fact lookups, three-valued
conditions where unresolved escalates, result rules that read their call, and
the native planner declining all of it."""
import dataclasses
import json
import threading
import time

import pytest

import interlock
from interlock import (
    Blocked,
    NotApproved,
    PolicyEngine,
    SensorEvent,
    Verdict,
    contracts,
    facts,
    guard,
    guard_mcp_session,
    register_fact,
    unregister_fact,
    vocabulary,
)
from interlock.adapters import get_adapter, run_hook
from interlock.cli import main
from interlock.flow import MAX_PENDING_CALLS
from interlock.interceptors import mcp
from interlock.interceptors.mcp import enforce_tool_call, enforce_tool_result
from interlock.policy import native
from interlock.policy.declarative import (
    PolicyError,
    Unresolved,
    check_policy_file,
    load_policy,
    load_policy_file,
)
from interlock.policy.lint import FACT_SHADOWED, lint_document
from interlock.receipt import set_sink
from interlock.sink import InMemorySink


@pytest.fixture(autouse=True)
def _isolate():
    # Registered facts, contracts and the vocabulary are process-wide, and so
    # is the call memory and the installed engine: restore all of them.
    saved_facts = facts._snapshot()
    saved_contracts = contracts._snapshot()
    saved_words = vocabulary._snapshot()
    mcp._call_memory.clear()
    try:
        yield
    finally:
        facts._restore(saved_facts)
        contracts._restore(saved_contracts)
        vocabulary._restore(saved_words)
        mcp._call_memory.clear()
        interlock.install(engine=PolicyEngine())
        set_sink(None)


def rule(**kw):
    base = {"id": "r", "verdict": "block", "reason": "r"}
    base.update(kw)
    return base


def ev(action="issue_refund", phase="call", principal="agent-a", call_id=None, **args):
    return SensorEvent(action=action, args=args, phase=phase, principal=principal,
                       call_id=call_id)


def decide(engine, **kw):
    return engine.evaluate(ev(**kw))


REFUND_CAP = rule(id="refund-cap", on="issue_refund", reason="more than paid",
                  when={"arg": "amount", "gt": {"arg": "order_total"}})
OWN_ORDERS = rule(id="own-orders", on="issue_refund", reason="not your order",
                  when={"not": {"fact": "order_owner", "of": {"arg": "order_id"},
                                "eq": {"field": "principal"}}})


# --- references -------------------------------------------------------------------


def test_an_argument_compares_with_another_argument():
    engine = load_policy({"rules": [REFUND_CAP]})
    assert decide(engine, amount=600, order_total=500).verdict == Verdict.BLOCK
    assert decide(engine, amount=400, order_total=500).verdict == Verdict.ALLOW


def test_an_absent_reference_escalates_naming_the_argument():
    engine = load_policy({"rules": [REFUND_CAP]})
    decision = decide(engine, amount=600)
    assert decision.verdict == Verdict.ESCALATE
    assert decision.reason == "could not evaluate refund-cap: argument order_total is absent"
    assert decision.policy_id == "refund-cap"


def test_an_absent_subject_escalates_too():
    engine = load_policy({"rules": [REFUND_CAP]})
    decision = decide(engine, order_total=500)
    assert decision.verdict == Verdict.ESCALATE
    assert decision.reason == "could not evaluate refund-cap: argument amount is absent"


def test_a_number_against_a_string_under_gt_escalates_never_raises():
    engine = load_policy({"rules": [REFUND_CAP]})
    decision = decide(engine, amount=600, order_total="500")
    assert decision.verdict == Verdict.ESCALATE
    assert decision.reason == ("could not evaluate refund-cap: argument amount and argument "
                               "order_total cannot be compared with gt")


@pytest.mark.parametrize("left, right", [
    (True, 1), (1, True), (None, 3), ([1], 2), ({"a": 1}, 2), (float("nan"), 2),
    (2, float("nan")),
])
def test_ordering_odd_pairings_are_unresolved(left, right):
    engine = load_policy({"rules": [REFUND_CAP]})
    assert decide(engine, amount=left, order_total=right).verdict == Verdict.ESCALATE


def test_strings_order_with_strings():
    engine = load_policy({"rules": [rule(when={"arg": "b", "gt": {"arg": "a"}})]})
    assert decide(engine, a="apple", b="banana").verdict == Verdict.BLOCK
    assert decide(engine, a="banana", b="apple").verdict == Verdict.ALLOW


def test_eq_is_json_equality_true_is_not_one():
    engine = load_policy({"rules": [rule(when={"arg": "a", "eq": {"arg": "b"}})]})
    assert decide(engine, a=True, b=1).verdict == Verdict.ALLOW
    assert decide(engine, a=1, b=1.0).verdict == Verdict.BLOCK
    assert decide(engine, a={"x": [1, 2]}, b={"x": [1, 2]}).verdict == Verdict.BLOCK
    assert decide(engine, a={"x": [1, True]}, b={"x": [1, 1]}).verdict == Verdict.ALLOW
    assert decide(engine, a=None, b=None).verdict == Verdict.BLOCK


def test_a_field_reference_and_an_unset_field():
    engine = load_policy({"rules": [rule(id="owner", when={"arg": "owner",
                                                           "ne": {"field": "principal"}})]})
    assert decide(engine, owner="agent-a").verdict == Verdict.ALLOW
    assert decide(engine, owner="agent-b").verdict == Verdict.BLOCK
    # An unset principal must never equal (or differ from) an owner.
    decision = decide(engine, principal=None, owner="agent-a")
    assert decision.verdict == Verdict.ESCALATE
    assert decision.reason == "could not evaluate owner: field principal is not set"


def test_in_reference_and_contains_reference():
    engine = load_policy({"rules": [
        rule(id="not-allowed", when={"arg": "region", "not_in": {"arg": "allowed"}}),
        rule(id="mentions", when={"arg": "note", "contains": {"arg": "customer"}}),
    ]})
    assert decide(engine, region="eu", allowed=["eu", "us"], note="x",
                  customer="acme").verdict == Verdict.ALLOW
    assert decide(engine, region="apac", allowed=["eu"], note="x",
                  customer="acme").policy_id == "not-allowed"
    assert decide(engine, region="eu", allowed="eu", note="x",
                  customer="acme").verdict == Verdict.ESCALATE
    assert decide(engine, region="eu", allowed=["eu"], note="for acme",
                  customer="acme").policy_id == "mentions"


def test_a_literal_object_compares_as_written():
    engine = load_policy({"rules": [rule(when={"arg": "cfg", "eq": {"literal": {"arg": "x"}}})]})
    assert decide(engine, cfg={"arg": "x"}).verdict == Verdict.BLOCK
    assert decide(engine, cfg={"arg": "y"}).verdict == Verdict.ALLOW


def test_a_literal_is_copied_at_load():
    doc = {"rules": [rule(when={"arg": "cfg", "eq": {"literal": {"k": [1]}}})]}
    engine = load_policy(doc)
    doc["rules"][0]["when"]["eq"]["literal"]["k"].append(2)
    assert decide(engine, cfg={"k": [1]}).verdict == Verdict.BLOCK


@pytest.mark.parametrize("operand, message", [
    ({"arg": "x", "field": "principal"}, "a reference is exactly one of"),
    ({"argg": "x"}, "did you mean 'arg'"),
    ({}, "an empty object"),
    ({"value": 1}, "wrap it in {\"literal\": ...}"),
    ({"arg": ""}, "non-empty name"),
    ({"arg": 3}, "non-empty name"),
    ({"field": "principle"}, "did you mean 'principal'"),
])
def test_a_malformed_reference_fails_at_load(operand, message):
    engine = load_policy({"rules": [rule(id="bad", when={"arg": "a", "eq": operand}),
                                    rule(id="good", when={"action": "x"})]})
    assert engine.policy_ids == ["good"]
    assert len(engine.quarantined) == 1 and message in engine.quarantined[0]


@pytest.mark.parametrize("op", ["exists", "glob", "matches"])
def test_pattern_and_presence_operators_take_no_reference(op):
    engine = load_policy({"rules": [rule(id="bad", when={"arg": "a", op: {"arg": "b"}}),
                                    rule(id="good", when={"action": "x"})]})
    assert engine.policy_ids == ["good"]
    assert "not a reference" in engine.quarantined[0]


def test_a_reference_argument_is_checked_against_the_tool_schema():
    engine = load_policy({
        "tools": {"issue_refund": ["amount", "order_total", "order_id"]},
        "rules": [rule(id="typo", on="issue_refund",
                       when={"arg": "amount", "gt": {"arg": "order_totl"}}),
                  rule(id="good", on="issue_refund",
                       when={"arg": "amount", "gt": {"arg": "order_total"}})]})
    assert engine.policy_ids == ["good"]
    assert "did you mean 'order_total'" in engine.quarantined[0]


@pytest.mark.parametrize("when", [
    {"arg": "refunded", "ne": {"call": "amount"}},
    {"all": [{"action": "issue_refund"}, {"arg": "refunded", "ne": {"call": "amount"}}]},
    {"not": {"any": [{"arg": "refunded", "eq": {"call": "amount"}}]}},
    {"fact": "order_owner", "of": {"call": "order_id"}, "exists": True},
    {"fact": "order_owner", "of": [{"arg": "x"}, {"call": "order_id"}], "exists": True},
    {"fact": "order_owner", "of": {"arg": "order_id"}, "eq": {"call": "owner"}},
])
def test_a_call_reference_in_a_call_phase_rule_fails_at_load(when):
    engine = load_policy({"rules": [rule(id="bad", when=when),
                                    rule(id="good", when={"action": "x"})]})
    assert engine.policy_ids == ["good"]
    assert "needs \"phase\": \"result\"" in engine.quarantined[0]
    # The same condition in a result rule loads.
    assert load_policy({"rules": [rule(id="ok", phase="result", when=when)]}).policy_ids == ["ok"]


def test_rules_without_references_keep_literal_semantics():
    # A missing argument is still `ne` anything and never unresolved.
    engine = load_policy({"rules": [rule(id="ne", when={"arg": "a", "ne": 1}),
                                    rule(id="gt", when={"arg": "b", "gt": 1})]})
    assert decide(engine).policy_id == "ne"
    assert decide(engine, a=1, b="9").verdict == Verdict.ALLOW


def test_out_of_scope_events_never_escalate():
    engine = load_policy({"rules": [REFUND_CAP]})
    assert decide(engine, action="lookup_order").verdict == Verdict.ALLOW


def test_an_unresolved_modify_rule_escalates_without_rewriting():
    engine = load_policy({"rules": [rule(id="cap", verdict="modify", set={"amount": 0},
                                         when={"arg": "amount", "gt": {"arg": "order_total"}})]})
    decision = decide(engine, amount=10)
    assert decision.verdict == Verdict.ESCALATE and not decision.modified_args
    assert decide(engine, amount=10, order_total=5).verdict == Verdict.MODIFY


def test_an_unresolved_value_has_no_truth_value():
    with pytest.raises(TypeError):
        bool(Unresolved("argument x is absent"))


# --- three-valued logic -------------------------------------------------------------

# Each part is true, false or unresolved for the event {t: 1, f: 0} (u absent).
PART = {
    "T": {"arg": "t", "eq": {"literal": 1}},
    "F": {"arg": "f", "eq": {"literal": 1}},
    "U": {"arg": "u", "eq": {"literal": 1}},
}
OUTCOME = {"T": Verdict.BLOCK, "F": Verdict.ALLOW, "U": Verdict.ESCALATE}
KLEENE_ALL = {("T", "T"): "T", ("T", "F"): "F", ("T", "U"): "U",
              ("F", "T"): "F", ("F", "F"): "F", ("F", "U"): "F",
              ("U", "T"): "U", ("U", "F"): "F", ("U", "U"): "U"}
KLEENE_ANY = {("T", "T"): "T", ("T", "F"): "T", ("T", "U"): "T",
              ("F", "T"): "T", ("F", "F"): "F", ("F", "U"): "U",
              ("U", "T"): "T", ("U", "F"): "U", ("U", "U"): "U"}


def _verdict_of(when):
    engine = load_policy({"rules": [rule(id="k", when=when)]})
    return engine.evaluate(SensorEvent(action="x", args={"t": 1, "f": 0})).verdict


@pytest.mark.parametrize("pair", sorted(KLEENE_ALL))
def test_kleene_all(pair):
    assert _verdict_of({"all": [PART[pair[0]], PART[pair[1]]]}) == OUTCOME[KLEENE_ALL[pair]]


@pytest.mark.parametrize("pair", sorted(KLEENE_ANY))
def test_kleene_any(pair):
    assert _verdict_of({"any": [PART[pair[0]], PART[pair[1]]]}) == OUTCOME[KLEENE_ANY[pair]]


@pytest.mark.parametrize("part, negated", [("T", "F"), ("F", "T"), ("U", "U")])
def test_kleene_not(part, negated):
    assert _verdict_of({"not": PART[part]}) == OUTCOME[negated]


def test_an_exists_guard_keeps_a_rule_quiet_instead_of_escalating():
    engine = load_policy({"rules": [rule(id="cap", when={"all": [
        {"arg": "order_total", "exists": True},
        {"arg": "amount", "gt": {"arg": "order_total"}}]})]})
    assert decide(engine, amount=600).verdict == Verdict.ALLOW
    assert decide(engine, amount=600, order_total=500).verdict == Verdict.BLOCK


def test_unresolved_reports_the_first_missing_part():
    engine = load_policy({"rules": [rule(id="two", when={"any": [
        {"arg": "a", "gt": {"arg": "x"}}, {"arg": "b", "gt": {"arg": "y"}}]})]})
    assert decide(engine, a=1, b=1).reason == "could not evaluate two: argument x is absent"


# --- facts ------------------------------------------------------------------------


def _owners(order_id):
    return {"ORD-1": "agent-a"}.get(order_id)


def test_a_registered_fact_allows_own_orders_and_blocks_others():
    engine = load_policy({"rules": [OWN_ORDERS]})
    register_fact("order_owner", _owners)
    assert decide(engine, order_id="ORD-1").verdict == Verdict.ALLOW
    blocked = decide(engine, order_id="ORD-2")  # no answer: owned by nobody
    assert blocked.verdict == Verdict.BLOCK and blocked.reason == "not your order"
    register_fact("order_owner", lambda order_id: "agent-b")
    assert decide(engine, order_id="ORD-1").verdict == Verdict.BLOCK


def test_the_kickoff_smoke_policy():
    engine = load_policy({"version": 1, "rules": [REFUND_CAP, OWN_ORDERS]})
    register_fact("order_owner", _owners)
    assert decide(engine, order_id="ORD-1", amount=40, order_total=50).verdict == Verdict.ALLOW
    assert decide(engine, order_id="ORD-1", amount=60, order_total=50).verdict == Verdict.BLOCK
    assert decide(engine, order_id="ORD-2", amount=10, order_total=50).verdict == Verdict.BLOCK
    assert decide(engine, order_id="ORD-1", amount=40).verdict == Verdict.ESCALATE


def test_an_unregistered_fact_escalates():
    engine = load_policy({"rules": [OWN_ORDERS]})
    decision = decide(engine, order_id="ORD-1")
    assert decision.verdict == Verdict.ESCALATE
    assert decision.reason == "could not evaluate own-orders: fact order_owner is not registered"
    register_fact("order_owner", _owners)
    assert unregister_fact("order_owner") is True
    assert unregister_fact("order_owner") is False
    assert decide(engine, order_id="ORD-1").verdict == Verdict.ESCALATE


def test_a_raising_fact_escalates_with_the_exception_type_only():
    engine = load_policy({"rules": [OWN_ORDERS]})

    def broken(order_id):
        raise KeyError("db password is hunter2")

    register_fact("order_owner", broken)
    decision = decide(engine, order_id="ORD-1")
    assert decision.verdict == Verdict.ESCALATE
    assert decision.reason == "could not evaluate own-orders: fact order_owner failed (KeyError)"
    assert "hunter2" not in decision.reason


def test_a_fact_that_times_out_escalates_and_its_thread_is_abandoned():
    engine = load_policy({"rules": [OWN_ORDERS]})
    release = threading.Event()

    def slow(order_id):
        release.wait(5)
        return "agent-a"

    register_fact("order_owner", slow, timeout_s=0.05)
    try:
        started = time.monotonic()
        decision = decide(engine, order_id="ORD-1")
        assert time.monotonic() - started < 2
        assert decision.verdict == Verdict.ESCALATE
        assert decision.reason == "could not evaluate own-orders: fact order_owner timed out"
    finally:
        release.set()


def test_hung_lookups_are_bounded(monkeypatch):
    monkeypatch.setattr(facts, "MAX_ABANDONED", 2)
    release = threading.Event()
    calls = []

    def hang(order_id):
        calls.append(order_id)
        release.wait(5)
        return "agent-a"

    register_fact("order_owner", hang, timeout_s=0.02)
    try:
        for n in range(4):
            assert facts.lookup("order_owner", ("ORD-{}".format(n),)).status == facts.TIMED_OUT
        assert len(calls) == 2  # past the bound, no new thread was started
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while facts.lookup("order_owner", ("ORD-9",)).status != facts.ANSWERED:
        assert time.monotonic() < deadline
        time.sleep(0.02)


def test_registering_a_hung_fact_again_keeps_the_bound(monkeypatch):
    monkeypatch.setattr(facts, "MAX_ABANDONED", 2)
    release = threading.Event()
    calls = []

    def hang(order_id):
        calls.append(order_id)
        release.wait(5)
        return "agent-a"

    try:
        for n in range(4):
            register_fact("order_owner", hang, timeout_s=0.02)
            assert facts.lookup("order_owner", ("ORD-{}".format(n),)).status == facts.TIMED_OUT
        unregister_fact("order_owner")
        register_fact("order_owner", hang, timeout_s=0.02)
        assert facts.lookup("order_owner", ("ORD-5",)).status == facts.TIMED_OUT
        assert len(calls) == 2  # a fresh registration started no new thread
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while facts.lookup("order_owner", ("ORD-9",)).status != facts.ANSWERED:
        assert time.monotonic() < deadline
        time.sleep(0.02)


def test_an_unresolved_operand_escalates_before_asking():
    engine = load_policy({"rules": [OWN_ORDERS]})
    asked = []
    register_fact("order_owner", lambda order_id: asked.append(order_id) or "agent-a")
    decision = decide(engine)
    assert decision.reason == "could not evaluate own-orders: argument order_id is absent"
    assert asked == []


def test_a_fact_is_asked_once_per_event():
    calls = []

    def owner(order_id):
        calls.append(order_id)
        return "agent-a"

    engine = load_policy({"rules": [
        OWN_ORDERS,
        rule(id="known", when={"not": {"fact": "order_owner", "of": {"arg": "order_id"},
                                       "exists": True}}),
        rule(id="mine", when={"fact": "order_owner", "of": [{"arg": "order_id"}],
                              "ne": {"field": "principal"}}),
    ]})
    register_fact("order_owner", owner)
    assert decide(engine, order_id="ORD-1").verdict == Verdict.ALLOW
    assert calls == ["ORD-1"]
    decide(engine, order_id="ORD-1")
    assert calls == ["ORD-1", "ORD-1"]  # a new event asks again
    assert facts.lookup("order_owner", ("ORD-1",)).value == "agent-a"
    assert len(calls) == 3  # outside an evaluation nothing is memoised


def test_a_fact_with_several_operands_and_a_literal_comparison():
    engine = load_policy({"rules": [rule(id="limit", when={
        "fact": "refund_limit", "of": [{"arg": "customer"}, "EUR"], "lt": 100})]})
    register_fact("refund_limit", lambda customer, currency: 50 if customer == "c1" else 500)
    assert decide(engine, customer="c1").verdict == Verdict.BLOCK
    assert decide(engine, customer="c2").verdict == Verdict.ALLOW


@pytest.mark.parametrize("op", ["lt", "gt"])
@pytest.mark.parametrize("answer", ["50", True, None, [1]],
                         ids=["string", "bool", "no-answer", "list"])
def test_a_fact_that_cannot_be_compared_with_a_literal_escalates(op, answer):
    # Written as a plain value, not {"literal": 100}: still three-valued, so
    # an answer that is not a number never lets the call through.
    engine = load_policy({"rules": [rule(id="limit", when={
        "fact": "refund_limit", "of": {"arg": "customer"}, op: 100})]})
    register_fact("refund_limit", lambda customer: answer)
    decision = decide(engine, customer="c1")
    assert decision.verdict == Verdict.ESCALATE
    assert decision.reason == ("could not evaluate limit: fact refund_limit and the "
                               "literal cannot be compared with {}".format(op))


def test_a_fact_compares_with_a_literal_as_json():
    engine = load_policy({"rules": [
        rule(id="one", when={"fact": "flag", "of": [], "eq": 1}),
        rule(id="listed", when={"fact": "flag", "of": [], "in": [1, 2]})]})
    register_fact("flag", lambda: True)
    assert decide(engine).verdict == Verdict.ALLOW  # true is not 1
    register_fact("flag", lambda: 1.0)
    assert decide(engine).policy_id == "one"  # 1.0 is 1
    engine = load_policy({"rules": [rule(id="not-one", when={
        "fact": "flag", "of": [], "ne": 1})]})
    register_fact("flag", lambda: True)
    assert decide(engine).verdict == Verdict.BLOCK


def test_a_fact_pattern_and_presence_tests_stay_two_valued():
    engine = load_policy({"rules": [
        rule(id="glob", when={"fact": "owner", "of": [], "glob": "acme/*"}),
        rule(id="known", when={"not": {"fact": "owner", "of": [], "exists": True}})]})
    register_fact("owner", lambda: 7)
    assert decide(engine).verdict == Verdict.ALLOW


def test_a_fact_answer_never_reaches_a_reason_or_a_receipt():
    sink = InMemorySink()
    set_sink(sink)
    engine = load_policy({"rules": [rule(id="leak", when={
        "fact": "secret_owner", "of": {"arg": "order_id"}, "eq": {"field": "principal"}})]})
    register_fact("secret_owner", lambda order_id: "agent-a-TOPSECRET")
    interlock.install(engine=engine)

    @guard(principal="agent-a")
    def issue_refund(order_id):
        return {"ok": True}

    assert issue_refund(order_id="ORD-1") == {"ok": True}
    dumped = json.dumps([dataclasses.asdict(r) for r in sink.receipts], default=str)
    assert "TOPSECRET" not in dumped


def test_register_fact_validates_its_arguments():
    with pytest.raises(ValueError):
        register_fact("bad name!", _owners)
    with pytest.raises(TypeError):
        register_fact("order_owner", "not callable")
    with pytest.raises(ValueError):
        register_fact("order_owner", _owners, timeout_s=0)
    with pytest.raises(ValueError):
        register_fact("order_owner", _owners, timeout_s=True)
    with pytest.raises(ValueError):
        register_fact("order_owner", _owners, timeout_s=float("inf"))

    async def coroutine(order_id):
        return "agent-a"

    with pytest.raises(ValueError):
        register_fact("order_owner", coroutine)


@pytest.mark.parametrize("when, message", [
    ({"fact": "bad name!", "of": [], "exists": True}, "'fact' must name a fact"),
    ({"fact": "f", "exists": True}, "needs 'of'"),
    ({"fact": "f", "of": [], "equals": 1}, "did you mean 'eq'"),
    ({"fact": "f", "of": [], "eq": 1, "ne": 2}, "exactly one operator"),
    ({"fact": "f", "of": [[1, 2]], "eq": 1}, "wrap a list"),
    ({"fact": "f", "of": {"argg": "x"}, "eq": 1}, "a reference is exactly one of"),
    ({"fact": "f", "of": [], "glob": {"arg": "x"}}, "not a reference"),
])
def test_a_malformed_fact_condition_fails_at_load(when, message):
    engine = load_policy({"rules": [rule(id="bad", when=when),
                                    rule(id="good", when={"action": "x"})]})
    assert engine.policy_ids == ["good"]
    assert message in engine.quarantined[0]


# --- policy tables ------------------------------------------------------------------

TABLE = {"order_owner": {"table": {"ORD-1": "agent-a"}}}


def test_a_policy_table_answers_the_fact():
    engine = load_policy({"rules": [OWN_ORDERS], "facts": TABLE})
    assert engine.facts["order_owner"]["ORD-1"] == "agent-a"
    assert decide(engine, order_id="ORD-1").verdict == Verdict.ALLOW
    assert decide(engine, order_id="ORD-2").verdict == Verdict.BLOCK
    # A table answers one string operand; anything else is unresolved.
    assert decide(engine, order_id=1).reason == (
        "could not evaluate own-orders: fact order_owner takes one string operand from its table")


def test_a_registered_callable_wins_over_a_table_and_the_clash_is_reported(tmp_path):
    doc = {"rules": [OWN_ORDERS], "facts": TABLE}
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(doc))
    assert check_policy_file(str(path))["facts_shadowed"] == []
    assert lint_document(doc) == []
    register_fact("order_owner", lambda order_id: "agent-b")
    engine = load_policy(doc)
    assert decide(engine, order_id="ORD-1").verdict == Verdict.BLOCK
    assert check_policy_file(str(path))["facts_shadowed"] == ["order_owner"]
    findings = lint_document(doc)
    assert [(f.code, f.rule) for f in findings] == [(FACT_SHADOWED, "facts.order_owner")]
    assert main(["policy", "lint", str(path)]) == 1
    unregister_fact("order_owner")
    assert decide(engine, order_id="ORD-1").verdict == Verdict.ALLOW


def test_tables_are_engine_scoped_never_process_wide(tmp_path):
    with_table = load_policy({"rules": [OWN_ORDERS], "facts": TABLE})
    without = load_policy({"rules": [OWN_ORDERS]})
    assert decide(with_table, order_id="ORD-1").verdict == Verdict.ALLOW
    assert decide(without, order_id="ORD-1").verdict == Verdict.ESCALATE
    # Nothing outside an evaluation sees the table either.
    assert facts.lookup("order_owner", ("ORD-1",)).status == facts.UNREGISTERED
    # Not even the running policy publishes it.
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"rules": [OWN_ORDERS], "facts": TABLE}))
    running = load_policy_file(str(path))
    assert decide(running, order_id="ORD-1").verdict == Verdict.ALLOW
    assert facts.lookup("order_owner", ("ORD-1",)).status == facts.UNREGISTERED
    assert decide(without, order_id="ORD-1").verdict == Verdict.ESCALATE


def test_a_reload_keeps_the_new_table(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"rules": [OWN_ORDERS], "facts": TABLE}))
    engine = load_policy_file(str(path))
    path.write_text(json.dumps({"rules": [OWN_ORDERS],
                                "facts": {"order_owner": {"table": {"ORD-1": "agent-b"}}}}))
    assert engine.reload() is True
    assert decide(engine, order_id="ORD-1").verdict == Verdict.BLOCK


def test_a_table_is_copied_at_load():
    doc = {"rules": [OWN_ORDERS], "facts": {"order_owner": {"table": {"ORD-1": "agent-a"}}}}
    engine = load_policy(doc)
    doc["facts"]["order_owner"]["table"]["ORD-1"] = "agent-b"
    assert decide(engine, order_id="ORD-1").verdict == Verdict.ALLOW


@pytest.mark.parametrize("tables, message", [
    ([], "'facts' must map"),
    ({"bad name!": {"table": {}}}, "is not a fact name"),
    ({"f": {"rows": {}}}, "unknown key"),
    ({"f": {"table": []}}, "needs a 'table' object"),
    ({"f": "x"}, "must be an object"),
])
def test_a_malformed_facts_section_fails_the_load(tables, message):
    with pytest.raises(PolicyError) as info:
        load_policy({"rules": [], "facts": tables})
    assert message in str(info.value)


def test_an_extending_file_may_not_change_a_table(tmp_path):
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"rules": [], "facts": TABLE}))
    same = load_policy({"extends": str(base), "rules": [OWN_ORDERS], "facts": TABLE})
    assert decide(same, order_id="ORD-1").verdict == Verdict.ALLOW
    with pytest.raises(PolicyError) as info:
        load_policy({"extends": str(base), "rules": [],
                     "facts": {"order_owner": {"table": {"ORD-1": "agent-b"}}}})
    assert "different table" in str(info.value)


def test_an_overlay_may_not_declare_facts():
    engine = load_policy({"rules": [OWN_ORDERS]},
                         overlays=[("overlay.json", {"rules": [], "facts": TABLE})])
    assert engine.overlays[0][1].startswith("ignored: ")
    assert "may not declare 'facts'" in engine.overlays[0][1]
    assert engine.facts == {}


# --- results read their call -----------------------------------------------------------

REFUND_MATCHES = rule(id="refund-matches", on="issue_refund", phase="result",
                      reason="refunded a different amount",
                      when={"arg": "refunded", "ne": {"call": "amount"}})


def test_a_result_rule_reads_its_call_through_guard():
    interlock.install(engine=load_policy({"rules": [REFUND_MATCHES]}))
    reported = {"refunded": 30}

    @guard()
    def issue_refund(order_id, amount):
        return dict(reported)

    with pytest.raises(Blocked) as info:
        issue_refund("ORD-1", 50)
    assert info.value.decision.policy_id == "refund-matches"
    reported["refunded"] = 50
    assert issue_refund("ORD-1", 50) == {"refunded": 50}
    assert len(mcp._call_memory) == 0


def test_a_result_rule_reads_its_call_through_an_mcp_session():
    class Session:
        def call_tool(self, name, arguments=None):
            return {"refunded": 30 if arguments["amount"] == 50 else arguments["amount"]}

    session = Session()
    guard_mcp_session(session, engine=load_policy({"rules": [REFUND_MATCHES]}))
    with pytest.raises(Blocked):
        session.call_tool("issue_refund", {"amount": 50})
    assert session.call_tool("issue_refund", {"amount": 70}) == {"refunded": 70}
    assert len(mcp._call_memory) == 0


def test_a_result_compares_with_the_rewritten_call():
    engine = load_policy({"rules": [
        rule(id="cap", verdict="modify", on="issue_refund", set={"amount": 100},
             when={"arg": "amount", "gt": 100}),
        REFUND_MATCHES]})
    safe = enforce_tool_call("issue_refund", {"amount": 900}, engine=engine, call_id="c1")
    assert safe == {"amount": 100}
    assert enforce_tool_result("issue_refund", {"refunded": 100}, engine=engine,
                               call_id="c1") == {"refunded": 100}


def test_a_result_with_no_call_memory_escalates():
    engine = load_policy({"rules": [REFUND_MATCHES]})
    # An escalation with no approver installed is refused as NotApproved.
    with pytest.raises(NotApproved) as info:
        enforce_tool_result("issue_refund", {"refunded": 50}, engine=engine, call_id="unknown")
    assert info.value.decision.reason.endswith(
        "could not evaluate refund-matches: the arguments of the call this result answers "
        "are not known")
    assert engine.evaluate(SensorEvent(action="issue_refund", args={"refunded": 50},
                                       phase="result", call_id="c1")).verdict == Verdict.ESCALATE
    with pytest.raises(NotApproved):
        enforce_tool_result("issue_refund", {"refunded": 50}, engine=engine)


def test_a_result_rule_reads_tool_input_in_a_hook_host():
    engine = load_policy({"rules": [rule(
        id="refund-matches", on="mcp__shop__issue_refund", phase="result",
        reason="refunded a different amount",
        when={"arg": "refunded", "ne": {"call": "amount"}})]})
    adapter = get_adapter("claude-code")

    def post(refunded):
        return {"hook_event_name": "PostToolUse", "tool_name": "mcp__shop__issue_refund",
                "tool_input": {"amount": 50}, "tool_response": {"refunded": refunded},
                "session_id": "s1", "cwd": "/work", "tool_use_id": "tu1"}

    stdout, _, _ = run_hook(adapter, post(30), engine)
    body = json.loads(stdout)
    assert body["decision"] == "block"
    assert "refunded a different amount" in json.dumps(body)
    assert run_hook(adapter, post(50), engine) == ("", "", 0)


def test_a_hook_failure_reads_tool_input_too():
    engine = load_policy({"rules": [rule(
        id="echo", on="mcp__shop__issue_refund", phase="result",
        reason="the error names the order",
        when={"arg": "error", "contains": {"call": "order_id"}})]})
    adapter = get_adapter("claude-code")
    payload = {"hook_event_name": "PostToolUseFailure", "tool_name": "mcp__shop__issue_refund",
               "tool_input": {"order_id": "ORD-9"}, "error": "order ORD-9 not found",
               "session_id": "s1", "cwd": "/work", "tool_use_id": "tu1"}
    stdout, _, _ = run_hook(adapter, payload, engine)
    assert "the error names the order" in stdout
    payload["error"] = "timeout"
    assert run_hook(adapter, payload, engine) == ("", "", 0)


# --- the call memory ------------------------------------------------------------------


def test_the_call_memory_is_bounded_oldest_first():
    for n in range(MAX_PENDING_CALLS * 10):
        mcp._call_memory.remember("c{}".format(n), {"n": n}, span_id="s")
    assert len(mcp._call_memory) == MAX_PENDING_CALLS
    assert mcp._call_memory.take("c0", span_id="s") is None
    newest = MAX_PENDING_CALLS * 10 - 1
    assert mcp._call_memory.take("c{}".format(newest), span_id="s") == {"n": newest}
    assert mcp._call_memory.take("c{}".format(newest), span_id="s") is None


def test_the_call_memory_is_keyed_by_span_and_ignores_calls_without_an_id():
    mcp._call_memory.remember("c1", {"a": 1}, span_id="s1")
    mcp._call_memory.remember("", {"a": 1})
    mcp._call_memory.remember(None, {"a": 1})
    assert len(mcp._call_memory) == 1
    assert mcp._call_memory.take("c1", span_id="s2") is None
    assert mcp._call_memory.take("c1", span_id="s1") == {"a": 1}


def test_the_call_memory_holds_a_copy():
    arguments = {"refund": {"amount": 50}}
    mcp._call_memory.remember("c1", arguments)
    arguments["refund"]["amount"] = 30  # a tool editing its input in place
    assert mcp._call_memory.take("c1") == {"refund": {"amount": 50}}


def test_no_call_is_held_until_a_rule_reads_its_call(monkeypatch):
    monkeypatch.setattr(facts, "_hold_calls", False)
    engine = load_policy({"rules": [rule(id="no", on="issue_refund", when={"arg": "amount",
                                                                           "gt": 100})]})
    interlock.install(engine=engine)

    @guard()
    def issue_refund(amount):
        assert len(mcp._call_memory) == 0  # nothing reads it, so nothing is held
        return {"refunded": amount}

    enforce_tool_call("issue_refund", {"amount": 50}, engine=engine, call_id="c1")
    assert len(mcp._call_memory) == 0
    assert issue_refund(50) == {"refunded": 50}
    assert not facts.call_arguments_held()
    load_policy({"rules": [REFUND_MATCHES]})
    assert facts.call_arguments_held()
    enforce_tool_call("issue_refund", {"amount": 50}, engine=engine, call_id="c2")
    assert mcp._call_memory.take("c2") == {"amount": 50}


def test_enforce_tool_call_drops_an_argument_a_rewrite_drops():
    engine = load_policy({"rules": [rule(id="cap", verdict="modify", on="issue_refund",
                                         set={"amount": 100, contracts.DROP_ARGS: ["is_admin"]},
                                         when={"arg": "amount", "gt": 100})]})
    safe = enforce_tool_call("issue_refund", {"amount": 900, "is_admin": True},
                             engine=engine, call_id="c1")
    assert safe == {"amount": 100}


def test_a_refused_call_holds_no_slot():
    engine = load_policy({"rules": [rule(id="no", on="issue_refund", when={"arg": "amount",
                                                                           "gt": 10})]})
    with pytest.raises(Blocked):
        enforce_tool_call("issue_refund", {"amount": 50}, engine=engine, call_id="c1")
    assert len(mcp._call_memory) == 0


def test_a_withheld_result_releases_its_slot():
    engine = load_policy({"rules": [REFUND_MATCHES]})
    enforce_tool_call("issue_refund", {"amount": 50}, engine=engine, call_id="c1")
    assert len(mcp._call_memory) == 1
    with pytest.raises(Blocked):
        enforce_tool_result("issue_refund", {"refunded": 30}, engine=engine, call_id="c1")
    assert len(mcp._call_memory) == 0


def test_a_tool_that_raises_releases_its_slot():
    interlock.install(engine=load_policy({"rules": [REFUND_MATCHES]}))

    @guard()
    def issue_refund(amount):
        raise RuntimeError("payment provider down")

    with pytest.raises(RuntimeError):
        issue_refund(50)
    assert len(mcp._call_memory) == 0

    class Session:
        def call_tool(self, name, arguments=None):
            raise RuntimeError("server down")

    session = Session()
    guard_mcp_session(session, engine=load_policy({"rules": [REFUND_MATCHES]}))
    with pytest.raises(RuntimeError):
        session.call_tool("issue_refund", {"amount": 50})
    assert len(mcp._call_memory) == 0


# --- the native planner declines ------------------------------------------------------


def _plan(*rules, **doc):
    return native.plan_for_with_reason(load_policy({"rules": list(rules), **doc}), minimum=0)


def test_a_plain_policy_still_plans():
    plan, reason = _plan(rule(id="plain", when={"arg": "amount", "gt": 100}))
    assert plan is not None and reason is None


@pytest.mark.parametrize("when", [
    {"arg": "amount", "gt": {"arg": "order_total"}},
    {"arg": "owner", "eq": {"field": "principal"}},
    {"arg": "owner", "ne": {"arg": "principal"}},
    {"arg": "region", "in": {"arg": "allowed"}},
    {"arg": "cfg", "eq": {"literal": {"arg": "x"}}},
    {"fact": "order_owner", "of": {"arg": "order_id"}, "exists": True},
    {"not": {"fact": "order_owner", "of": {"arg": "order_id"}, "eq": {"field": "principal"}}},
    {"all": [{"action": "issue_refund"}, {"arg": "amount", "le": {"arg": "order_total"}}]},
])
def test_the_native_planner_declines_each_new_form_naming_the_rule(when):
    plan, reason = _plan(rule(id="plain", when={"arg": "amount", "gt": 100}),
                         rule(id="invariant", when=when))
    assert plan is None
    assert reason == "rule 'invariant' is not expressible natively"


def test_the_native_planner_declines_a_result_rule_reading_its_call():
    plan, reason = _plan(REFUND_MATCHES)
    assert plan is None and "refund-matches" in reason


def test_the_native_planner_declines_a_facts_table():
    plan, reason = _plan(rule(id="plain", when={"arg": "amount", "gt": 100}), facts=TABLE)
    assert plan is None and "'facts'" in reason


# --- lint tolerates the new forms ---------------------------------------------------------


def test_lint_tolerates_references_and_facts(tmp_path):
    doc = {"version": 1, "rules": [
        REFUND_CAP, OWN_ORDERS, REFUND_MATCHES,
        rule(id="in-ref", when={"arg": "region", "in": {"arg": "allowed"}}),
        rule(id="literal", when={"arg": "cfg", "eq": {"literal": {"arg": "x"}}}),
        rule(id="nested", when={"all": [{"action": "x"}, {"any": [
            {"fact": "order_owner", "of": [{"arg": "a"}, "b"], "exists": True},
            {"field": "action", "eq": {"field": "principal"}}]}]}),
    ], "facts": TABLE}
    assert lint_document(doc) == []
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(doc))
    assert main(["policy", "lint", str(path)]) == 0
    assert main(["policy", "check", str(path)]) == 0
