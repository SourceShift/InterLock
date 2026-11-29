"""tool_contract_guard: a call or a result that does not fit its contract is refused.

The guard only refuses (no contract, or a value that fits, is no opinion),
names the offending argument and never its value, drops unknown fields under
``on_violation: "modify"`` only where the call site can honour the rewrite,
and never raises.
"""
import types

import pytest

from interlock import (
    Blocked,
    NotApproved,
    PolicyEngine,
    SensorEvent,
    Verdict,
    enforce_tool_call,
    enforce_tool_result,
    guard,
    install,
)
from interlock import contracts
from interlock.contracts import register_contract, register_listing
from interlock.detectors.tool_contract_guard import POLICY_ID, tool_contract_guard

SECRET_ID = "RF-SECRET-4242"

REFUND = {
    "type": "object",
    "additionalProperties": False,
    "required": ["refund_id", "amount"],
    "properties": {
        "refund_id": {"type": "string", "pattern": "^RF-[0-9]{8}$"},
        "amount": {"type": "number", "exclusiveMinimum": 0, "maximum": 500},
        "reason": {"enum": ["duplicate", "fraud", "other"]},
    },
}


@pytest.fixture(autouse=True)
def _isolate_registry():
    state = contracts._snapshot()
    yield
    contracts._restore(state)


def call(action, **args):
    return SensorEvent(action=action, args=args)


# --- the call phase --------------------------------------------------------------


@pytest.mark.parametrize("args,attributed,message", [
    ({"refund_id": "RF-1", "amount": 40}, "refund_id",
     "refund_id: does not match the required pattern"),
    ({"refund_id": "RF-12345678", "amount": 900}, "amount", "amount: 900 is above the maximum 500"),
    ({"refund_id": "RF-12345678", "amount": -5}, "amount",
     "amount: -5 is not above the exclusive minimum 0"),
    ({"refund_id": "RF-12345678", "amount": 40, "reason": "bored"}, "reason",
     "reason: not one of the allowed values"),
    ({"amount": 40}, "refund_id", "refund_id: required field is missing"),
    ({"refund_id": "RF-12345678", "amount": 40, "is_admin": True}, "is_admin",
     "is_admin: not an allowed field"),
])
def test_the_refund_contract_blocks_naming_the_argument(args, attributed, message):
    register_contract("issue_refund", input=REFUND)
    decision = tool_contract_guard()(call("issue_refund", **args))
    assert decision.verdict is Verdict.BLOCK
    assert decision.policy_id == POLICY_ID
    assert decision.attributed_to == attributed
    assert decision.reason == "tool_contract: " + message


def test_a_conforming_call_and_an_uncontracted_action_are_no_opinion():
    register_contract("issue_refund", input=REFUND)
    rule = tool_contract_guard()
    assert rule(call("issue_refund", refund_id="RF-12345678", amount=40)) is None
    assert rule(call("send_email", to="x")) is None


def test_a_spelling_variant_of_the_action_has_the_same_contract():
    register_contract("issue_refund", input=REFUND)
    assert tool_contract_guard()(call("issueRefund", amount=1)).verdict is Verdict.BLOCK


def test_no_value_reaches_the_reason():
    register_contract("issue_refund", input=REFUND)
    decision = tool_contract_guard()(call("issue_refund", refund_id=SECRET_ID, amount="lots"))
    assert SECRET_ID not in decision.reason and "lots" not in decision.reason
    assert decision.attributed_to == "refund_id"


def test_the_reason_lists_five_violations_and_counts_the_rest():
    register_contract("t", input={"type": "object", "additionalProperties": False})
    decision = tool_contract_guard()(call("t", **{"f{}".format(i): i for i in range(8)}))
    assert decision.reason.count("not an allowed field") == 5
    assert decision.reason.endswith("(+3 more)")


def test_escalate_asks_instead_of_refusing():
    register_contract("issue_refund", input=REFUND, on_violation="escalate")
    decision = tool_contract_guard()(call("issue_refund", refund_id="RF-12345678", amount=900))
    assert decision.verdict is Verdict.ESCALATE
    assert decision.attributed_to == "amount"
    install(rules=[tool_contract_guard()])
    with pytest.raises(NotApproved):
        enforce_tool_call("issue_refund", {"refund_id": "RF-12345678", "amount": 900})


def test_a_server_contract_is_left_to_the_session():
    register_listing([{"name": "issue_refund", "inputSchema": REFUND}])
    assert tool_contract_guard()(call("issue_refund", amount=-1)) is None


# --- modify: drop the fields the contract does not allow --------------------------

USER = {
    "type": "object",
    "properties": {
        "user_id": {"type": "string"},
        "fields": {"type": "object", "additionalProperties": False,
                   "properties": {"name": {"type": "string"}}},
    },
}


def test_modify_drops_a_nested_is_admin_and_keeps_the_call():
    register_contract("update_user", input=USER, on_violation="modify")
    payload = {"name": "Ada", "is_admin": True}
    decision = tool_contract_guard()(call("update_user", user_id="u1", fields=payload))
    assert decision.verdict is Verdict.MODIFY
    assert decision.modified_args == {"fields": {"name": "Ada"}}
    assert decision.attributed_to == "fields"
    assert "fields.is_admin" in decision.reason
    assert payload == {"name": "Ada", "is_admin": True}  # the caller's value is untouched

    install(rules=[tool_contract_guard()])
    received = []

    @guard()
    def update_user(user_id, fields):
        received.append(fields)
        return "ok"

    assert update_user("u1", {"name": "Ada", "is_admin": True}) == "ok"
    assert received == [{"name": "Ada"}]


def test_modify_drops_a_top_level_is_admin_where_the_site_can():
    register_contract("issue_refund", input=REFUND, on_violation="modify")
    install(rules=[tool_contract_guard()])
    sent = enforce_tool_call(
        "issue_refund", {"refund_id": "RF-12345678", "amount": 40, "is_admin": True})
    assert sent == {"refund_id": "RF-12345678", "amount": 40}
    assert contracts.DROP_ARGS not in sent


def test_modify_refuses_a_top_level_drop_the_site_cannot_make():
    # @guard shows a **kwargs entry at the top level and merges a rewrite into
    # the call, so the extra argument cannot be removed there.
    schema = dict(REFUND, properties=dict(REFUND["properties"], extra={"type": "object"}))
    register_contract("issue_refund", input=schema, on_violation="modify")
    install(rules=[tool_contract_guard()])

    @guard()
    def issue_refund(refund_id, amount, **extra):
        return "refunded"

    with pytest.raises(Blocked) as exc:
        issue_refund("RF-12345678", 40, is_admin=True)
    assert "is_admin: not an allowed field" in str(exc.value)
    assert "cannot drop" in str(exc.value)
    assert issue_refund("RF-12345678", 40) == "refunded"


def test_modify_blocks_every_other_violation():
    register_contract("issue_refund", input=REFUND, on_violation="modify")
    decision = tool_contract_guard()(
        call("issue_refund", refund_id="RF-1", amount=40, is_admin=True))
    assert decision.verdict is Verdict.BLOCK
    assert decision.attributed_to == "refund_id"


def test_modify_blocks_when_dropping_is_not_enough():
    schema = {"type": "object", "additionalProperties": False, "required": ["x"]}
    register_contract("t", input=schema, on_violation="modify")
    install(rules=[tool_contract_guard()])
    with pytest.raises(Blocked):
        enforce_tool_call("t", {"x": 1})


# --- the result phase -------------------------------------------------------------

ROWS = {"type": "array", "maxItems": 3, "items": {"type": "object"}}


def test_an_output_contract_blocks_too_many_items_and_a_wrong_type():
    register_contract("search", output=ROWS)
    install(rules=[tool_contract_guard(), tool_contract_guard("result")])
    with pytest.raises(Blocked) as exc:
        enforce_tool_result("search", [{"n": i} for i in range(10)])
    assert exc.value.decision.policy_id == POLICY_ID
    assert exc.value.decision.attributed_to == "result"
    assert "10 items, above the maximum 3" in exc.value.decision.reason
    with pytest.raises(Blocked) as exc:
        enforce_tool_result("search", "not rows")
    assert "expected array, got string" in exc.value.decision.reason
    assert enforce_tool_result("search", [{"n": 1}]) == [{"n": 1}]


def test_an_output_contract_sees_the_value_a_guarded_tool_returned():
    register_contract("tags", output={"type": "array", "items": {"type": "string"},
                                      "maxItems": 2})
    install(rules=[tool_contract_guard("result")])

    @guard()
    def tags(n):
        return ["t{}".format(i) for i in range(n)]

    assert tags(2) == ["t0", "t1"]  # a list of strings, not its joined text
    with pytest.raises(Blocked):
        tags(5)


def test_an_output_contract_checks_structured_content():
    register_contract("lookup", output={"type": "object", "additionalProperties": False,
                                        "properties": {"total": {"type": "integer"}}})
    install(rules=[tool_contract_guard("result")])
    ok = {"content": [{"type": "text", "text": "3"}], "structuredContent": {"total": 3}}
    assert enforce_tool_result("lookup", ok) == ok
    with pytest.raises(Blocked):
        enforce_tool_result("lookup", {"content": [], "structuredContent": {"total": "3"}})
    error = {"content": [{"type": "text", "text": "boom"}], "isError": True}
    assert enforce_tool_result("lookup", error) == error


def test_the_result_rule_falls_back_to_the_payload_outside_the_result_path():
    register_contract("search", output=ROWS)
    rule = tool_contract_guard("result")
    big = SensorEvent(action="search", phase="result", args={"result": list(range(9))})
    assert rule(big).verdict is Verdict.BLOCK
    assert rule(SensorEvent(action="search", phase="result", args={"result": [{"n": 1}]})) is None
    register_contract("lookup", output={"type": "object", "additionalProperties": False,
                                        "properties": {"total": {"type": "integer"}}})
    nested = SensorEvent(action="lookup", phase="result",
                         args={"structuredContent": {"total": 3}, "result": "3"})
    assert rule(nested) is None  # the structured part is checked, not the wrapper


def test_each_rule_judges_its_own_phase_only():
    register_contract("t", input={"type": "object", "required": ["a"]},
                      output={"type": "array"})
    assert tool_contract_guard()(SensorEvent(action="t", phase="result", args={})) is None
    assert tool_contract_guard("result")(SensorEvent(action="t", args={})) is None
    assert tool_contract_guard("result").phase == "result"
    assert getattr(tool_contract_guard(), "phase") == "call"
    with pytest.raises(ValueError):
        tool_contract_guard("both")


# --- odd input -------------------------------------------------------------------


class Hostile(dict):
    def items(self):
        raise RuntimeError("boom")


@pytest.mark.parametrize("event", [
    None,
    object(),
    types.SimpleNamespace(action=None),
    types.SimpleNamespace(action=7, args={}),
    types.SimpleNamespace(action="issue_refund", args=None),
    types.SimpleNamespace(action="issue_refund", args="text", labels="x"),
    SensorEvent(action="issue_refund", args=Hostile(a=1)),
    SensorEvent(action="", args={}),
])
def test_odd_input_never_raises_and_never_allows(event):
    register_contract("issue_refund", input=REFUND, output={"type": "object"})
    for rule in (tool_contract_guard(), tool_contract_guard("result")):
        decision = rule(event)
        assert decision is None or decision.verdict in (Verdict.BLOCK, Verdict.ESCALATE)


def test_the_guard_never_allows():
    register_contract("t", input={"type": "object"})
    assert tool_contract_guard()(call("t")) is None
    engine = PolicyEngine([tool_contract_guard()])
    assert engine.evaluate(call("t")).verdict is Verdict.ALLOW  # the engine's default, not ours
