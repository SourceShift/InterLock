"""Tool contracts: the closed JSON-Schema subset and the layered registry.

The validator must check every keyword it claims, skip every keyword it does
not, stay inside its bounds, never raise, never run an untrusted pattern and
never put a string value in a message. The registry must look up policy, then
API, then server, and keep the policy layer scoped to one evaluation.
"""
import os
import subprocess
import sys
import threading
import time

import pytest

from interlock import contracts
from interlock.contracts import (
    MAX_DEPTH,
    MAX_NODES,
    TOO_LARGE,
    Violation,
    lookup,
    register_contract,
    register_listing,
    unchecked,
    validate,
)

SECRET = "sk-live-0123456789abcdef"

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


def keywords(violations):
    return [v.keyword for v in violations]


# --- the keywords, pass and fail -------------------------------------------------


@pytest.mark.parametrize("schema,good,bad", [
    ({"type": "string"}, "x", 1),
    ({"type": "number"}, 1.5, "1.5"),
    ({"type": "number"}, 3, None),
    ({"type": "integer"}, 3, 3.5),
    ({"type": "integer"}, 3.0, "3"),
    ({"type": "boolean"}, False, 0),
    ({"type": "array"}, [1], {"a": 1}),
    ({"type": "array"}, (1, 2), "[1]"),
    ({"type": "object"}, {"a": 1}, [1]),
    ({"type": "null"}, None, 0),
    ({"type": ["string", "null"]}, None, 1),
    ({"enum": ["a", 1, None]}, 1, "b"),
    ({"const": {"k": [1, 2]}}, {"k": [1, 2]}, {"k": [1, 3]}),
    ({"pattern": "^RF-[0-9]{8}$"}, "RF-12345678", "RF-1"),
    ({"minLength": 2}, "ab", "a"),
    ({"maxLength": 2}, "ab", "abc"),
    ({"minimum": 0}, 0, -1),
    ({"maximum": 500}, 500, 500.5),
    ({"exclusiveMinimum": 0}, 0.01, 0),
    ({"exclusiveMaximum": 10}, 9, 10),
    ({"minItems": 1}, [0], []),
    ({"maxItems": 2}, [0, 1], [0, 1, 2]),
    ({"items": {"type": "integer"}}, [1, 2], [1, "2"]),
    ({"properties": {"a": {"type": "string"}}}, {"a": "x", "b": 1}, {"a": 1}),
    ({"required": ["a"]}, {"a": None}, {"b": 1}),
    ({"additionalProperties": False, "properties": {"a": {}}}, {"a": 1}, {"a": 1, "b": 2}),
    ({"additionalProperties": {"type": "integer"}}, {"a": 1}, {"a": "1"}),
], ids=lambda value: repr(value)[:40])
def test_every_keyword_passes_and_fails(schema, good, bad):
    assert validate(schema, good) == []
    found = validate(schema, bad)
    assert found and all(isinstance(v, Violation) for v in found)


def test_booleans_are_not_integers_or_numbers():
    assert keywords(validate({"type": "integer"}, True)) == ["type"]
    assert keywords(validate({"type": "number"}, False)) == ["type"]
    assert validate({"enum": [1]}, True) != []
    assert validate({"const": 0}, False) != []
    assert validate({"enum": [True]}, True) == []
    # A boolean is not a number, so the numeric bounds do not apply to it.
    assert validate({"maximum": 0}, True) == []


def test_non_finite_numbers_never_fit_a_bound_or_a_number_type():
    assert validate({"type": "number"}, float("nan")) != []
    assert validate({"maximum": 10}, float("nan")) != []
    assert validate({"minimum": 0}, float("inf")) != []


def test_the_refund_contract_names_path_and_rule():
    found = validate(REFUND, {"refund_id": "RF-1", "amount": 900, "is_admin": True})
    assert [v.message for v in found] == [
        "refund_id: does not match the required pattern",
        "amount: 900 is above the maximum 500",
        "is_admin: not an allowed field",
    ]
    assert [v.path for v in found] == ["refund_id", "amount", "is_admin"]
    assert validate(REFUND, {"refund_id": "RF-12345678", "amount": 40}) == []
    missing = validate(REFUND, {"amount": 40})
    assert missing == [Violation("refund_id", "required", "refund_id: required field is missing")]


def test_nested_paths_name_keys_and_indices():
    schema = {"properties": {"rows": {"items": {"properties": {"id": {"type": "integer"}}}}}}
    (violation,) = validate(schema, {"rows": [{"id": 1}, {"id": "x"}]})
    assert violation.path == "rows[1].id"
    assert violation.message == "rows[1].id: expected integer, got string"


def test_a_root_violation_reads_value():
    (violation,) = validate({"type": "array"}, {})
    assert violation.path == ""
    assert violation.message == "value: expected array, got object"


def test_too_many_items_is_reported_without_walking_them():
    found = validate({"type": "array", "maxItems": 100, "items": {"type": "object"}},
                     [{"n": i} for i in range(50_000)])
    assert [v.message for v in found] == ["value: 50000 items, above the maximum 100"]


# --- messages never carry a string value -----------------------------------------


@pytest.mark.parametrize("schema", [
    {"type": "integer"},
    {"enum": ["a", "b"]},
    {"const": "a"},
    {"pattern": "^x$"},
    {"minLength": 100},
    {"maxLength": 3},
    {"properties": {"token": {"type": "integer"}}},
])
def test_no_message_contains_a_string_value(schema):
    value = {"token": SECRET} if "properties" in schema else SECRET
    found = validate(schema, value)
    assert found
    for violation in found:
        assert SECRET not in violation.message and SECRET not in violation.path
        assert "0123456789" not in violation.message


def test_an_odd_field_name_is_escaped_and_clipped():
    name = "x\n" + "y" * 200
    (violation,) = validate({"additionalProperties": False}, {name: 1})
    assert "\n" not in violation.message
    assert len(violation.path) < 60


# --- bounds ----------------------------------------------------------------------


def test_a_value_beyond_the_node_budget_is_one_violation():
    schema = {"type": "array", "items": {"type": "integer"}}
    assert validate(schema, list(range(MAX_NODES - 10))) == []
    assert validate(schema, list(range(MAX_NODES + 10))) == [Violation("", "bounds", TOO_LARGE)]


def test_a_schema_deeper_than_the_bound_cannot_be_read():
    schema = {}
    for _ in range(MAX_DEPTH + 5):
        schema = {"items": schema}
    (violation,) = validate(schema, [])
    assert violation.keyword == "schema"


def test_an_object_with_too_many_keys_is_too_large():
    found = validate({"additionalProperties": False}, {str(i): i for i in range(MAX_NODES + 1)})
    assert found == [Violation("", "bounds", TOO_LARGE)]


# --- unchecked keywords and untrusted patterns ------------------------------------


def test_unchecked_names_every_keyword_outside_the_subset():
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "t", "description": "d",
        "type": "object",
        "properties": {"when": {"type": "string", "format": "date-time"},
                       "who": {"oneOf": [{"type": "string"}, {"type": "null"}]}},
        "$defs": {"x": {}},
        "$ref": "#/$defs/x",
    }
    assert unchecked(schema) == {"format", "oneOf", "$defs", "$ref"}
    assert validate(schema, {"when": "not a date", "who": 3}) == []


def test_pattern_properties_leave_a_closed_object_unchecked():
    # Which fields are "additional" depends on patterns this validator does not
    # check, so refusing any field would refuse ones the schema allows.
    schema = {"type": "object", "properties": {"id": {"type": "string"}},
              "patternProperties": {"^x-": {}}, "additionalProperties": False}
    assert validate(schema, {"id": "a", "x-trace": 1}) == []
    assert unchecked(schema) == {"patternProperties", "additionalProperties"}
    (violation,) = validate(schema, {"id": 3})
    assert violation.keyword == "type"


def test_untrusted_patterns_are_skipped_and_reported():
    schema = {"type": "string", "pattern": "^RF-[0-9]{8}$"}
    assert validate(schema, "RF-1", trust_patterns=False) == []
    assert unchecked(schema, trust_patterns=False) == {"pattern"}
    assert "pattern" not in unchecked(schema)


def test_a_catastrophic_server_pattern_is_never_run():
    evil = {"type": "string", "pattern": "^(a+)+$"}
    start = time.monotonic()
    assert validate(evil, "a" * 64 + "!", trust_patterns=False) == []
    assert time.monotonic() - start < 0.5


def test_a_string_too_long_to_search_fails_a_trusted_pattern():
    (violation,) = validate({"pattern": "^a+$"}, "a" * (contracts.MAX_SCAN + 1))
    assert violation.keyword == "pattern"


# --- never raises ----------------------------------------------------------------


class Hostile(dict):
    def items(self):
        raise RuntimeError("boom")


@pytest.mark.parametrize("schema", [None, "string", 3, [], {"type": "strng"},
                                    {"minimum": "5"}, {"items": [{}]},
                                    {"pattern": "("}, {"required": "a"},
                                    {"additionalProperties": "no"},
                                    {"pattern": "a" * 600}])
def test_an_unreadable_schema_is_one_violation(schema):
    (violation,) = validate(schema, "x")
    assert violation.keyword == "schema"
    assert unchecked(schema) is not None  # and unchecked() does not raise either


@pytest.mark.parametrize("value", [object(), b"bytes", {1: 2}, Hostile(a=1), float("nan"),
                                   10 ** 400, [[[[[]]]]], set()])
def test_validate_never_raises_on_odd_values(value):
    out = validate({"type": "object", "additionalProperties": False,
                    "properties": {"a": {"type": "integer"}}}, value)
    assert isinstance(out, list)


def test_a_huge_integer_is_not_printed():
    (violation,) = validate({"maximum": 1}, 10 ** 400)
    assert len(violation.message) < 80


# --- the registry ----------------------------------------------------------------


def test_register_contract_is_found_by_canonical_name():
    register_contract("issueRefund", input=REFUND)
    found = lookup("issue_refund")
    assert found is not None and found.layer == "api" and found.source == "api"
    assert found.action == "issue_refund"
    assert lookup("issue.refund") is found


def test_register_contract_refuses_a_bad_contract():
    with pytest.raises(ValueError):
        register_contract("", input={"type": "object"})
    with pytest.raises(ValueError):
        register_contract("x", on_violation="allow")
    with pytest.raises(ValueError):
        register_contract("x", input={"type": "strng"})
    with pytest.raises(ValueError):
        register_contract("x", source="")
    assert lookup("x") is None


def test_register_contract_keeps_its_own_copy_of_the_schema():
    schema = {"type": "object", "properties": {"a": {"type": "string"}}}
    contract = register_contract("tool", input=schema)
    schema["properties"]["a"]["type"] = "integer"
    assert contract.input["properties"]["a"]["type"] == "string"
    assert contract.check_input({"a": "x"}) == []


def test_policy_wins_over_api_which_wins_over_server():
    register_listing([{"name": "tool", "inputSchema": {"type": "object"}}], origin="srv")
    assert lookup("tool", origin="srv").layer == "server"
    assert lookup("tool") is None  # another server's contract is not this one's
    register_contract("tool", input={"type": "object"})
    assert lookup("tool", origin="srv").layer == "api"
    with contracts.scoped({"tool": {"input": {"type": "object"}}}):
        assert lookup("tool", origin="srv").layer == "policy"
    assert lookup("tool", origin="srv").layer == "api"


def test_the_policy_layer_is_scoped_to_one_thread():
    layer = contracts.closed({"tool": {"input": {"type": "object"}}})
    seen = []

    def other():
        seen.append(lookup("tool"))

    with contracts.scoped(layer):
        assert lookup("tool").layer == "policy"
        worker = threading.Thread(target=other)
        worker.start()
        worker.join()
    assert seen == [None]
    assert lookup("tool") is None


def test_an_explicit_policy_layer_replaces_the_one_in_force():
    layer = contracts.closed({"tool": {"input": {"type": "object"}}})
    assert lookup("tool", policy=layer).layer == "policy"
    with contracts.scoped(layer):
        assert lookup("tool", policy={}) is None


def test_closed_refuses_two_contracts_for_one_action():
    with pytest.raises(ValueError):
        contracts.closed({"issueRefund": {"input": {"type": "object"}},
                          "issue_refund": {"input": {"type": "array"}}})
    same = {"input": {"type": "object"}}
    assert set(contracts.closed({"issueRefund": same, "issue_refund": same})) == {"issue_refund"}


# --- server listings -------------------------------------------------------------


def test_a_listing_registers_server_contracts_without_patterns():
    found = register_listing({"tools": [
        {"name": "lookup_order", "inputSchema": {
            "type": "object", "required": ["order_id"],
            "properties": {"order_id": {"type": "string", "pattern": "^(a+)+$"}}},
         "outputSchema": {"type": "object", "properties": {"rows": {"maxItems": 2}}}},
        {"name": "broken", "inputSchema": "not a schema"},
        {"name": 7},
        "junk",
    ]}, origin="shop")
    assert set(found) == {"lookup_order"}
    contract = lookup("lookup_order", origin="shop")
    assert contract.layer == "server" and contract.trust_patterns is False
    assert "pattern" in contract.unchecked
    assert contract.check_input({"order_id": "a" * 40 + "!"}) == []
    assert keywords(contract.check_input({})) == ["required"]
    assert keywords(contract.check_output({"rows": [1, 2, 3]})) == ["maxItems"]


def test_a_server_schema_that_cannot_be_read_is_ignored_and_recorded():
    found = register_listing([{"name": "t", "inputSchema": {"type": "object", "minimum": "x"},
                               "outputSchema": ["bad"]}])
    contract = found["t"]
    assert contract.output is None and "output" in contract.unchecked
    assert "minimum" in contract.unchecked
    assert contract.check_input({}) == []


@pytest.mark.parametrize("listing", [None, 3, "tools", {"tools": "x"}, {"nope": []},
                                     [{"name": "t"}] * (contracts.MAX_LISTING + 1)])
def test_a_malformed_listing_registers_nothing(listing):
    before = contracts._snapshot()
    assert register_listing(listing) == {}
    assert contracts._snapshot() == before


def test_a_listing_reads_sdk_objects():
    class Tool:
        def __init__(self, name, schema):
            self.name = name
            self.inputSchema = schema
            self.outputSchema = None

    class Listing:
        tools = [Tool("create_issue", {"type": "object", "required": ["title"]})]

    assert set(register_listing(Listing(), origin="github")) == {"create_issue"}


# --- a result's shape ------------------------------------------------------------


def test_result_value_prefers_structured_content():
    assert contracts.result_value({"content": [], "structuredContent": {"a": 1}}) == {"a": 1}
    assert contracts.result_value({"isError": True, "content": []}) is contracts.SKIP
    assert contracts.result_value([1, 2]) == [1, 2]
    assert contracts.result_value("text") == "text"

    class SdkResult:
        content = [{"type": "text", "text": "hi"}]
        structured_content = None
        is_error = False

    assert contracts.result_value(SdkResult()) is None


# --- zero dependencies -----------------------------------------------------------


def test_contracts_import_without_site_packages():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    subprocess.run([sys.executable, "-S", "-c", "import interlock.contracts"],
                   cwd=root, check=True)


def test_a_const_and_an_enum_are_copied_at_registration():
    from interlock.contracts import register_contract
    from interlock.detectors.tool_contract_guard import tool_contract_guard
    from interlock.event import SensorEvent
    allowed = ["EUR", "USD"]
    fixed = {"mode": "dry"}
    register_contract("copy_probe", input={"type": "object", "properties": {
        "currency": {"enum": allowed}, "opts": {"const": fixed}}})
    allowed.append("BTC")
    fixed["mode"] = "live"
    rule = tool_contract_guard()
    assert rule(SensorEvent(action="copy_probe", args={"currency": "BTC"})) is not None
    assert rule(SensorEvent(action="copy_probe", args={"opts": {"mode": "live"}})) is not None
    assert rule(SensorEvent(action="copy_probe",
                            args={"currency": "EUR", "opts": {"mode": "dry"}})) is None
