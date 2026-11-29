"""interlock.prov.to_prov and `interlock report --prov` (O5): a log as W3C PROV."""
import hashlib
import inspect
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from interlock.cli import main
from interlock.enforce import Decision
from interlock.event import SensorEvent
from interlock.prov import to_prov
from interlock.receipt import Receipt, emit_receipt, set_sink
from interlock.report import read_receipts
from interlock.sink import FileSink, InMemorySink

ROOT = Path(__file__).resolve().parent.parent
KEY = b"p" * 32
#: Argument and result text the receipts digest. It must never reach the export.
SECRET = "hunter2-not-for-export"
PRINCIPAL = "acme/agent 42"
AUTHORITY = "cloud:g-operator<cloud:g-review"


@pytest.fixture
def log(tmp_path):
    """A call, an approved escalation of another call, then the first call's result.

    The escalation sits between the call and its result, so the result's
    ``prev`` and its call are two different receipts.
    """
    path = tmp_path / "audit.jsonl"
    set_sink(FileSink(str(path), key=KEY))
    try:
        emit_receipt(
            SensorEvent("http_post", {"url": "https://api.acme.com/x", "body": SECRET},
                        principal=PRINCIPAL, span_id="s1", call_id="c1"),
            Decision.allow(), policy_epoch="epoch-1", elapsed_us=40)
        emit_receipt(
            SensorEvent("deploy", {"env": "prod", "token": SECRET},
                        principal=PRINCIPAL, span_id="s1", call_id="c2"),
            Decision.allow("deploys need a reviewer", "deploy_gate"),
            policy_epoch="epoch-1", policy_verdict="ESCALATE",
            approval="cloud:g-approve", authority=AUTHORITY, elapsed_us=55)
        emit_receipt(
            SensorEvent("http_post", {"result": SECRET + " response"},
                        principal=PRINCIPAL, span_id="s1", phase="result", call_id="c1"),
            Decision.allow(), policy_epoch="epoch-1", elapsed_us=12)
    finally:
        set_sink(None)
    return path


def _export(path, **kwargs):
    receipts, bad = read_receipts(str(path))
    assert bad == []
    return receipts, to_prov(receipts, **kwargs)


def _activities(doc):
    return [n for n in doc["@graph"] if n["@type"] == "prov:Activity"]


def _node(doc, node_id):
    (node,) = [n for n in doc["@graph"] if n["@id"] == node_id]
    return node


def _key_file(tmp_path):
    key_file = tmp_path / "key"
    key_file.write_text(KEY.hex())
    return str(key_file)


# --- the mapping ---------------------------------------------------------------


def test_one_activity_per_receipt_in_log_order(log):
    receipts, doc = _export(log)
    assert [a["@id"] for a in _activities(doc)] == [
        "urn:interlock:receipt:" + r.mac for r in receipts]
    call = _activities(doc)[0]
    assert call["interlock:action"] == "http_post"
    assert call["interlock:phase"] == "call"
    assert call["interlock:verdict"] == "ALLOW"
    assert call["interlock:span"] == "s1"
    assert call["interlock:callId"] == "c1"
    # Unset fields are omitted, not written empty.
    assert "interlock:reason" not in call and "interlock:observed" not in call
    # Each activity comes before the nodes it introduces; the bundle is last.
    assert doc["@graph"][0] is call
    assert doc["@graph"][-1]["@type"] == "prov:Bundle"


def test_the_result_is_informed_by_its_prev_and_its_call(log):
    receipts, doc = _export(log)
    call, escalation, result = _activities(doc)
    assert "prov:wasInformedBy" not in call  # prev is GENESIS
    assert escalation["prov:wasInformedBy"] == [call["@id"]]
    assert result["prov:wasInformedBy"] == [escalation["@id"], call["@id"]]
    assert receipts[2].prev == receipts[1].mac


def test_a_result_right_after_its_call_links_it_once():
    sink = InMemorySink(key=KEY)
    sink.write(Receipt(ts=1.0, action="read", verdict="ALLOW", call_id="c9"))
    sink.write(Receipt(ts=2.0, action="read", verdict="ALLOW", phase="result", call_id="c9"))
    call, result = sink.receipts
    _, linked = _activities(to_prov(sink.receipts))
    assert result.prev == call.mac
    assert linked["prov:wasInformedBy"] == ["urn:interlock:receipt:" + call.mac]


def test_the_approval_acts_on_behalf_of_each_authority_link_in_order(log):
    _, doc = _export(log)
    escalation = _activities(doc)[1]
    roles = [(a["prov:hadRole"], a["prov:agent"]) for a in escalation["prov:qualifiedAssociation"]]
    assert roles == [
        ("interlock:requester", "urn:interlock:principal:acme%2Fagent%2042"),
        ("interlock:decider", "urn:interlock:enforcer:policy"),
        ("interlock:approver", "urn:interlock:approval:cloud%3Ag-approve"),
    ]
    assert escalation["prov:wasAssociatedWith"] == [agent for _, agent in roles]
    # Delegation runs from the settling grant back to the oldest link.
    chain, agent = [], _node(doc, "urn:interlock:approval:cloud%3Ag-approve")
    while "prov:actedOnBehalfOf" in agent:
        (parent,) = agent["prov:actedOnBehalfOf"]
        chain.append(parent)
        agent = _node(doc, parent)
    assert chain == ["urn:interlock:approval:cloud%3Ag-review",
                     "urn:interlock:approval:cloud%3Ag-operator"]
    assert agent["@type"] == "prov:Agent"


def test_the_plan_is_the_policy_epoch(log):
    _, doc = _export(log)
    plans = [n for n in doc["@graph"] if n["@type"] == "prov:Plan"]
    assert plans == [{"@id": "urn:interlock:policy:epoch-1", "@type": "prov:Plan"}]
    for activity in _activities(doc):
        (decider,) = [a for a in activity["prov:qualifiedAssociation"]
                      if a["prov:hadRole"] == "interlock:decider"]
        assert decider["prov:hadPlan"] == "urn:interlock:policy:epoch-1"


def test_a_policy_artifact_names_the_plan_before_the_epoch():
    receipt = Receipt(ts=1.0, action="x", verdict="ALLOW", policy_epoch="epoch-1",
                      policy_artifact="a" * 64, enforcer="os", phase="outcome",
                      outcome="failed")
    (activity,) = _activities(to_prov([receipt]))
    (decider,) = activity["prov:qualifiedAssociation"]
    assert decider == {"@type": "prov:Association", "prov:agent": "urn:interlock:enforcer:os",
                       "prov:hadRole": "interlock:decider",
                       "prov:hadPlan": "urn:interlock:policy:" + "a" * 64}
    assert activity["interlock:outcome"] == "failed"


def test_shared_nodes_are_written_once(log):
    _, doc = _export(log)
    ids = [n["@id"] for n in doc["@graph"]]
    assert len(ids) == len(set(ids))
    assert ids.count("urn:interlock:principal:acme%2Fagent%2042") == 1


def test_entities_are_typed_by_phase(log):
    receipts, doc = _export(log)
    call, _, result = _activities(doc)
    assert _node(doc, call["prov:used"][0])["@type"] == ["prov:Entity", "interlock:ToolArguments"]
    assert _node(doc, result["prov:used"][0])["@type"] == ["prov:Entity", "interlock:ToolResult"]
    assert call["prov:used"] == ["urn:interlock:digest:" + receipts[0].args_digest]


def test_times_are_utc_and_the_end_adds_the_evaluation_time():
    timed = Receipt(ts=1700000000.25, action="x", verdict="ALLOW", elapsed_us=1500)
    untimed = Receipt(ts=1700000000.25, action="y", verdict="ALLOW")
    first, second = _activities(to_prov([timed, untimed]))
    assert first["prov:startedAtTime"] == "2023-11-14T22:13:20.250000Z"
    assert first["prov:endedAtTime"] == "2023-11-14T22:13:20.251500Z"
    assert second["prov:startedAtTime"] == "2023-11-14T22:13:20.250000Z"
    assert "prov:endedAtTime" not in second


def test_the_context_types_times_and_references():
    context = to_prov([])["@context"]
    assert context["prov"] == "http://www.w3.org/ns/prov#"
    assert context["xsd"] == "http://www.w3.org/2001/XMLSchema#"
    assert context["interlock"] == "https://interlock.sourceshift.ai/ns/prov#"
    assert context["prov:startedAtTime"] == {"@type": "xsd:dateTime"}
    assert context["prov:endedAtTime"] == {"@type": "xsd:dateTime"}
    for term in ("prov:used", "prov:agent", "prov:hadPlan", "prov:actedOnBehalfOf",
                 "prov:wasInformedBy"):
        assert context[term] == {"@type": "@id"}


# --- determinism, leaks, ids ---------------------------------------------------


def test_two_exports_of_one_log_are_byte_identical(log):
    _, first = _export(log, verified=True)
    _, second = _export(log, verified=True)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_no_receipt_value_leaks_and_every_entity_is_a_digest(log):
    receipts, doc = _export(log)
    text = json.dumps(doc)
    for value in (SECRET, "api.acme.com", "prod"):
        assert value not in text
    entities = [n for n in doc["@graph"] if "prov:Entity" in n["@type"]]
    assert {n["@id"] for n in entities} == {
        "urn:interlock:digest:" + r.args_digest for r in receipts}
    for entity in entities:
        assert re.fullmatch(r"urn:interlock:digest:[0-9a-f]{64}", entity["@id"])
        assert set(entity) == {"@id", "@type"}  # the digest, never a value


def test_a_principal_with_a_slash_and_a_space_is_percent_encoded(log):
    _, doc = _export(log)
    agent = _node(doc, "urn:interlock:principal:acme%2Fagent%2042")
    assert agent["@type"] == "prov:SoftwareAgent"
    for node in doc["@graph"]:
        assert " " not in node["@id"] and "/" not in node["@id"]


def test_an_unsigned_receipt_is_named_by_the_digest_of_its_body():
    receipt = Receipt(ts=1.0, action="x", verdict="BLOCK", reason="no")
    body = json.dumps(receipt.fields(include_mac=False), sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    doc = to_prov([receipt])
    (activity,) = _activities(doc)
    assert activity["@id"] == "urn:interlock:receipt:sha256:" + digest
    bundle = doc["@graph"][-1]
    assert bundle["@id"] == "urn:interlock:export:sha256:" + digest
    assert "interlock:head" not in bundle


# --- the bundle ----------------------------------------------------------------


def test_the_bundle_describes_the_export(log):
    receipts, doc = _export(log)
    bundle = doc["@graph"][-1]
    assert bundle == {"@id": "urn:interlock:export:" + receipts[-1].mac,
                      "@type": "prov:Bundle", "interlock:receiptCount": 3,
                      "interlock:head": receipts[-1].mac}
    assert to_prov(receipts, verified=True)["@graph"][-1]["interlock:chainVerified"] is True
    assert to_prov(receipts, verified=False)["@graph"][-1]["interlock:chainVerified"] is False


def test_an_empty_log_exports_an_empty_bundle():
    assert to_prov([])["@graph"] == [{"@id": "urn:interlock:export:empty",
                                      "@type": "prov:Bundle",
                                      "interlock:receiptCount": 0}]


def test_the_signature_the_reference_documents():
    # docs/reference/python-api.md states it in a table the docs contract
    # cannot check, so pin it here.
    params = inspect.signature(to_prov).parameters
    assert list(params) == ["receipts", "verified"]
    assert params["verified"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["verified"].default is None


def test_the_module_imports_with_the_standard_library_only():
    code = "import sys; sys.path.insert(0, {!r}); import interlock.prov".format(str(ROOT))
    done = subprocess.run([sys.executable, "-I", "-S", "-c", code], cwd=str(ROOT),
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


# --- interlock report --prov ---------------------------------------------------


def test_cli_prov_prints_only_the_document(log, tmp_path, capsys):
    assert main(["report", str(log), "--prov", "--key-file", _key_file(tmp_path)]) == 0
    out = capsys.readouterr().out
    receipts, _ = read_receipts(str(log))
    assert out == json.dumps(to_prov(receipts, verified=True), indent=2, sort_keys=True) + "\n"
    doc = json.loads(out)
    assert len(_activities(doc)) == 3
    assert doc["@graph"][-1]["interlock:chainVerified"] is True


def test_cli_prov_without_a_key_omits_chain_verified(log, capsys):
    assert main(["report", str(log), "--prov"]) == 0
    bundle = json.loads(capsys.readouterr().out)["@graph"][-1]
    assert "interlock:chainVerified" not in bundle


def test_cli_prov_on_a_tampered_log_still_prints_and_exits_2(log, tmp_path, capsys):
    lines = log.read_text().splitlines()
    lines[1] = lines[1].replace('"verdict":"ALLOW"', '"verdict":"BLOCK"', 1)
    log.write_text("\n".join(lines) + "\n")
    assert main(["report", str(log), "--prov", "--key-file", _key_file(tmp_path)]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert doc["@graph"][-1]["interlock:chainVerified"] is False
    assert len(_activities(doc)) == 3


def test_cli_prov_counts_an_unparsable_line_as_a_break_without_a_key(log, capsys):
    with log.open("a") as fh:
        fh.write("not a receipt\n")
    assert main(["report", str(log), "--prov"]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert doc["@graph"][-1]["interlock:chainVerified"] is False
    assert len(_activities(doc)) == 3


@pytest.mark.parametrize("other", [["--json"], ["--fail-on-open"], ["--monitor"],
                                   ["--containment"], ["--exposure", "my_detector"]])
def test_cli_prov_refuses_a_second_output_mode(log, capsys, other):
    assert main(["report", str(log), "--prov"] + other) == 64
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--prov cannot be combined with " + other[0] in captured.err


def test_the_json_term_is_declared_only_when_a_receipt_is_masked():
    plain = Receipt(ts=1.0, action="http_post", verdict="ALLOW", args_digest="ab" * 32)
    masked = Receipt(ts=2.0, action="http_post", verdict="MODIFY", args_digest="cd" * 32,
                     masked={"EMAIL": 1})
    assert "interlock:masked" not in to_prov([plain])["@context"]
    context = to_prov([plain, masked])["@context"]
    assert context["interlock:masked"] == {"@type": "@json"}


def test_cli_prov_on_an_unreadable_log_exits_3(tmp_path, capsys):
    assert main(["report", str(tmp_path / "nope.jsonl"), "--prov"]) == 3
    assert capsys.readouterr().out == ""


def test_cli_prov_since_verifies_the_whole_log_and_exports_the_window(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    sink = FileSink(str(path), key=KEY)
    old = Receipt(ts=time.time() - 7200, action="old", verdict="ALLOW")
    new = Receipt(ts=time.time(), action="new", verdict="BLOCK", reason="no")
    sink.write(old)
    sink.write(new)
    assert main(["report", str(path), "--prov", "--since", "1h",
                 "--key-file", _key_file(tmp_path)]) == 0
    doc = json.loads(capsys.readouterr().out)
    (activity,) = _activities(doc)
    assert activity["interlock:action"] == "new"
    # The receipt before the window is still named, by id.
    assert activity["prov:wasInformedBy"] == ["urn:interlock:receipt:" + old.mac]
    bundle = doc["@graph"][-1]
    assert bundle["interlock:receiptCount"] == 1
    assert bundle["interlock:chainVerified"] is True


def test_the_export_parses_as_json_ld(log):
    rdflib = pytest.importorskip("rdflib")
    _, doc = _export(log, verified=True)
    graph = rdflib.Graph().parse(data=json.dumps(doc), format="json-ld")
    prov = rdflib.Namespace("http://www.w3.org/ns/prov#")
    assert len(set(graph.subjects(rdflib.RDF.type, prov.Activity))) == 3
    approval = rdflib.URIRef("urn:interlock:approval:cloud%3Ag-approve")
    assert graph.value(approval, prov.actedOnBehalfOf) == rdflib.URIRef(
        "urn:interlock:approval:cloud%3Ag-review")
