"""The user's prompt and the agent stopping: two hook events that are not tool calls.

A prompt carrying a credential is refused (or flagged) by kind and count, never
by value. A stop is answered from the open obligations of every ``obligations``
rule and, under ``--patch-gate block``, from whether the working tree's edits
passed ``interlock patch gate``. Every hook invocation here gets a fresh engine,
the way a hook host runs one process per event.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import time

import pytest

from interlock import PolicyEngine
from interlock.adapters import get_adapter, run_hook
from interlock.adapters import base
from interlock.adapters.base import PROMPT_CREDENTIALS, credential_summary, prompt_credentials
from interlock.cli import main
from interlock.detectors.obligations import obligations, open_obligations
from interlock.event import SensorEvent
from interlock.masking import ENTITIES
from interlock.obligation_ledger import FileLedger
from interlock.patch_gate import (FAIL, PASS, PatchGateEvaluator, Report, diff_digest,
                                  repo_root, resolve_ref, write_record)
from interlock.policy.declarative import load_policy
from interlock.receipt import Receipt, digest_args, set_sink
from interlock.report import summarize
from interlock.sink import InMemorySink

# Low-entropy fakes, assembled at run time so no credential-shaped literal sits
# in the source.
TOKEN = "gh" + "p_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
PEM_BODY = "FAKEKEYBODYFAKEKEYBODYFAKEKEYBODY"
PEM = "-----BEGIN " + "PRIVATE KEY-----\n" + PEM_BODY + "\n-----END " + "PRIVATE KEY-----"
SECRETS = (TOKEN, PEM_BODY)

DEPLOY_APPROVE = [{"when": "deploy", "then": "approve", "within": 600}]


@pytest.fixture
def home(tmp_path, monkeypatch):
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setenv("HOME", str(path))
    return path


@pytest.fixture
def sink():
    s = InMemorySink()
    set_sink(s)
    yield s
    set_sink(None)


def out(rendered):
    stdout, stderr, code = rendered
    return (json.loads(stdout) if stdout else None), stderr, code


def prompt(text, **extra):
    payload = {"hook_event_name": "UserPromptSubmit", "session_id": "s1", "cwd": "/tmp",
               "prompt": text}
    payload.update(extra)
    return payload


def stop(event="Stop", **extra):
    payload = {"hook_event_name": event, "session_id": "s1", "cwd": "/tmp",
               "stop_hook_active": False, "last_assistant_message": "done"}
    payload.update(extra)
    return payload


def tool(name, session="s1"):
    return {"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": {},
            "session_id": session, "cwd": "/tmp", "tool_use_id": "tu-" + name}


def assert_no_secret(*texts):
    for text in texts:
        for secret in SECRETS:
            assert secret not in str(text)


# --- the prompt ------------------------------------------------------------------


def test_the_credential_set_is_credentials_only():
    assert PROMPT_CREDENTIALS and set(PROMPT_CREDENTIALS) <= set(ENTITIES)
    personal = {"EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "US_SSN",
                "US_ITIN", "UK_NINO", "BR_CPF", "IN_AADHAAR", "DE_TAX_ID", "IP_ADDRESS"}
    assert not personal & set(PROMPT_CREDENTIALS)


def test_claude_code_refuses_a_prompt_with_a_token_and_a_key(sink):
    text = "deploy with " + TOKEN + "\nand this key:\n" + PEM
    body, stderr, code = out(run_hook(get_adapter("claude-code"), prompt(text), PolicyEngine([])))
    assert code == 0 and body["decision"] == "block"
    assert body["hookSpecificOutput"] == {"hookEventName": "UserPromptSubmit",
                                          "suppressOriginalPrompt": True}
    reason = body["reason"]
    assert "1 GitHub token, 1 private key" in reason
    assert "transcript and history" in reason and "rotate the credential" in reason
    assert "environment variable" in reason
    receipt = sink.receipts[-1]
    assert (receipt.action, receipt.phase, receipt.policy_id, receipt.verdict) == (
        "user_prompt", "prompt", "prompt_secrets", "BLOCK")
    assert receipt.masked == {"GITHUB_TOKEN": 1, "PRIVATE_KEY": 1}
    assert receipt.args_digest == digest_args({"prompt": text})
    assert not receipt.observed
    assert_no_secret(json.dumps(body), stderr, receipt.to_json())


def test_codex_refuses_with_decision_and_reason_only(sink):
    text = TOKEN + " " + PEM
    body, _, code = out(run_hook(get_adapter("codex"), prompt(text, turn_id="t1"),
                                 PolicyEngine([])))
    assert code == 0 and set(body) == {"decision", "reason"} and body["decision"] == "block"
    assert "1 GitHub token, 1 private key" in body["reason"]
    assert sink.receipts[-1].masked == {"GITHUB_TOKEN": 1, "PRIVATE_KEY": 1}
    assert_no_secret(json.dumps(body))


@pytest.mark.parametrize("agent", ["claude-code", "codex"])
def test_personal_data_is_never_a_reason_to_refuse(agent, sink):
    text = "email me at jane.doe@example.com or call +1 415 555 0100"
    assert run_hook(get_adapter(agent), prompt(text), PolicyEngine([])) == ("", "", 0)
    assert sink.receipts == []


def test_warn_lets_the_prompt_through_with_the_summary(sink):
    body, _, code = out(run_hook(get_adapter("claude-code"), prompt("key " + TOKEN),
                                 PolicyEngine([]), prompt_secrets="warn"))
    assert code == 0 and set(body) == {"systemMessage"}
    assert "1 GitHub token" in body["systemMessage"]
    receipt = sink.receipts[-1]
    assert (receipt.verdict, receipt.observed, receipt.policy_verdict) == ("ALLOW", True, "BLOCK")
    assert receipt.masked == {"GITHUB_TOKEN": 1}
    assert_no_secret(json.dumps(body), receipt.to_json())


def test_off_scans_nothing(sink):
    assert run_hook(get_adapter("claude-code"), prompt("key " + TOKEN), PolicyEngine([]),
                    prompt_secrets="off") == ("", "", 0)
    assert sink.receipts == []


def test_monitor_mode_warns_instead_of_refusing(sink):
    body, _, _ = out(run_hook(get_adapter("codex"), prompt("key " + TOKEN), PolicyEngine([]),
                              enforcement="monitor"))
    assert set(body) == {"systemMessage"} and sink.receipts[-1].observed


def test_a_credentialed_url_is_refused():
    body, _, _ = out(run_hook(get_adapter("claude-code"),
                              prompt("use postgres://app:" + "hunter22" + "@db:5432/app"),
                              PolicyEngine([])))
    assert "1 password in a URL" in body["reason"] and "hunter22" not in body["reason"]


def test_the_scan_is_bounded_in_bytes():
    # Two-byte characters: a character bound would still see the token.
    filler = "é" * (base.MAX_PROMPT_SCAN // 2)
    assert prompt_credentials(filler + " " + TOKEN) == {}
    assert prompt_credentials(filler[:-len(TOKEN)] + " " + TOKEN) == {"GITHUB_TOKEN": 1}


def test_a_prompt_that_is_not_text_is_ignored():
    assert run_hook(get_adapter("claude-code"), prompt(42), PolicyEngine([])) == ("", "", 0)
    payload = prompt("x")
    del payload["prompt"]
    assert run_hook(get_adapter("claude-code"), payload, PolicyEngine([])) == ("", "", 0)


def test_the_summary_names_kinds_and_plurals():
    assert credential_summary({"PRIVATE_KEY": 2, "GITHUB_TOKEN": 1}) == \
        "1 GitHub token, 2 private keys"


# --- the stop: open obligations ------------------------------------------------------


def policy(state):
    """The engine a policy file with a durable obligations rule compiles to."""
    return load_policy({"rules": [{"id": "deploy-then-approve", "detector": "obligations",
                                   "with": {"require": DEPLOY_APPROVE, "state": str(state)}}]})


def opened(state, seconds_ago, session="s1"):
    """Open ``deploy -> approve`` ``seconds_ago`` in the ledger, as a hook would."""
    rule = obligations(DEPLOY_APPROVE, state=str(state),
                       clock=lambda: time.time() - seconds_ago)
    rule(SensorEvent(action="deploy", args={}, principal="claude-code", span_id=session))


def test_an_obligation_opened_in_one_process_keeps_the_next_stop_working(tmp_path, sink):
    state = tmp_path / "ledger.db"
    adapter = get_adapter("claude-code")
    assert run_hook(adapter, tool("deploy"), policy(state)) == ("", "", 0)
    body, _, code = out(run_hook(adapter, stop(), policy(state)))
    assert code == 0 and set(body) == {"decision", "reason"} and body["decision"] == "block"
    assert "after `deploy`, `approve` is still required (opened 0 s ago, due in 10 min)" \
        in body["reason"]
    receipt = sink.receipts[-1]
    assert (receipt.action, receipt.phase, receipt.policy_id, receipt.verdict) == (
        "agent_stop", "stop", "stop_obligations", "BLOCK")
    # The discharging call closes it; the next stop is silent.
    assert run_hook(adapter, tool("approve"), policy(state)) == ("", "", 0)
    assert run_hook(adapter, stop(), policy(state)) == ("", "", 0)


def test_the_instruction_says_how_old_and_how_due(tmp_path):
    state = tmp_path / "ledger.db"
    opened(state, 240)
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(), policy(state)))
    assert "after `deploy`, `approve` is still required (opened 4 min ago, due in 6 min)" \
        in body["reason"]


def test_a_lapsed_opening_is_overdue_and_the_question_does_not_consume_it(tmp_path):
    state = tmp_path / "ledger.db"
    opened(state, 700)
    for _ in range(2):
        body, _, _ = out(run_hook(get_adapter("claude-code"), stop(), policy(state)))
        assert "(opened 12 min ago, overdue by 2 min)" in body["reason"]
    assert FileLedger(str(state)).open_count() == 1


def test_another_session_is_not_held_back(tmp_path):
    state = tmp_path / "ledger.db"
    opened(state, 10, session="other")
    assert run_hook(get_adapter("claude-code"), stop(), policy(state)) == ("", "", 0)


def test_a_stop_hook_already_active_reports_instead_of_looping(tmp_path, sink):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    body, _, code = out(run_hook(get_adapter("claude-code"), stop(stop_hook_active=True),
                                 policy(state)))
    assert code == 0 and set(body) == {"systemMessage"}
    assert body["systemMessage"].startswith(
        "interlock: the agent stopped with open obligations: after `deploy`, `approve`")
    receipt = sink.receipts[-1]
    assert (receipt.verdict, receipt.observed, receipt.policy_verdict) == ("ALLOW", True, "BLOCK")


def test_warn_and_off(tmp_path, sink):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(), policy(state),
                              stop_check="warn"))
    assert set(body) == {"systemMessage"} and sink.receipts[-1].observed
    count = len(sink.receipts)
    assert run_hook(get_adapter("claude-code"), stop(), policy(state),
                    stop_check="off") == ("", "", 0)
    assert len(sink.receipts) == count


def test_monitor_mode_never_keeps_the_agent_working(tmp_path):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(), policy(state),
                              enforcement="monitor"))
    assert set(body) == {"systemMessage"}


def test_a_subagent_answers_to_the_same_obligations(tmp_path, sink):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    body, _, _ = out(run_hook(get_adapter("claude-code"),
                              stop("SubagentStop", agent_id="a1", agent_type="Explore"),
                              policy(state)))
    assert body["decision"] == "block" and "`approve` is still required" in body["reason"]
    assert sink.receipts[-1].action == "agent_stop"


def test_codex_stop_blocks_and_off_restores_the_lifecycle_message(tmp_path):
    state = tmp_path / "ledger.db"
    adapter = get_adapter("codex")
    assert run_hook(adapter, stop(turn_id="t1"), policy(state)) == ("", "", 0)
    opened(state, 60)
    body, _, code = out(run_hook(adapter, stop(turn_id="t1"), policy(state)))
    assert code == 0 and set(body) == {"decision", "reason"}
    body, _, _ = out(run_hook(adapter, stop(), policy(state), stop_check="off"))
    assert body["continue"] is True and body["systemMessage"].startswith("🔒 interlock")


def test_a_rule_built_in_code_answers_through_open_for(tmp_path):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    engine = PolicyEngine([obligations(DEPLOY_APPROVE, state=str(state))])
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(), engine))
    assert body["decision"] == "block"


def test_the_patch_gate_wrapper_does_not_hide_the_rules(tmp_path):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    engine = PatchGateEvaluator(policy(state), gates_dir=str(tmp_path / "gates"),
                                key_path=str(tmp_path / "key"), mode="block")
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(), engine))
    assert body["decision"] == "block"


def test_a_child_that_disables_and_redefines_a_rule_is_read_with_its_own_ledger(
        tmp_path, home):
    parent_state, child_state = tmp_path / "parent.db", tmp_path / "child.db"
    opened(child_state, 60)
    parent = home / "parent.json"
    parent.write_text(json.dumps({"rules": [{
        "id": "deploy-then-approve", "detector": "obligations",
        "with": {"require": DEPLOY_APPROVE, "state": str(parent_state)}}]}))
    engine = load_policy({"extends": str(parent), "disable": ["deploy-then-approve"],
                          "rules": [{"id": "deploy-then-approve", "detector": "obligations",
                                     "with": {"require": DEPLOY_APPROVE,
                                              "state": str(child_state)}}]})
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(), engine))
    assert body["decision"] == "block" and "`approve` is still required" in body["reason"]


def test_a_disabled_rule_holds_nothing_back(tmp_path, home):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    parent = home / "parent.json"
    parent.write_text(json.dumps({"rules": [{
        "id": "deploy-then-approve", "detector": "obligations",
        "with": {"require": DEPLOY_APPROVE, "state": str(state)}}]}))
    engine = load_policy({"extends": str(parent), "disable": ["deploy-then-approve"]})
    assert run_hook(get_adapter("claude-code"), stop(), engine) == ("", "", 0)


def test_no_state_means_no_memory_and_the_stop_goes_ahead():
    engine = load_policy({"rules": [{"id": "o", "detector": "obligations",
                                     "with": {"require": DEPLOY_APPROVE}}]})
    assert run_hook(get_adapter("claude-code"), tool("deploy"), engine) == ("", "", 0)
    assert run_hook(get_adapter("claude-code"), stop(), engine) == ("", "", 0)


def test_the_query_is_read_only(tmp_path):
    missing = tmp_path / "nowhere" / "ledger.db"
    assert run_hook(get_adapter("claude-code"), stop(), policy(missing)) == ("", "", 0)
    assert not missing.exists() and not missing.parent.exists()
    assert open_obligations(None, DEPLOY_APPROVE, "s1") == []
    assert open_obligations(str(missing), DEPLOY_APPROVE, "s1") == []
    assert open_obligations(str(missing), "not a list", "s1") == []
    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"not sqlite")
    assert open_obligations(str(corrupt), DEPLOY_APPROVE, "s1") == []
    assert corrupt.read_bytes() == b"not sqlite"


def test_the_query_reports_only_the_current_pairs(tmp_path):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    other = [{"when": "release", "then": "announce", "within": 60}]
    assert open_obligations(str(state), other, "s1") == []
    [status] = open_obligations(str(state), DEPLOY_APPROVE, "s1")
    assert (status.obligation.when, status.obligation.then, status.state) == (
        "deploy", "approve", "pending")
    assert FileLedger(str(state)).open_count() == 1


# --- the stop: unverified edits ------------------------------------------------------


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo)] + list(args), check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q")
    git(path, "config", "user.email", "t@example.com")
    git(path, "config", "user.name", "t")
    git(path, "config", "commit.gpgsign", "false")
    (path / "app.py").write_text("def f():\n    return 1\n")
    (path / "README.md").write_text("# app\n")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "base")
    return path


def gate(tmp_path, mode="block"):
    return PatchGateEvaluator(PolicyEngine([]), gates_dir=str(tmp_path / "gates"),
                              key_path=str(tmp_path / "gate.key"), mode=mode)


def record(tmp_path, repo, verdict=PASS, digest=None):
    root = repo_root(str(repo))
    head = resolve_ref(root, "HEAD")
    write_record(Report(verdict=verdict, checks=[], repo=root, base=head, head="WORKTREE",
                        diff_sha256=digest or diff_digest(root, head), tests=[],
                        test_cmd=None),
                 str(tmp_path / "gates"), str(tmp_path / "gate.key"))


def test_unverified_code_edits_keep_the_agent_working(tmp_path, repo, sink):
    (repo / "app.py").write_text("def f():\n    return 2\n")
    body, _, code = out(run_hook(get_adapter("claude-code"), stop(cwd=str(repo)),
                                 gate(tmp_path)))
    assert code == 0 and body["decision"] == "block"
    assert "`interlock patch gate`" in body["reason"] and "--test-cmd" in body["reason"]
    assert "no signed gate record" in body["reason"]
    assert sink.receipts[-1].policy_id == "stop_patch_gate"


def test_a_docs_only_diff_does_not(tmp_path, repo):
    (repo / "README.md").write_text("# app\n\nMore words.\n")
    (repo / "NOTES.md").write_text("an untracked note\n")
    assert run_hook(get_adapter("claude-code"), stop(cwd=str(repo)),
                    gate(tmp_path)) == ("", "", 0)


@pytest.mark.parametrize("engine", ["off", "monitor"])
def test_the_gate_only_holds_the_stop_in_block_mode(tmp_path, repo, engine):
    (repo / "app.py").write_text("def f():\n    return 2\n")
    chosen = PolicyEngine([]) if engine == "off" else gate(tmp_path, "monitor")
    assert run_hook(get_adapter("claude-code"), stop(cwd=str(repo)), chosen) == ("", "", 0)


def test_a_passing_record_for_this_diff_lets_it_stop(tmp_path, repo):
    (repo / "app.py").write_text("def f():\n    return 2\n")
    record(tmp_path, repo)
    assert run_hook(get_adapter("claude-code"), stop(cwd=str(repo)),
                    gate(tmp_path)) == ("", "", 0)
    (repo / "app.py").write_text("def f():\n    return 3\n")
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(cwd=str(repo)), gate(tmp_path)))
    assert "covers a different diff" in body["reason"]


def test_a_subagent_finishing_is_not_sent_back_to_the_gate(tmp_path, repo):
    (repo / "app.py").write_text("def f():\n    return 2\n")
    assert run_hook(get_adapter("claude-code"), stop("SubagentStop", cwd=str(repo)),
                    gate(tmp_path)) == ("", "", 0)


def test_a_record_for_committed_work_still_covers_a_scratch_note(tmp_path, repo):
    root = repo_root(str(repo))
    base = resolve_ref(root, "HEAD")
    (repo / "app.py").write_text("def f():\n    return 2\n")
    git(repo, "commit", "-q", "-am", "change")
    head = resolve_ref(root, "HEAD")
    digest = diff_digest(root, base, head)
    write_record(Report(verdict=PASS, checks=[], repo=root, base=base, head=head,
                        diff_sha256=digest, tests=[], test_cmd=None),
                 str(tmp_path / "gates"), str(tmp_path / "gate.key"))
    (repo / "scratch.md").write_text("a note\n")
    assert run_hook(get_adapter("claude-code"), stop(cwd=str(repo)),
                    gate(tmp_path)) == ("", "", 0)
    # A later code edit on top of the gated commit is not covered.
    (repo / "app.py").write_text("def f():\n    return 3\n")
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(cwd=str(repo)), gate(tmp_path)))
    assert body["decision"] == "block"


def test_a_failed_record_is_not_verification(tmp_path, repo):
    (repo / "app.py").write_text("def f():\n    return 2\n")
    record(tmp_path, repo, verdict=FAIL)
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(cwd=str(repo)), gate(tmp_path)))
    assert "the latest gate run failed" in body["reason"]


def test_outside_a_work_tree_the_stop_goes_ahead(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    for cwd in (str(plain), str(tmp_path / "missing"), None):
        assert run_hook(get_adapter("claude-code"), stop(cwd=cwd),
                        gate(tmp_path)) == ("", "", 0)


def test_git_that_does_not_answer_in_time_lets_it_stop(tmp_path, repo, monkeypatch):
    (repo / "app.py").write_text("def f():\n    return 2\n")
    monkeypatch.setattr(base, "STOP_GIT_DEADLINE", 0.05)
    monkeypatch.setattr(base, "_edits_unverified", lambda *a: time.sleep(1) or (str(repo), "x"))
    assert run_hook(get_adapter("claude-code"), stop(cwd=str(repo)),
                    gate(tmp_path)) == ("", "", 0)


def test_both_findings_share_one_instruction(tmp_path, repo):
    state = tmp_path / "ledger.db"
    opened(state, 60)
    (repo / "app.py").write_text("def f():\n    return 2\n")
    engine = PatchGateEvaluator(policy(state), gates_dir=str(tmp_path / "gates"),
                                key_path=str(tmp_path / "gate.key"), mode="block")
    body, _, _ = out(run_hook(get_adapter("claude-code"), stop(cwd=str(repo)), engine))
    assert "`approve` is still required" in body["reason"]
    assert "`interlock patch gate`" in body["reason"]


# --- errors ------------------------------------------------------------------------


@pytest.mark.parametrize("agent", ["claude-code", "codex"])
def test_render_error_never_blocks_a_stop(agent):
    adapter = get_adapter(agent)
    call = adapter.parse(stop())
    for fail_open in (False, True):
        body, stderr, code = out(adapter.render_error(call, "boom", fail_open=fail_open))
        assert (set(body), stderr, code) == ({"systemMessage"}, "", 0)
        assert "NOT enforcing" in body["systemMessage"]


@pytest.mark.parametrize("agent", ["claude-code", "codex"])
def test_render_error_refuses_a_prompt_unless_told_to_allow(agent):
    adapter = get_adapter(agent)
    call = adapter.parse(prompt("x"))
    body, stderr, code = out(adapter.render_error(call, "boom", fail_open=False))
    assert (body["decision"], stderr, code) == ("block", "", 0)
    assert body["reason"].startswith("interlock could not check this prompt (boom)")
    assert ("hookSpecificOutput" in body) == (agent == "claude-code")
    body, _, _ = out(adapter.render_error(call, "boom", fail_open=True))
    assert set(body) == {"systemMessage"}


def run_cli(monkeypatch, capsys, payload, *args):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
    code = main(["hook"] + list(args))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_a_bad_policy_refuses_the_prompt_but_never_the_stop(home, monkeypatch, capsys):
    bad = home / "bad.json"
    bad.write_text("{nope")
    flags = ["--agent", "claude-code", "--policy", str(bad), "--no-receipts"]
    _, stdout, _ = run_cli(monkeypatch, capsys, prompt("hello"), *flags)
    assert json.loads(stdout)["decision"] == "block"
    _, stdout, _ = run_cli(monkeypatch, capsys, prompt("hello"), *flags, "--on-error", "allow")
    assert "NOT enforcing" in json.loads(stdout)["systemMessage"]
    code, stdout, _ = run_cli(monkeypatch, capsys, stop(), *flags)
    assert code == 0 and set(json.loads(stdout)) == {"systemMessage"}


def test_an_error_while_scanning_cannot_echo_the_prompt(home, monkeypatch, capsys):
    def explode(text):
        raise ValueError("cannot scan " + text)
    monkeypatch.setattr(base, "prompt_credentials", explode)
    code, stdout, stderr = run_cli(monkeypatch, capsys, prompt("key " + TOKEN),
                                   "--agent", "claude-code", "--no-receipts")
    body = json.loads(stdout)
    assert code == 0 and body["decision"] == "block" and "(ValueError)" in body["reason"]
    assert_no_secret(stdout, stderr)


def test_the_cli_flags_reach_the_checks(home, monkeypatch, capsys):
    _, stdout, _ = run_cli(monkeypatch, capsys, prompt("key " + TOKEN), "--agent", "codex",
                           "--no-receipts", "--prompt-secrets", "warn")
    assert set(json.loads(stdout)) == {"systemMessage"}
    _, stdout, _ = run_cli(monkeypatch, capsys, stop(), "--agent", "codex", "--no-receipts",
                           "--stop-check", "off")
    assert json.loads(stdout)["continue"] is True


# --- receipts and the report ------------------------------------------------------


def test_receipts_on_disk_carry_counts_and_report_reads_them(home, monkeypatch, capsys, tmp_path):
    assert main(["install-hook", "--for", "claude-code"]) == 0
    state = tmp_path / "ledger.db"
    (home / ".interlock" / "policy.json").write_text(json.dumps({
        "extends": "builtin:coding-agent",
        "rules": [{"id": "deploy-then-approve", "detector": "obligations",
                   "with": {"require": DEPLOY_APPROVE, "state": str(state)}}]}))
    capsys.readouterr()
    text = "here: " + TOKEN + "\n" + PEM
    outputs = []
    for payload, extra in ((prompt(text), []), (prompt(text), ["--prompt-secrets", "warn"]),
                           (tool("deploy"), []), (stop(), []),
                           (stop(stop_hook_active=True), [])):
        code, stdout, stderr = run_cli(monkeypatch, capsys, payload, "--agent", "claude-code",
                                       *extra)
        assert code == 0
        outputs += [stdout, stderr]
    log = home / ".interlock" / "receipts.jsonl"
    raw = log.read_text()
    assert_no_secret(raw, *outputs)
    receipts = [Receipt.from_json(line) for line in raw.splitlines() if line.strip()]
    prompts = [r for r in receipts if r.phase == "prompt"]
    stops = [r for r in receipts if r.phase == "stop"]
    assert [r.verdict for r in prompts] == ["BLOCK", "ALLOW"]
    assert all(r.masked == {"GITHUB_TOKEN": 1, "PRIVATE_KEY": 1} for r in prompts)
    assert [(r.verdict, r.observed) for r in stops] == [("BLOCK", False), ("ALLOW", True)]
    key = str(home / ".interlock" / "receipts.key")
    assert main(["report", str(log), "--key-file", key, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["verification"]["status"] == "verified"
    assert (summary["totals"]["prompts"], summary["totals"]["stops"]) == (1, 1)
    # The receipt keeps the counts; the report does not total them as masking,
    # because a refused prompt masked nothing.
    assert summary["masked"] == {}
    assert {row["action"] for row in summary["would_have"]["rows"]} == {
        "user_prompt", "agent_stop"}
    assert main(["report", str(log), "--key-file", key]) == 0
    assert "1 prompt, 1 stop" in capsys.readouterr().out


def test_a_refused_prompt_is_not_counted_as_masking_and_one_is_singular():
    from interlock.report import render, verification
    now = time.time()
    rows = [Receipt(ts=now, action="user_prompt", verdict="BLOCK", reason="",
                    policy_id="prompt_secrets", phase="prompt", args_digest="d",
                    masked={"JWT": 1}),
            Receipt(ts=now, action="agent_stop", verdict="BLOCK", reason="",
                    policy_id="stop_obligations", phase="stop", args_digest="d")]
    summary = summarize(rows, now=now)
    assert summary["masked"] == {}
    text = render(summary, verification(rows))
    assert "1 prompt, 1 stop)" in text


def test_prompts_and_stops_are_not_counted_as_results():
    now = time.time()
    rows = [Receipt(ts=now, action="Bash", verdict="ALLOW", reason="", policy_id=None,
                    phase="call", args_digest="d"),
            Receipt(ts=now, action="Bash", verdict="ALLOW", reason="", policy_id=None,
                    phase="result", args_digest="d"),
            Receipt(ts=now, action="user_prompt", verdict="BLOCK", reason="",
                    policy_id="prompt_secrets", phase="prompt", args_digest="d",
                    masked={"JWT": 1}),
            Receipt(ts=now, action="agent_stop", verdict="BLOCK", reason="",
                    policy_id="stop_obligations", phase="stop", args_digest="d")]
    totals = summarize(rows, now=now)["totals"]
    assert (totals["calls"], totals["results"], totals["prompts"], totals["stops"]) == (
        1, 1, 1, 1)


def test_the_receipt_log_sees_no_value_through_a_fresh_sink(tmp_path):
    # The same check with nothing but the adapter and a sink on disk.
    from interlock.sink import FileSink
    log = tmp_path / "r.jsonl"
    set_sink(FileSink(str(log), key=os.urandom(32)))
    try:
        run_hook(get_adapter("claude-code"), prompt(TOKEN + "\n" + PEM), PolicyEngine([]))
    finally:
        set_sink(None)
    assert '"GITHUB_TOKEN":1' in log.read_text().replace(" ", "")
    assert_no_secret(log.read_text())
