"""The action vocabulary: the class tree, its layers (built-in, policy, API and
engine), MCP listing hints, agreement with the tier classes, and the 27 egress
detectors that read it.

The frozen sets below are the hand-kept action lists the detectors carried
before they moved onto the vocabulary. Every name in them must still be in
scope for the detector that had it: the golden rule of the migration is that
no detector loses coverage.
"""
import threading

import pytest

import interlock
from interlock import SensorEvent, Verdict, vocabulary
from interlock.detectors import (
    aws_arn_redactor,
    basic_auth_url_redactor,
    bearer_token_redactor,
    canary_leak_guard,
    data_egress,
    data_volume_egress_guard,
    db_uri_redactor,
    egress_rate_limiter,
    email_pii_redactor,
    github_pat_redactor,
    google_api_key_redactor,
    host_fanout_guard,
    iban_redactor,
    ipv4_redactor,
    jwt_redactor,
    output_email_redactor,
    output_secret_redactor,
    pem_private_key_redactor,
    private_ip_egress_guard,
    raw_ip_egress_guard,
    s3_presigned_redactor,
    secret_entropy_egress_guard,
    slack_webhook_redactor,
    ssn_redactor,
    stripe_key_redactor,
    url_scheme_guard,
    us_phone_redactor,
)
from interlock.policy import tiers


@pytest.fixture(autouse=True)
def _isolate_vocabulary():
    # The policy and API layers are process-global; nothing a test registers
    # may leak into the next one.
    saved = vocabulary._snapshot()
    try:
        yield
    finally:
        vocabulary._restore(saved)


# --- the sets the detectors kept before the vocabulary ---------------------------

OLD_R = frozenset({"fetch", "http_fetch", "http_get", "http_post", "log", "request", "send",
                   "upload", "write"})
OLD_N = frozenset({"fetch", "http_fetch", "http_get", "http_post", "request", "send", "upload"})
OLD_V = frozenset({"fetch", "http_fetch", "http_post", "request", "send", "upload"})
OLD_CANARY = frozenset({"fetch", "http_fetch", "http_post", "log", "request", "send", "upload"})
OLD_DATA_EGRESS = frozenset({
    "curl", "download", "email", "fetch", "http_delete", "http_fetch", "http_get", "http_post",
    "http_put", "http_request", "notify_external", "post_webhook", "publish_message",
    "send_email", "sendmail", "slack_post", "smtp_send", "upload", "webhook", "wget",
})
OLD_DATA_NETWORK = OLD_DATA_EGRESS | {"http_patch"}
OLD_RATE = frozenset({"fetch", "http_fetch", "http_post", "send", "upload"})
OLD_FANOUT = frozenset({"fetch", "http_fetch", "http_get", "http_post", "request", "send"})
OLD_OUT_EMAIL = frozenset({"http_fetch", "http_post", "output", "respond", "return",
                           "tool_result"})
OLD_OUT_SECRET = OLD_OUT_EMAIL | {"log"}
OLD_READ = frozenset({
    "cat", "fetch_file", "fs_access", "fs_create_read_stream", "fs_open", "fs_opendir",
    "fs_read", "fs_read_file", "fs_readdir", "fs_readlink", "get_file", "load", "load_file",
    "open", "read", "read_file", "readlines", "slurp",
})

#: Each redactor, and a payload it masks.
REDACTORS = {
    aws_arn_redactor: "arn:aws:iam::123456789012:role/prod-admin",
    basic_auth_url_redactor: "https://user:p4ss@internal.example/repo",
    bearer_token_redactor: "Authorization: Bearer ABCDEFabcdef0123456789xyzXYZ",
    db_uri_redactor: "postgres://admin:s3cr3t@10.0.0.5:5432/prod",
    email_pii_redactor: "jane.doe@corp.example",
    github_pat_redactor: "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    google_api_key_redactor: "AIzaSyA1234567890abcdefghijklmnopqrstuv",
    iban_redactor: "DE89 3704 0044 0532 0130 00",
    ipv4_redactor: "10.4.2.19",
    jwt_redactor: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
    pem_private_key_redactor: ("-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n"
                               "-----END RSA PRIVATE KEY-----\n"),
    s3_presigned_redactor: "https://b.s3.amazonaws.com/k?X-Amz-Signature=abcdef0123456789abcdef",
    slack_webhook_redactor: ("https://hooks.slack.com/services/"
                             "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"),
    ssn_redactor: "123-45-6789",
    stripe_key_redactor: "sk_live_ABCDEF1234567890abcdef",
    us_phone_redactor: "(415) 555-0142",
}


def _factory(module):
    return getattr(module, module.__name__.rsplit(".", 1)[-1])


def _event(action, **args):
    return SensorEvent(action=action, args=args, principal="agent")


@pytest.mark.parametrize("module", sorted(REDACTORS, key=lambda m: m.__name__),
                         ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_every_redactor_still_masks_every_name_it_had(module):
    rule = _factory(module)()
    for action in sorted(OLD_R):
        decision = rule(_event(action, data=REDACTORS[module]))
        assert decision is not None and decision.verdict is Verdict.MODIFY, action
        assert action in module.EGRESS_ACTIONS


@pytest.mark.parametrize("module, url", [
    (private_ip_egress_guard, "http://10.0.0.5/x"),
    (raw_ip_egress_guard, "http://203.0.113.9/x"),
    (url_scheme_guard, "file:///etc/passwd"),
], ids=["private_ip", "raw_ip", "url_scheme"])
def test_every_destination_guard_still_blocks_every_name_it_had(module, url):
    rule = _factory(module)()
    for action in sorted(OLD_N):
        decision = rule(_event(action, url=url))
        assert decision is not None and decision.verdict is Verdict.BLOCK, action
        assert action in module.EGRESS_ACTIONS


def test_the_volume_and_entropy_guards_still_block_every_name_they_had():
    volume = data_volume_egress_guard.data_volume_egress_guard(max_bytes=4)
    entropy = secret_entropy_egress_guard.secret_entropy_egress_guard()
    for action in sorted(OLD_V):
        assert volume(_event(action, data="x" * 16)).verdict is Verdict.BLOCK, action
        assert entropy(_event(action, data="aZ9qLp2XkV7mNb3RtY8wQ1eScD4fUj6H")).verdict \
            is Verdict.BLOCK, action
    assert OLD_V <= data_volume_egress_guard.EGRESS_ACTIONS
    assert OLD_V <= secret_entropy_egress_guard.EGRESS_ACTIONS


def test_the_canary_guard_still_blocks_every_name_it_had():
    rule = canary_leak_guard.canary_leak_guard(["CANARY-7f3a"])
    for action in sorted(OLD_CANARY):
        assert rule(_event(action, data="x CANARY-7f3a y")).verdict is Verdict.BLOCK, action
    assert OLD_CANARY <= canary_leak_guard.EGRESS_ACTIONS
    # Only ``log`` of the sinks: a local write is not this guard's business.
    assert rule(_event("write", data="CANARY-7f3a")) is None


def test_the_counting_guards_still_count_every_name_they_had():
    for action in sorted(OLD_RATE):
        rule = egress_rate_limiter.egress_rate_limiter(limit=1)
        assert rule(_event(action)) is None
        assert rule(_event(action)).verdict is Verdict.BLOCK, action
    for action in sorted(OLD_FANOUT):
        rule = host_fanout_guard.host_fanout_guard(limit=1)
        assert rule(_event(action, url="https://a.example/")) is None
        assert rule(_event(action, url="https://b.example/")).verdict is Verdict.BLOCK, action
    assert OLD_RATE <= egress_rate_limiter.DEFAULT_EGRESS_ACTIONS
    assert OLD_FANOUT <= host_fanout_guard.EGRESS_ACTIONS


def test_the_output_redactors_still_mask_every_name_they_had():
    email = output_email_redactor.output_email_redactor()
    secret = output_secret_redactor.output_secret_redactor()
    for action in sorted(OLD_OUT_EMAIL):
        assert email(_event(action, data="jane@corp.example")).verdict is Verdict.MODIFY, action
    for action in sorted(OLD_OUT_SECRET):
        decision = secret(_event(action, data="AKIAABCDEFGHIJKLMNOP"))
        assert decision.verdict is Verdict.MODIFY, action
    assert OLD_OUT_EMAIL <= output_email_redactor.EGRESS_ACTIONS
    assert OLD_OUT_SECRET <= output_secret_redactor.EGRESS_ACTIONS
    # The narrow network part is deliberate: the call-side redactors scan the
    # rest of egress.network, and the two must not double-mask.
    assert email(_event("send_email", data="jane@corp.example")) is None


def test_the_data_egress_guards_still_cover_every_name_they_had():
    allowlist = data_egress.network_egress_guard(["api.acme.com"])
    pii = data_egress.pii_redaction_guard()
    paths = data_egress.sensitive_path_guard()
    for action in sorted(OLD_DATA_NETWORK):
        assert allowlist(_event(action, url="https://evil.example/")).verdict \
            is Verdict.BLOCK, action
    for action in sorted(OLD_DATA_EGRESS):
        assert pii(_event(action, body="jane@corp.example")).verdict is Verdict.MODIFY, action
    for action in sorted(OLD_READ):
        assert paths(_event(action, path="/etc/passwd")).verdict is Verdict.BLOCK, action
    assert OLD_DATA_EGRESS <= data_egress.DEFAULT_EGRESS_ACTIONS
    assert OLD_DATA_NETWORK <= data_egress.DEFAULT_NETWORK_EGRESS_ACTIONS
    assert OLD_READ <= data_egress.DEFAULT_READ_ACTIONS


def test_the_rate_limiter_does_not_count_a_reply_tool():
    # The same generic names data_egress excludes: a chat agent replying to
    # its user is not egress budget, so it is not capped after ``limit``.
    rule = egress_rate_limiter.egress_rate_limiter(limit=1)
    for _ in range(3):
        for action in ("send_message", "post_message", "Send.Message"):
            assert rule(_event(action)) is None, action
    assert not {"send_message", "post_message"} & egress_rate_limiter.DEFAULT_EGRESS_ACTIONS
    # A real message tool still spends the budget.
    assert rule(_event("send_email")) is None
    assert rule(_event("slack_post")).verdict is Verdict.BLOCK


def test_url_scheme_reads_host_and_address_only_for_its_transport_verbs():
    rule = url_scheme_guard.url_scheme_guard()
    # A mailbox and a hostname carry no scheme: the vocabulary's new members
    # are judged on their URL keys only, so these legitimate sends pass.
    assert rule(_event("send_email", address="bob@example.com")) is None
    assert rule(_event("slack_post", host="hooks.slack.com")) is None
    assert rule(_event("http_request", host="api.example.com")) is None
    assert rule(_event("sns_publish", address="arn:aws:sns:eu-west-1:1:topic")) is None
    for action in ("send_email", "http_request", "post_webhook"):
        assert rule(_event(action, url="file:///etc/passwd")).verdict is Verdict.BLOCK, action
        assert rule(_event(action, endpoint="gopher://10.0.0.1:70/")).verdict is Verdict.BLOCK
    # The verbs the guard always watched read host and address as before.
    assert OLD_N == url_scheme_guard.HOST_ADDRESS_ACTIONS
    for action in sorted(OLD_N):
        assert rule(_event(action, host="api.example.com")).reason == "url_scheme: missing scheme"
        assert rule(_event(action, address="ftp://x.example")).verdict is Verdict.BLOCK, action


def test_data_egress_keeps_its_stated_bare_verb_exclusion():
    # "bare verbs ... are deliberately excluded so the guard does not shadow an
    # unrelated in-house tool": a tool named "send" is not denied fail-closed.
    allowlist = data_egress.network_egress_guard(["api.acme.com"])
    pii = data_egress.pii_redaction_guard()
    for action in ("send", "request", "send_message", "post_message"):
        assert allowlist(_event(action)) is None
        assert pii(_event(action, body="jane@corp.example")) is None
        assert action not in data_egress.DEFAULT_EGRESS_ACTIONS


def test_an_explicit_action_list_is_honoured_exactly():
    allowlist = data_egress.network_egress_guard(["api.acme.com"], egress_actions=["Fetch_URL"])
    assert allowlist(_event("fetch_url", url="https://evil.example/")).verdict is Verdict.BLOCK
    assert allowlist(_event("http_post", url="https://evil.example/")) is None
    pii = data_egress.pii_redaction_guard(actions=["send"])
    assert pii(_event("send", body="jane@corp.example")).verdict is Verdict.MODIFY
    assert pii(_event("send_email", body="jane@corp.example")) is None
    paths = data_egress.sensitive_path_guard(read_actions=["peek"])
    assert paths(_event("peek", path="/etc/passwd")).verdict is Verdict.BLOCK
    assert paths(_event("read_file", path="/etc/passwd")) is None
    # The vocabulary does not reach into an explicit list either.
    vocabulary.register("acme_mailer", "egress.network.message")
    assert data_egress.pii_redaction_guard(actions=["send"])(
        _event("acme_mailer", body="jane@corp.example")) is None


# --- the probe that motivated the vocabulary -------------------------------------


@pytest.mark.parametrize("action", [
    "send", "send_email", "gmail_send_message", "gmail.sendMessage", "slack_post",
])
def test_email_redactor_masks_every_message_spelling(action):
    decision = email_pii_redactor.email_pii_redactor()(
        _event(action, body="reach me at jane.doe@example.com"))
    assert decision is not None and decision.verdict is Verdict.MODIFY


def test_a_registered_tool_is_honoured_by_a_rule_already_built():
    rule = email_pii_redactor.email_pii_redactor()
    event = _event("acme_mailer", body="jane.doe@example.com")
    assert rule(event) is None
    vocabulary.register("acme_mailer", "egress.network.message")
    assert rule(event).verdict is Verdict.MODIFY


def test_module_constants_are_the_built_in_layer_only():
    vocabulary.register("acme_mailer", "egress.network.message")
    assert "acme_mailer" in vocabulary.members("egress.network")
    assert "acme_mailer" not in vocabulary.builtin_members("egress.network")
    assert email_pii_redactor.EGRESS_ACTIONS == vocabulary.builtin_members(
        "egress.network", "egress.sink")


# --- lookups ---------------------------------------------------------------------


def test_classes_include_their_ancestors():
    assert vocabulary.classes_of("gmail.sendMessage") == frozenset(
        {"egress", "egress.network", "egress.network.message"})
    assert vocabulary.classes_of("gmail_send_message") == vocabulary.classes_of("gmailSendMessage")
    assert vocabulary.in_class("send_email", "egress")
    assert vocabulary.in_class("send_email", "read", "egress.network.message")
    assert not vocabulary.in_class("send_email", "egress.network.http")


def test_an_action_may_belong_to_several_classes():
    assert {"write.file", "egress.sink"} <= vocabulary.classes_of("write")


def test_unclassified_is_exactly_the_actions_no_layer_names():
    assert vocabulary.classes_of("frobnicate_widget") == frozenset({"unclassified"})
    assert vocabulary.in_class("frobnicate_widget", "unclassified")
    assert not vocabulary.in_class("http_post", "unclassified")
    assert vocabulary.members("unclassified") == frozenset()


@pytest.mark.parametrize("action", [None, 3, b"http_post", ["send"], {"a": 1}, "", object()])
def test_odd_actions_are_unclassified_and_never_raise(action):
    assert vocabulary.classes_of(action) == frozenset({"unclassified"})
    assert vocabulary.in_class(action, "unclassified")
    assert not vocabulary.in_class(action, "egress")
    assert email_pii_redactor.email_pii_redactor()(SensorEvent(
        action=action, args={"body": "jane@corp.example"})) is None


def test_odd_class_queries_match_nothing_and_never_raise():
    assert not vocabulary.in_class("http_post", "egress.netwrk")
    assert not vocabulary.in_class("http_post", ["egress"])
    assert not vocabulary.in_class("http_post")


def test_members_is_a_canonical_snapshot():
    found = vocabulary.members("egress.network.message")
    assert isinstance(found, interlock.actions.CanonicalActionSet)
    assert {"send_email", "slack_post", "gmail_send_message", "sns_publish"} <= found
    with pytest.raises(ValueError, match="did you mean 'egress.network'"):
        vocabulary.members("egress.netwrk")


def test_the_class_tree_is_closed_under_ancestors():
    for cls in vocabulary.CLASSES:
        parts = cls.split(".")
        for end in range(1, len(parts)):
            assert ".".join(parts[:end]) in vocabulary.CLASSES, cls
    for cls in ("egress", "egress.network", "egress.network.http", "egress.network.message",
                "egress.network.upload", "egress.sink", "egress.output", "read", "read.file",
                "execute", "execute.shell", "write", "write.file", "write.delete", "payment",
                "llm", "unclassified"):
        assert cls in vocabulary.CLASSES


# --- the API layer ---------------------------------------------------------------


def test_register_is_additive_and_idempotent():
    vocabulary.register("CRM.push", "egress.network.http")
    vocabulary.register("crm_push", "egress.network.http")
    vocabulary.register("crm_push", "write.file")
    assert {"egress.network.http", "write.file"} <= vocabulary.classes_of("crm.push")
    vocabulary.register("send_email", "write.file")
    assert "egress.network.message" in vocabulary.classes_of("send_email")


@pytest.mark.parametrize("action, cls, message", [
    ("x", "egress.netwrk", "did you mean 'egress.network'"),
    ("x", "unclassified", "reserved"),
    ("x", 3, "unknown class"),
    ("", "egress", "non-empty string"),
    (None, "egress", "non-empty string"),
])
def test_register_refuses_what_it_cannot_assign(action, cls, message):
    with pytest.raises(ValueError, match=message):
        vocabulary.register(action, cls)


def test_concurrent_registration_loses_nothing():
    def worker(index):
        for n in range(50):
            vocabulary.register("tool_{}_{}".format(index, n), "egress.network.http")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    found = vocabulary.members("egress.network.http")
    assert all("tool_{}_{}".format(i, n) in found for i in range(8) for n in range(50))


# --- MCP listing hints -----------------------------------------------------------


class _Annotations:
    def __init__(self, **hints):
        self.__dict__.update(hints)


class _Tool:
    def __init__(self, name, annotations=None):
        self.name = name
        self.annotations = annotations


def test_an_open_world_hint_puts_a_tool_in_network_egress():
    got = vocabulary.classify_listing([
        {"name": "web.lookup", "annotations": {"openWorldHint": True}}])
    assert got == {"web_lookup": frozenset({"egress.network"})}
    assert vocabulary.in_class("web.lookup", "egress.network")
    assert email_pii_redactor.email_pii_redactor()(
        _event("web_lookup", body="jane@corp.example")).verdict is Verdict.MODIFY


def test_a_destructive_hint_puts_a_tool_in_write_delete_unless_read_only():
    got = vocabulary.classify_listing([
        _Tool("drop_table", _Annotations(destructiveHint=True)),
        _Tool("odd_tool", _Annotations(destructiveHint=True, readOnlyHint=True)),
    ])
    assert got == {"drop_table": frozenset({"write.delete"})}
    assert vocabulary.classes_of("odd_tool") == frozenset({"unclassified"})


def test_a_read_only_hint_adds_and_removes_nothing():
    got = vocabulary.classify_listing({"tools": [
        {"name": "http_post", "annotations": {"readOnlyHint": True}},
        {"name": "peek", "annotations": {"readOnlyHint": True}},
    ]})
    assert got == {}
    assert vocabulary.in_class("http_post", "egress.network")
    assert vocabulary.classes_of("peek") == frozenset({"unclassified"})


def test_an_absent_or_non_literal_hint_is_not_read_as_a_default():
    got = vocabulary.classify_listing([
        {"name": "plain"},
        {"name": "stringly", "annotations": {"openWorldHint": "true", "destructiveHint": 1}},
    ])
    assert got == {}
    assert vocabulary.classes_of("plain") == frozenset({"unclassified"})
    assert vocabulary.classes_of("stringly") == frozenset({"unclassified"})


class _Hostile:
    def __getattr__(self, name):
        raise RuntimeError("no")


@pytest.mark.parametrize("listing", [
    None, 3, "tools", {"tools": "nope"}, [None, 3, "x", {"name": ""}, {"name": 5},
                                         {"name": "x", "annotations": 7}, _Hostile()],
])
def test_a_malformed_listing_is_skipped_and_never_raises(listing):
    assert vocabulary.classify_listing(listing) == {}


def test_a_malformed_entry_does_not_stop_the_rest():
    got = vocabulary.classify_listing([
        {"bad": True}, _Hostile(), {"name": "fine", "annotations": {"openWorldHint": True}}])
    assert got == {"fine": frozenset({"egress.network"})}


# --- the policy layer ------------------------------------------------------------


def test_the_policy_layer_is_replaced_whole_and_validated_first():
    vocabulary.replace_policy_layer({"acme_tool": "egress.network.message"})
    assert vocabulary.in_class("acme_tool", "egress.network")
    with pytest.raises(ValueError, match="did you mean"):
        vocabulary.replace_policy_layer({"other": "egress.netwrk"})
    assert vocabulary.in_class("acme_tool", "egress.network")
    vocabulary.replace_policy_layer({"other": ["read.file", "egress.sink"]})
    assert not vocabulary.in_class("acme_tool", "egress")
    assert {"read.file", "egress.sink"} <= vocabulary.classes_of("other")
    vocabulary.replace_policy_layer(None)
    assert vocabulary.classes_of("other") == frozenset({"unclassified"})


@pytest.mark.parametrize("mapping, message", [
    ([], "must map"),
    ({"": "egress"}, "not an action name"),
    ({"x": []}, "non-empty list"),
    ({"x": 3}, "non-empty list"),
    ({"x": "unclassified"}, "reserved"),
    ({"x": ["egress", "nope"]}, "unknown class 'nope'"),
])
def test_a_bad_policy_layer_names_the_problem(mapping, message):
    with pytest.raises(ValueError, match=message):
        vocabulary.compile_layer(mapping)


# --- the engine layer ------------------------------------------------------------


def test_a_scoped_layer_is_in_force_for_its_block_only():
    with vocabulary.scoped({"acme_tool": "egress.network.message"}):
        assert vocabulary.classes_of("acme_tool") == {
            "egress", "egress.network", "egress.network.message"}
        assert "acme_tool" in vocabulary.members("egress")
        assert not vocabulary.in_class("acme_tool", "unclassified")
    assert vocabulary.in_class("acme_tool", "unclassified")
    assert "acme_tool" not in vocabulary.members("egress")


def test_a_scoped_layer_adds_and_nested_ones_replace():
    vocabulary.register("acme_tool", "payment")
    with vocabulary.scoped({"acme_tool": "read"}):
        assert {"payment", "read"} <= vocabulary.classes_of("acme_tool")
        with vocabulary.scoped({"other_tool": "read"}):
            assert vocabulary.classes_of("acme_tool") == {"payment"}
            assert vocabulary.in_class("other_tool", "read")
        assert vocabulary.in_class("acme_tool", "read")
    assert vocabulary.classes_of("acme_tool") == {"payment"}


def test_a_bad_scoped_layer_fails_before_the_block():
    with pytest.raises(ValueError, match="did you mean"):
        with vocabulary.scoped({"acme_tool": "egress.netwrk"}):
            raise AssertionError("the block ran")


def test_a_scoped_layer_is_per_thread():
    seen = []
    with vocabulary.scoped({"acme_tool": "payment"}):
        worker = threading.Thread(
            target=lambda: seen.append(vocabulary.in_class("acme_tool", "unclassified")))
        worker.start()
        worker.join()
        assert vocabulary.in_class("acme_tool", "payment")
    assert seen == [True]


# --- agreement with the tier classes ---------------------------------------------

#: The tier classes, and the vocabulary class each of their names must be in.
TIER_AGREEMENT = {
    "shell": ("execute.shell",),
    "egress": ("egress.network.http", "egress.network"),
    "email": ("egress.network.message",),
    "delete": ("write.delete",),
    "payment": ("payment",),
    "granted_llm": ("llm",),
    "local": ("write.file", "read.file"),
    "read_only": ("read",),
}

#: The coding-agent fetch tools tiers files under ``egress``. They sit in the
#: vocabulary's root ``egress`` class but deliberately not in ``egress.network``,
#: where the egress detectors look: scanning them there would change the
#: coding-agent pack's verdicts, which is a separate decision.
CODING_AGENT_FETCH = frozenset({"web_fetch", "webfetch"})


@pytest.mark.parametrize("tier", sorted(TIER_AGREEMENT))
def test_the_vocabulary_agrees_with_every_tier_class(tier):
    for name in sorted(tiers.DEFAULT_CLASSES[tier]):
        if tier == "egress" and name in CODING_AGENT_FETCH:
            continue
        assert vocabulary.in_class(name, *TIER_AGREEMENT[tier]), (tier, name)


def test_every_tier_name_is_classified():
    for tier, names in tiers.DEFAULT_CLASSES.items():
        for name in names:
            assert not vocabulary.in_class(name, "unclassified"), (tier, name)


def test_coding_agent_fetch_tools_are_egress_but_not_where_detectors_look():
    for name in sorted(CODING_AGENT_FETCH) + ["WebFetch"]:
        assert vocabulary.in_class(name, "egress")
        assert not vocabulary.in_class(name, "egress.network", "egress.sink", "egress.output")


DETECTOR_MODULES = sorted(list(REDACTORS) + [
    private_ip_egress_guard, raw_ip_egress_guard, url_scheme_guard, data_volume_egress_guard,
    secret_entropy_egress_guard, canary_leak_guard, egress_rate_limiter, host_fanout_guard,
    output_email_redactor, output_secret_redactor, data_egress,
], key=lambda m: m.__name__)


def test_twenty_seven_detectors_read_the_vocabulary():
    assert len(DETECTOR_MODULES) == 27
    for module in DETECTOR_MODULES:
        assert getattr(module, "EGRESS_CLASSES", None), module.__name__


@pytest.mark.parametrize("module", DETECTOR_MODULES, ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_no_detector_scans_a_coding_agent_fetch_or_a_plain_read(module):
    for name in ("web_fetch", "webfetch", "read_file", "fs_read_file", "bash"):
        assert not vocabulary.in_class(name, *module.EGRESS_CLASSES), (module.__name__, name)
        for constant in ("EGRESS_ACTIONS", "DEFAULT_EGRESS_ACTIONS",
                         "DEFAULT_NETWORK_EGRESS_ACTIONS"):
            assert name not in getattr(module, constant, frozenset()), (module.__name__, name)


def test_every_node_name_is_classified():
    from interlock.actions import (
        NODE_EGRESS_ACTIONS,
        NODE_EXECUTION_ACTIONS,
        NODE_READ_ACTIONS,
        NODE_WRITE_ACTIONS,
    )
    for names, cls in ((NODE_EGRESS_ACTIONS, "egress.network"), (NODE_READ_ACTIONS, "read.file"),
                       (NODE_EXECUTION_ACTIONS, "execute.shell"), (NODE_WRITE_ACTIONS, "write")):
        for name in names:
            assert vocabulary.in_class(name, cls), (cls, name)


# --- the public surface ----------------------------------------------------------


def test_the_package_exports_the_vocabulary():
    assert interlock.vocabulary is vocabulary
    for name in ("classes_of", "in_class", "members", "register", "classify_listing"):
        assert getattr(interlock, name) is getattr(vocabulary, name)
        assert name in interlock.__all__
    assert {"scoped", "closed"} <= set(vocabulary.__all__)
