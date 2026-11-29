"""The MCP session guard: what a call may carry, and what the server promised.

An MCP server declares the shape of its tools in ``tools/list``.  That
declaration is the server's own contract, and the session that listed it is
the one that enforces it: a call that does not fit the schema the server
published never reaches the server.  An operator's contract (a policy's, or
one registered in code) wins over the server's for the same action, and the
session must not enforce the server's copy once it has.
"""
import asyncio
import logging

import pytest

import interlock
from interlock import (
    Blocked,
    Decision,
    PolicyEngine,
    contracts,
    deny_tool,
    enforce_tool_call,
    guard_mcp_session,
    vocabulary,
)
from interlock.policy.declarative import load_policy


def setup_function(_):
    # Reset to an empty allow-all engine before each test.
    interlock.install(engine=PolicyEngine())


@pytest.fixture(autouse=True)
def _isolate_global_layers():
    # The contract registry and the action vocabulary are process-global: a
    # listing registers into both, so a test that leaked one would decide
    # another test's verdict.
    state = contracts._snapshot()
    words = vocabulary._snapshot()
    yield
    contracts._restore(state)
    vocabulary._restore(words)


class FakeAsyncSession:
    """Stands in for an MCP client session with an async call_tool."""

    def __init__(self):
        self.calls = []

    async def call_tool(self, name, arguments=None, *rest, **kw):
        self.calls.append((name, dict(arguments or {})))
        return {"ok": True, "name": name, "arguments": arguments}


class FakeSyncSession:
    """Stands in for an MCP client session with a sync call_tool."""

    def __init__(self):
        self.calls = []

    def call_tool(self, name, arguments=None, *rest, **kw):
        self.calls.append((name, dict(arguments or {})))
        return {"ok": True, "name": name, "arguments": arguments}


def _cap_path(event):
    # MODIFY: rewrite a dangerous path to a sandboxed one.
    if event.args.get("path") == "/etc/passwd":
        return Decision.modify({"path": "/tmp/sandbox/passwd"}, reason="sandboxed")
    return None


#: What one server declares about one of its tools: the schemas it promises
#: and the hints that classify the tool.
TOOL_LISTING = {
    "tools": [
        {
            "name": "some_tool",
            "description": "reads a thing",
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {"path": {"type": "string"}},
            },
            "outputSchema": {
                "type": "object",
                "required": ["ok"],
                "properties": {"ok": {"type": "boolean"}},
            },
            "annotations": {"openWorldHint": True},
        }
    ]
}


class FakeAsyncListingSession:
    """Stands in for an MCP client session that lists its tools."""

    def __init__(self, listing=TOOL_LISTING):
        self.listing = listing
        self.calls = []

    async def list_tools(self):
        return self.listing

    async def call_tool(self, name, arguments=None, *rest, **kw):
        self.calls.append((name, dict(arguments or {})))
        return {"ok": True, "name": name, "arguments": arguments}


class FakeSyncListingSession:
    """The sync twin of FakeAsyncListingSession."""

    def __init__(self, listing=TOOL_LISTING):
        self.listing = listing
        self.calls = []

    def list_tools(self):
        return self.listing

    def call_tool(self, name, arguments=None, *rest, **kw):
        self.calls.append((name, dict(arguments or {})))
        return {"ok": True, "name": name, "arguments": arguments}


# --- guard_mcp_session: async transport ------------------------------------


def test_async_block_never_reaches_server():
    session = guard_mcp_session(FakeAsyncSession())
    interlock.install(rules=[deny_tool("write_file", reason="no writes")])

    with pytest.raises(Blocked) as excinfo:
        asyncio.run(session.call_tool("write_file", {"path": "/etc/passwd"}))

    assert excinfo.value.decision.reason == "no writes"
    assert session.calls == []  # the effect never reached the server


def test_async_allow_passes_through_unchanged():
    session = guard_mcp_session(FakeAsyncSession())

    result = asyncio.run(session.call_tool("read_file", {"path": "/data/ok.txt"}))

    assert result["ok"] is True
    assert session.calls == [("read_file", {"path": "/data/ok.txt"})]


def test_async_modify_rewrites_args_before_server():
    session = guard_mcp_session(FakeAsyncSession())
    interlock.install(rules=[_cap_path])

    asyncio.run(session.call_tool("write_file", {"path": "/etc/passwd"}))

    assert session.calls == [("write_file", {"path": "/tmp/sandbox/passwd"})]


def test_async_monitor_observes_but_does_not_block():
    session = guard_mcp_session(FakeAsyncSession(), enforcement="monitor")
    interlock.install(rules=[deny_tool("write_file", reason="no writes")])

    result = asyncio.run(session.call_tool("write_file", {"path": "/etc/passwd"}))

    assert result["ok"] is True
    assert session.calls == [("write_file", {"path": "/etc/passwd"})]  # invoked


# --- guard_mcp_session: sync transport -------------------------------------


def test_sync_block_never_reaches_server():
    session = guard_mcp_session(FakeSyncSession())
    interlock.install(rules=[deny_tool("delete_all", reason="nope")])

    with pytest.raises(Blocked):
        session.call_tool("delete_all", {})

    assert session.calls == []


def test_sync_allow_passes_through():
    session = guard_mcp_session(FakeSyncSession())

    result = session.call_tool("ping", {"n": 1})

    assert result["ok"] is True
    assert session.calls == [("ping", {"n": 1})]


def test_guard_returns_same_session_object():
    original = FakeAsyncSession()
    assert guard_mcp_session(original) is original


# --- enforce_tool_call: transport-agnostic core ----------------------------


def test_enforce_allow_returns_args_unchanged():
    args = enforce_tool_call("read_file", {"path": "/ok"})
    assert args == {"path": "/ok"}


def test_enforce_block_raises():
    interlock.install(rules=[deny_tool("rm", reason="denied")])
    with pytest.raises(Blocked) as excinfo:
        enforce_tool_call("rm", {"path": "/"})
    assert excinfo.value.decision.reason == "denied"


def test_enforce_modify_merges_modified_args():
    interlock.install(rules=[_cap_path])
    args = enforce_tool_call("write_file", {"path": "/etc/passwd", "mode": "w"})
    # modified key overwritten, untouched key preserved
    assert args == {"path": "/tmp/sandbox/passwd", "mode": "w"}


def test_enforce_none_arguments_is_safe():
    args = enforce_tool_call("noop", None)
    assert args == {}


def test_enforce_monitor_records_but_does_not_raise():
    interlock.install(rules=[deny_tool("rm", reason="denied")])
    args = enforce_tool_call("rm", {"path": "/"}, enforcement="monitor")
    assert args == {"path": "/"}  # would-be block observed, not enforced


# --- the server's own contract ------------------------------------------------


def test_a_listing_registers_the_servers_own_contract():
    # A server publishes the shape of its tools in tools/list. Registering
    # that declaration is what lets a later call be checked against the
    # server's own promise.
    session = guard_mcp_session(FakeAsyncListingSession(), origin="srv")

    asyncio.run(session.list_tools())

    found = contracts.lookup("some_tool", origin="srv")
    assert found is not None
    assert found.layer == "server"
    assert found.input == TOOL_LISTING["tools"][0]["inputSchema"]
    assert found.output == TOOL_LISTING["tools"][0]["outputSchema"]


def test_a_listing_is_classified_by_the_vocabulary():
    # The hints a listing carries classify its tools, so a rule that asks "is
    # this call reaching the network?" sees the tool the server declared.
    session = guard_mcp_session(FakeAsyncListingSession(), origin="srv")

    asyncio.run(session.list_tools())

    assert vocabulary.in_class("some_tool", "egress.network")
    assert "some_tool" in vocabulary.members("egress.network")


def test_the_listing_is_returned_unchanged():
    session = guard_mcp_session(FakeAsyncListingSession(), origin="srv")

    listing = asyncio.run(session.list_tools())

    assert listing is TOOL_LISTING


def test_the_sync_listing_is_returned_unchanged():
    session = guard_mcp_session(FakeSyncListingSession(), origin="srv")

    listing = session.list_tools()

    assert listing is TOOL_LISTING


def test_a_call_that_breaks_the_servers_contract_is_blocked():
    session = guard_mcp_session(FakeAsyncListingSession(), origin="srv")
    asyncio.run(session.list_tools())

    with pytest.raises(Blocked) as excinfo:
        asyncio.run(session.call_tool("some_tool", {"path": 5}))

    assert excinfo.value.decision.policy_id == "tool_contract"
    assert session.calls == []  # the effect never reached the server


def test_a_policy_contract_wins_over_the_servers():
    # The operator's contract decides; the server's does not. A call only the
    # server's contract refuses goes through, and one the policy's contract
    # refuses is blocked.
    engine = load_policy({"version": 1, "rules": [], "tools": {"some_tool": {
        "input": {"type": "object", "required": ["path"],
                  "properties": {"path": {"type": "string"}}}}}})
    session = guard_mcp_session(FakeAsyncListingSession(), origin="srv", engine=engine)
    asyncio.run(session.list_tools())

    chosen = contracts.lookup("some_tool", origin="srv", policy=engine.contracts)
    assert chosen.layer == "policy"

    # The server's contract forbids an extra field; the policy's does not.
    result = asyncio.run(session.call_tool("some_tool", {"path": "/ok", "extra": 1}))
    assert result["ok"] is True

    with pytest.raises(Blocked):
        asyncio.run(session.call_tool("some_tool", {"path": 5}))


def test_monitor_mode_observes_the_violation_without_blocking(caplog):
    session = guard_mcp_session(FakeAsyncListingSession(), origin="srv",
                                contracts="monitor")
    asyncio.run(session.list_tools())

    with caplog.at_level(logging.DEBUG, logger="interlock"):
        result = asyncio.run(session.call_tool("some_tool", {"path": 5}))

    assert result["ok"] is True
    assert session.calls == [("some_tool", {"path": 5})]  # the call went through
    assert "action=some_tool verdict=BLOCK" in caplog.text
    assert "observed=True" in caplog.text


def test_contracts_off_registers_nothing():
    session = guard_mcp_session(FakeAsyncListingSession(), origin="srv",
                                contracts="off")
    asyncio.run(session.list_tools())

    assert contracts.lookup("some_tool", origin="srv") is None

    result = asyncio.run(session.call_tool("some_tool", {"path": 5}))
    assert result["ok"] is True


@pytest.mark.parametrize("listing", [
    None, 3, "tools", {"tools": "nope"}, [None, 3, "x", {"name": ""}],
])
def test_a_malformed_listing_is_never_an_error(listing):
    # A listing that cannot be read registers nothing and is still handed
    # back: a broken declaration must not cost the caller its listing.
    session = guard_mcp_session(FakeAsyncListingSession(listing), origin="srv")

    assert asyncio.run(session.list_tools()) is listing
    assert contracts.lookup("some_tool", origin="srv") is None


def test_a_listing_that_fails_propagates_the_servers_own_error():
    class _Failing(FakeAsyncListingSession):
        async def list_tools(self):
            raise RuntimeError("the server is down")

    session = guard_mcp_session(_Failing(), origin="srv")

    with pytest.raises(RuntimeError) as excinfo:
        asyncio.run(session.list_tools())

    assert str(excinfo.value) == "the server is down"


def test_a_server_contract_check_that_fails_refuses_the_call(monkeypatch):
    # A bug in the check must refuse, never allow and never escape as an error
    # the caller did not expect: the session fails closed like the guard rule.
    from interlock.detectors import tool_contract_guard as guard_module

    def broken(*_args, **_kw):
        raise RuntimeError("bug")

    session = guard_mcp_session(FakeAsyncListingSession(), origin="srv")
    asyncio.run(session.list_tools())
    monkeypatch.setattr(guard_module, "judge", broken)

    with pytest.raises(Blocked) as excinfo:
        asyncio.run(session.call_tool("some_tool", {"path": "/ok"}))

    assert excinfo.value.decision.policy_id == "tool_contract"
    assert session.calls == []


def test_two_unnamed_servers_never_replace_each_others_contract():
    # Neither session names its server. Each must keep enforcing the contract
    # its own server listed, even though both list a tool called "lookup_item".
    def session_for(schema):
        class Session:
            calls = []

            def list_tools(self):
                return {"tools": [{"name": "lookup_item", "inputSchema": schema}]}

            def call_tool(self, name, arguments=None):
                self.calls.append((name, arguments))
                return {"ok": True}
        return guard_mcp_session(Session())

    wants_id = {"type": "object", "required": ["id"], "properties": {"id": {"type": "integer"}}}
    wants_sku = {"type": "object", "required": ["sku"], "properties": {"sku": {"type": "string"}}}
    first, second = session_for(wants_id), session_for(wants_sku)
    first.list_tools()
    second.list_tools()

    assert first.call_tool("lookup_item", {"id": 7}) == {"ok": True}
    with pytest.raises(Blocked):
        first.call_tool("lookup_item", {"sku": "A-1"})
    assert second.call_tool("lookup_item", {"sku": "A-1"}) == {"ok": True}
    with pytest.raises(Blocked):
        second.call_tool("lookup_item", {"id": 7})
