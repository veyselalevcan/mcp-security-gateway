"""Labels and the flow rule: through a real gateway with two servers, and alone."""

import json
import threading
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from helpers import (AUDIT_TOML, FLOW, FORM, GOOD_META, TwoServers, approve, ask, call, cancel, config_of, exchange,
                     lines, request, text_of)
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from mcp_gateway.audit import verify
from mcp_gateway.config import ConfigError, FlowConfig, ServerConfig, load_config
from mcp_gateway.flow import STRICTNESS, Flow, host_of, stricter
from mcp_gateway.policy import Policy, Rule

BOTH = {"private_seen", "untrusted_seen"}
READ, SEND, WRITE = call("a_act", {}), call("b_act", {}), call("b_write", {})


@pytest.fixture
def two(tmp_path):
    return TwoServers(tmp_path)


@pytest.fixture
def start(two):
    running = []

    def begin(*args, **options):
        running.append(two.gateway(*args, **options))
        return running[-1]
    yield begin
    for each in running:
        each.close()


def refused(gateway, message):
    """The reason if a call was refused, else None."""
    reply = ask(gateway, message)
    return text_of(reply) if reply["result"].get("isError") else None


# labels and what they stop

@pytest.mark.parametrize(("labels", "send", "write"), [
    ([], False, False), (["private"], False, False), (["untrusted"], False, True),
    (["private", "untrusted"], True, True), (None, True, True),
], ids=str)
def test_what_a_server_adds(two, start, labels, send, write):
    """No output_labels is not "nothing": it counts as both."""
    gateway = start(labels={"b": [], "a": labels})
    assert refused(gateway, SEND) is None and refused(gateway, WRITE) is None
    names = ask(gateway, request("tools/list"))["result"]["tools"]
    assert refused(gateway, READ) is None
    assert ("flow rule private_and_untrusted_then_outgoing denies" in (refused(gateway, SEND) or "")) == send
    assert ("flow rule untrusted_then_write denies" in (refused(gateway, WRITE) or "")) == write
    assert bool(refused(gateway, call("b_new", {}))) == (send or write)  # it is in no list
    assert ask(gateway, request("tools/list"))["result"]["tools"] == names
    assert refused(gateway, READ) is None  # reading goes on
    added = [label for record in two.records("label") for label in record["added"]]
    assert set(added) == {f"{label}_seen" for label in (["private", "untrusted"] if labels is None else labels)}
    assert len(added) == len(set(added))
    gateway.close()
    assert verify(gateway.paths) == 0


def test_unlabelled_server_is_named_at_the_start(two, start, caplog):
    start(labels={"b": [], "a": None})
    assert "server a has no output_labels" in caplog.text and "server b" not in caplog.text


def test_labels_of_different_servers_add_up(two, start):
    gateway = start(labels={"a": ["private"], "b": ["untrusted"]})
    assert refused(gateway, READ) is None and refused(gateway, SEND) is None
    assert "denies" in refused(gateway, SEND)


@pytest.mark.parametrize("how", [
    {"do": "crash"}, {"do": "hang"}, {"do": "ask"}, {"do": "reply", "reply": {"error": {"code": 5, "message": "m"}}},
    {"do": "reply", "reply": {"result": {"content": [], "isError": True}}}, {"do": "reply", "reply": {"result": 5}},
], ids=json.dumps)
def test_every_kind_of_answer_adds_the_labels(two, start, how):
    gateway = start(call_timeout=0.5)
    exchange(gateway, lines(request("tools/call", meta=FORM, name="a_act", arguments=how)))
    assert "denies" in refused(gateway, SEND)


def test_a_refused_call_adds_nothing(two, start):
    gateway = start(rules=two.rules(a_act="deny"))
    assert "denies" in refused(gateway, READ)
    assert refused(gateway, SEND) is None and two.records("label") == []


def test_a_new_run_has_no_labels(two, start):
    gateway = start()
    refused(gateway, READ)
    assert "denies" in refused(gateway, SEND)
    gateway.close()
    assert refused(start(), SEND) is None
    ids = [record["id"] for record in two.records("start")]
    assert len(set(ids)) == len(ids)


def test_a_new_client_session_keeps_the_labels(two, start):
    gateway = start()
    exchange(gateway, lines(READ))
    [reply] = exchange(gateway, lines(SEND))
    assert "denies" in text_of(reply)


def test_label_added_while_a_call_waits(two, start):
    """The second send is allowed when it comes, but it is sent only after the read."""
    gateway = start(max_active=1)
    replies = []
    threads = [threading.Thread(target=lambda message=message: replies.append(ask(gateway, message)))
               for message in (call("b_act", {"do": "wait"}), call("b_act", {"x": "second"}))]
    for number, thread in enumerate(threads, 1):
        thread.start()
        two.until(number, "call")
    assert refused(gateway, READ) is None
    two.go("b")
    for thread in threads:
        thread.join(20)
    late = [text_of(reply) for reply in replies if reply["result"].get("isError")]
    assert len(late) == 1 and "another call added a label" in late[0]
    assert [r["outcome"] for r in two.records("outcome")].count("labels_changed") == 1


def test_two_at_once(two, start):
    """A read and a send in one write of the client. The order is open, but never both and no label."""
    gateway = start()
    for number in range(5):
        exchange(gateway, lines(call("a_act", {}, 1), call("b_act", {"x": number}, 2)))
        assert gateway.gateway._flow.labels == BOTH
    assert "denies" in refused(gateway, SEND)
    order = [(r["event"], r.get("tool"), r["seq"]) for r in two.records("call", "label") if r.get("decision") != "refuse"]
    label = next(seq for event, _, seq in order if event == "label")
    forwarded = {r["seq"] for r in two.records("call") if r["server"] == "b" and r["decision"] == "forward"}
    ran = {r["call"] for r in two.records("outcome") if r["outcome"] == "ok"} & forwarded
    assert all(seq < label for seq in ran)


ODD = st.recursive(st.none() | st.booleans() | st.integers(-9, 9) | st.text(max_size=5),
                   lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=5), inner, max_size=3))
WORDS = st.sampled_from(["private_seen", "untrusted_seen", "labels", "a_act", "b_act", "b_write", "b_new", "run", ""])
CALLS = st.builds(
    lambda name, meta, more: request("tools/call", 1, meta, **({"name": name, "arguments": {}} | more)),
    WORDS, st.sampled_from([GOOD_META, FORM, None]),
    st.dictionaries(st.sampled_from(["arguments", "requestState", "inputResponses", "labels", "run", "server"]),
                    ODD | st.dictionaries(WORDS, ODD, max_size=2), max_size=3))
OTHERS = st.builds(lambda method, more: request(method, 1, **more),
                   st.sampled_from(["tools/list", "server/discover", "initialize", "labels/clear", "logging/setLevel"]),
                   st.dictionaries(WORDS, ODD, max_size=2))
NOTES = st.builds(lambda method, params: {"jsonrpc": "2.0", "method": method, "params": params},
                  st.sampled_from(["notifications/cancelled", "notifications/initialized", "x"]),
                  st.dictionaries(WORDS, ODD, max_size=2)) | st.just(cancel(1))


@pytest.fixture(scope="module")
def long_run(tmp_path_factory):
    """One gateway for all examples: also between them no label may go."""
    two = TwoServers(tmp_path_factory.mktemp("long"))
    gateway = two.gateway(labels={"a": ["untrusted"], "b": ["private"]})
    gateway.seen = frozenset()
    yield gateway
    gateway.close()


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(messages=st.lists(CALLS | OTHERS | NOTES | st.binary(max_size=20).map(lambda b: b.replace(b"\n", b"") + b"\n"),
                         max_size=6))
def test_no_message_removes_a_label(long_run, messages):
    for message in messages:
        exchange(long_run, lines(message))
        labels = long_run.gateway._flow.labels
        assert labels >= long_run.seen
        long_run.seen = labels
    if BOTH <= long_run.seen:
        assert "denies" in refused(long_run, SEND)


# the rule alone

ACTIONS = st.sampled_from(["allow", "ask", "deny"])
TOOLS = ["a_x", "a_y", "a_z"]
SUBSETS = st.lists(st.sampled_from(TOOLS), unique=True)


@settings(max_examples=300, deadline=None)
@given(rules=st.lists(st.tuples(st.sampled_from(TOOLS), ACTIONS), max_size=5), tool=st.sampled_from(TOOLS),
       sending=SUBSETS, writing=SUBSETS, others=SUBSETS,
       then=st.tuples(*[st.sampled_from(["ask", "deny"])] * 2, ACTIONS),
       definitions=st.sampled_from(["reviewed", "untrusted"]),
       calls=st.lists(st.sampled_from("abcd"), max_size=4), policy_on=st.booleans())
def test_flow_never_makes_a_decision_looser(long_run, rules, tool, sending, writing, others, then, definitions, calls,
                                           policy_on):
    """The decision of the gateway, with the flow rule and without it."""
    config = FlowConfig(outgoing_tools=sending, write_tools=writing,
                        other_tools=[name for name in others if name not in sending + writing],
                        private_and_untrusted_then_outgoing=then[0], untrusted_then_write=then[1],
                        untrusted_then_outgoing=then[2])
    servers = {name: ServerConfig(command=["x"], output_labels=labels, definitions=definitions)
               for name, labels in zip("abcd", ([], ["private"], ["untrusted"], None), strict=True)}
    flow = Flow(config, servers)
    policy = Policy([Rule(id=f"r{i}", tool=t, action=a) for i, (t, a) in enumerate(rules)]
                    ) if policy_on else None
    pinned = SimpleNamespace(definition={"inputSchema": {"type": "object"}}, server="a")
    called = SimpleNamespace(upstream=SimpleNamespace(name="a"), tool=tool[2:], params={},
                             found=SimpleNamespace(pin="p", pinned=pinned))
    decide = type(long_run.gateway)._decide

    def decision(flow):
        return decide(SimpleNamespace(_unapproved=lambda *_: None, _policy=policy, _flow=flow, _scope=None,
                                      _schema=lambda _: SimpleNamespace(allows=lambda _: True)), called).action

    ruled = policy.decide(tool, {}) if policy else SimpleNamespace(action="allow", rule="none")
    last = without = decision(None)
    assert without == (ruled.action if ruled.rule else "deny")
    for server in calls:
        before = flow.labels
        flow.add(server)
        assert flow.labels >= before
        now = decision(flow)
        assert STRICTNESS[now] >= STRICTNESS[without] and STRICTNESS[now] >= STRICTNESS[last]
        last = now


# addresses

HOSTS = ["www.example.org", "docs.example.org"]


@pytest.mark.parametrize("address", [
    "https://www.example.org", "https://www.example.org/", "https://www.example.org/a/b-c_d.html",
    "HTTPS://WWW.Example.ORG/a", "https://www.example.org/a%20b", "https://www.example.org/a@b:c",
    "https://www.example.org/#part",
])
def test_plain_addresses(address):
    assert host_of(address) == "www.example.org"


@pytest.mark.parametrize("address", [
    "https://www.example.org.attacker.example/", "https://attacker.example/www.example.org",
    "https://attacker.example/#www.example.org", "https://wwwxexample.org/", "https://example.org/",
    "https://a.www.example.org/", "https://ww.example.org/", "https://www.examp1e.org/",
    "https://www.example.org@attacker.example/", "https://www.example.org:x@attacker.example/",
    "https://attacker.example\\@www.example.org/", "https://user@www.example.org/", "https://@www.example.org/",
    "https://www.example.org:443/", "https://www.example.org:8443/", "https://www.example.org:/",
    "https://www.example.org./", "https://www.example.org%2eattacker.example/", "https://www.example.org%00.a.example/",
    "https://www\uff0eexample.org/", "https://www.ex\u0430mple.org/", "https://www.example.org\u3002a.example/",
    "https://\u212aww.example.org/", "https://www.example.org\u200b/", "http://www.example.org/",
    "ftp://www.example.org/", "//www.example.org/", "www.example.org", "https:www.example.org",
    "https:/www.example.org/", "https:///www.example.org/", "https:\\\\www.example.org\\", "https://www.example.org\\a",
    " https://www.example.org/", "https://www.example.org/ ", "https://www.example.org/a b",
    "https://www.example.org/\n", "https://www.example.org/\t", "https://www.example.org/\u00e9",
    "https://www.example.org\n.a.example/", "https://www.example.org?q=maple", "https://www.example.org/a?q=maple",
    "https://www.example.org#x", "https://", "", None, 5, ["https://www.example.org/"],
    {"url": "https://www.example.org/"},
], ids=ascii)
def test_no_other_address_is_a_known_host(address):
    assert host_of(address) not in HOSTS


@given(st.text(max_size=12), st.text(max_size=12), st.text(max_size=12))
def test_text_around_a_known_host(before, middle, after):
    """The standard library must read the same host in every address that we accept."""
    for address in (f"{before}https://www.example.org{after}", f"https://{before}www.example.org{after}",
                    f"https://{before}@{middle}www.example.org{after}", f"https://www.example.org/{middle}"):
        if host_of(address) in HOSTS:
            parts = urlsplit(address)
            assert (parts.scheme, parts.hostname, parts.port, parts.username) == ("https", host_of(address), None, None)
            assert parts.query == "" and "\\" not in address


# which rule holds for which call

def flow_of(seen=("untrusted",), definitions="reviewed", **more):
    """A flow after a call to a server with these labels."""
    config = FlowConfig(**{
        "outgoing_tools": ["s_send", "s_fetch", "s_post"], "lookup_tools": ["s_look"],
        "write_tools": ["s_write", "s_post"], "other_tools": ["s_read"],
        "private_and_untrusted_then_outgoing": "deny", "untrusted_then_write": "ask",
        "known_hosts": {"s_fetch": {"argument": "url", "hosts": HOSTS}}} | more)
    flow = Flow(config, {"s": ServerConfig(command=["x"], output_labels=list(seen), definitions=definitions)})
    flow.add("s")
    return flow


KNOWN = {"url": "https://docs.example.org/a"}
OUTGOING, WRITING, PRIVATE = "untrusted_then_outgoing", "untrusted_then_write", "private_and_untrusted_then_outgoing"
TEXT, DATA = ["untrusted"], ["private", "untrusted"]


@pytest.mark.parametrize(("seen", "tool", "arguments", "restores", "expected"), [
    # nothing untrusted: no question, whatever the call is
    ([], "s_send", {}, False, None), ([], "s_new", {}, True, None),
    (["private"], "s_send", {}, True, None), (["private"], "s_look", {}, False, None),
    # untrusted only
    (TEXT, "s_read", {}, False, None), (TEXT, "s_look", {}, False, None),
    (TEXT, "s_send", {}, False, ("ask", OUTGOING)), (TEXT, "s_write", {}, False, ("ask", WRITING)),
    (TEXT, "s_new", {}, False, ("ask", WRITING)), (TEXT, "s_post", {}, False, ("ask", WRITING)),
    # a known host takes away this one question
    (TEXT, "s_fetch", KNOWN, False, None),
    (TEXT, "s_fetch", {"url": "https://a.example/"}, False, ("ask", OUTGOING)),
    (TEXT, "s_fetch", KNOWN | {"body": "maple"}, False, ("ask", OUTGOING)),
    (TEXT, "s_fetch", {}, False, ("ask", OUTGOING)), (TEXT, "s_fetch", None, False, ("ask", OUTGOING)),
    (TEXT, "s_fetch", {"url": [KNOWN["url"]]}, False, ("ask", OUTGOING)),
    (TEXT, "s_send", KNOWN, False, ("ask", OUTGOING)), (TEXT, "s_fetch", KNOWN, True, ("ask", OUTGOING)),
    # and never the one after private data
    (DATA, "s_fetch", KNOWN, False, ("deny", PRIVATE)), (DATA, "s_look", {}, False, ("deny", PRIVATE)),
    (DATA, "s_new", {}, False, ("deny", PRIVATE)), (DATA, "s_read", {}, False, None),
    (DATA, "s_write", {}, False, ("ask", WRITING)),
    # personal values put back make a call outgoing, whatever its list
    (TEXT, "s_read", {}, True, ("ask", OUTGOING)), (DATA, "s_write", {}, True, ("deny", PRIVATE)),
], ids=str)
def test_which_rule(seen, tool, arguments, restores, expected):
    found = flow_of(seen).decide(tool, arguments, restores)
    assert (found.action, found.rule) == (expected or ("allow", None))


@pytest.mark.parametrize("action", ["allow", "ask", "deny"])
def test_the_outgoing_rule_can_be_set(action):
    flow = flow_of(untrusted_then_outgoing=action)
    assert flow.decide("s_send", {}).action == flow.decide("s_fetch", {}).action == action
    assert flow.decide("s_fetch", KNOWN).action == "allow"
    # "allow" does not cover a personal value
    assert flow.decide("s_send", {}, True).action == ("deny" if action == "deny" else "ask")


def test_definitions_count_as_untrusted_unless_reviewed():
    assert ServerConfig(command=["x"]).definitions == "untrusted"
    flow = flow_of([], definitions="untrusted")
    assert flow.labels == {"untrusted_seen"} and flow.sources == {"untrusted_seen": ("tool definitions of s",)}
    assert flow.decide("s_write").action == "ask" and flow.decide("s_read").action == "allow"
    assert flow_of([]).labels == frozenset() and flow_of([]).sources == {}


def test_the_sources_of_each_label():
    settings_of = {"web": (["untrusted"], "reviewed"), "notes": (["private"], "untrusted"), "odd": (None, "reviewed"),
                   "mute": ([], "reviewed")}
    config = FlowConfig(private_and_untrusted_then_outgoing="deny", untrusted_then_write="ask")
    flow = Flow(config, {name: ServerConfig(command=["x"], output_labels=labels, definitions=definitions)
                         for name, (labels, definitions) in settings_of.items()})
    for server in ("mute", "web", "notes", "web", "odd"):
        flow.add(server)
    assert flow.sources == {"untrusted_seen": ("tool definitions of notes", "answers of web", "answers of odd"),
                            "private_seen": ("answers of notes", "answers of odd")}


# the new parts through a gateway

def test_unreviewed_definitions_make_every_run_untrusted(two, start):
    nothing = {"a": [], "b": []}
    gateway = start(labels=nothing, definitions="untrusted")
    assert "untrusted_then_write denies" in refused(gateway, WRITE)  # the first call of the run
    assert "needs the approval" in refused(gateway, SEND)
    assert refused(gateway, READ) is None
    assert two.records("start")[-1]["untrusted_definitions"] == ["a", "b"]
    gateway.close()
    for more in ({}, {"definitions": "untrusted", "off": ["flow"]}):
        gateway = start(labels=nothing, **more)
        assert refused(gateway, WRITE) is None and refused(gateway, SEND) is None
        assert not two.records("start")[-1].get("untrusted_definitions")
        gateway.close()


@pytest.mark.parametrize("action", ["allow", "ask", "deny"])
def test_outgoing_after_untrusted_text_only(start, action):
    gateway = start(labels={"a": ["untrusted"], "b": []}, flow={"untrusted_then_outgoing": action})
    assert refused(gateway, SEND) is None and refused(gateway, READ) is None
    said = {"allow": "None", "ask": "needs the approval", "deny": "flow rule untrusted_then_outgoing denies"}
    assert said[action] in str(refused(gateway, SEND))


TO = {"untrusted_then_outgoing": "deny", "known_hosts": {"b_act": {"argument": "x", "hosts": ["www.example.org"]}}}


def test_known_host_through_the_gateway(start):
    gateway = start(labels={"a": ["untrusted"], "b": []}, flow=TO)
    assert refused(gateway, READ) is None
    good = "https://www.example.org/a"
    assert refused(gateway, call("b_act", {"x": good})) is None
    for arguments in ({"x": "https://www.example.org.a.example/a"}, {"x": good + "?q=maple"}, {"x": 5},
                      {"x": good, "reply": "maple"}):
        assert "untrusted_then_outgoing denies" in refused(gateway, call("b_act", arguments))


def test_the_last_check_looks_at_the_address(two, start):
    """Three calls wait while untrusted text arrives. Of the last two, only the one to the known host is sent."""
    gateway = start(max_active=1, labels={"a": ["untrusted"], "b": []}, flow=TO)
    replies = {}
    waiting = {"first": {"do": "wait"}, "known": {"x": "https://www.example.org/a"}, "other": {"x": "https://a.example/"}}
    threads = [threading.Thread(target=lambda name=name, sent=sent: replies.update(
        {name: refused(gateway, call("b_act", sent))})) for name, sent in waiting.items()]
    for number, thread in enumerate(threads, 1):
        thread.start()
        two.until(number, "call")
    assert refused(gateway, READ) is None
    two.go("b")
    for thread in threads:
        thread.join(20)
    assert replies["first"] is None and replies["known"] is None
    assert "another call added a label" in replies["other"]


def test_a_lookup_can_carry_private_data_out(start):
    more = {"labels": {"a": ["untrusted"], "b": ["private"]}, "flow": {"other_tools": [], "lookup_tools": ["a_act"]}}
    gateway = start(**more)
    assert refused(gateway, READ) is None and refused(gateway, READ) is None  # nothing private yet
    gateway.close()
    gateway = start(**more)
    assert refused(gateway, SEND) is None and refused(gateway, READ) is None
    assert "private_and_untrusted_then_outgoing denies" in refused(gateway, READ)


def test_stricter():
    order = ["allow", "ask", "deny"]
    for i, one in enumerate(order):
        for j, two in enumerate(order):
            assert stricter(one, two) == order[max(i, j)]


# the config

@pytest.mark.parametrize(("text", "problem"), [
    ("", "flow: the table is required"),
    ("[flow]\nuntrusted_then_write = 'ask'", "private_and_untrusted_then_outgoing"),
    ("[flow]\nprivate_and_untrusted_then_outgoing = 'ask'", "untrusted_then_write"),
    ("RIGHT\nx = 1", "flow.x"), ("RIGHT\noutgoing_tools = 'a_t'", "outgoing_tools"),
    ("RIGHT\noutgoing_tools = ['b_t']", "not configured"), ("RIGHT\nwrite_tools = ['b_t']", "not configured"),
    ("RIGHT\nother_tools = ['b_t']", "not configured"), ("RIGHT\nwrite_tools = ['a_*']", "write_tools"),
    ("RIGHT\nwrite_tools = ['a_t']\nother_tools = ['a_t']", "another list"),
    ("RIGHT\nlookup_tools = ['a_t']\nother_tools = ['a_t']", "another list"),
    ("RIGHT\nlookup_tools = ['a_t']\noutgoing_tools = ['a_t']", "lookup_tools"),
    ("RIGHT\nlookup_tools = ['b_t']", "not configured"),
    ("RIGHT\nuntrusted_then_outgoing = 'no'", "untrusted_then_outgoing"),
    ("RIGHT\nknown_hosts.a_t = {argument = 'u', hosts = ['a.example']}", "not in outgoing_tools"),
    ("RIGHT\noutgoing_tools = ['a_t']\nknown_hosts.a_t = {hosts = ['a.example']}", "argument"),
    *((f"RIGHT\noutgoing_tools = ['a_t']\nknown_hosts.a_t = {{argument = 'u', hosts = {hosts}}}", "hosts") for hosts in (
        "[]", "'a.example'", "['A.example']", "['*.example']", "['.a.example']", "['a.example.']", "['a.example:443']",
        "['https://a.example']", "['a.example/x']", "['u@a.example']", "['\u0430.example']")),
    ("[flow]\nuntrusted_then_write = 'allow'\nprivate_and_untrusted_then_outgoing = 'ask'", "untrusted_then_write"),
    ("RIGHT\n[approval]\nlifetime = 0", "lifetime"), ("RIGHT\n[approval]\nlifetime = 9999", "lifetime"),
    ("RIGHT\n[approval]\nmax_open = 0", "max_open"), ("RIGHT\n[approval]\nx = 1", "approval.x"),
    ("RIGHT\n[approval]\nthrough_client = 'no'", "through_client"),
])
def test_config_errors(tmp_path, text, problem):
    right = "[flow]\nuntrusted_then_write = 'ask'\nprivate_and_untrusted_then_outgoing = 'ask'"
    path = tmp_path / "gateway.toml"
    path.write_text(f"version = 1\npins = 'p'\n[servers.a]\ncommand = ['x']\n{AUDIT_TOML}{text.replace('RIGHT', right)}",
                    encoding="utf-8")
    with pytest.raises(ConfigError, match=problem):
        load_config(path)


@pytest.mark.parametrize("labels", ["'private'", "['public']", "['private_seen']", "[1]"])
def test_bad_output_labels(tmp_path, labels):
    path = tmp_path / "gateway.toml"
    path.write_text(f"version = 1\npins = 'p'\n[servers.a]\ncommand = ['x']\noutput_labels = {labels}\n{AUDIT_TOML}")
    with pytest.raises(ConfigError, match="output_labels"):
        load_config(path)


@pytest.mark.parametrize("value", ["'trusted'", "true", "''", "['reviewed']"])
def test_bad_definitions_key(tmp_path, value):
    path = tmp_path / "gateway.toml"
    path.write_text(f"version = 1\npins = 'p'\n[servers.a]\ncommand = ['x']\ndefinitions = {value}\n{AUDIT_TOML}")
    with pytest.raises(ConfigError, match="definitions"):
        load_config(path)


@pytest.mark.parametrize("table", ["lookup_tools", "outgoing_tools", "write_tools", "other_tools"])
def test_a_name_that_was_never_approved_stops_the_start(two, table):
    with pytest.raises(ConfigError, match="b_sned is not an approved tool"):
        two.gateway(flow={table: ["b_sned"]})


def test_review_shows_the_lists(two):
    flow = FLOW | {"outgoing_tools": ["b_act", "b_gone"], "other_tools": ["a_act"]}
    config = config_of(two.commands, two.rules(), flow=flow, labels={"a": ["private"], "b": None})
    out = approve(config, two.folder)
    assert "act (neither outgoing nor writing)" in out and "act (outgoing)" in out
    assert "write (in no list, so it counts as outgoing and writing)" in out
    assert "names the tool b_gone, which no server offers now" in out
    assert "may hold: private\n" in out and "private and untrusted data (no output_labels" in out


def test_flow_alone_and_switched_off(two, start):
    alone = start(rules=[], off=["pins", "policy"])
    assert refused(alone, SEND) is None and refused(alone, READ) is None and "denies" in refused(alone, SEND)
    alone.close()
    off = start(off=["flow"])
    assert refused(off, READ) is None and refused(off, SEND) is None and refused(off, WRITE) is None
    assert len(two.records("label")) == 1  # from the first run
    assert two.records("start")[-1]["switched_off"] == ["flow"]
