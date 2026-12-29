"""The server never crashes and always answers with valid JSON-RPC."""

import json
from types import SimpleNamespace

import jsonschema
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from mcp_gateway.config import ScopeConfig
from mcp_gateway.flow import FlowDecision
from mcp_gateway.gateway import Gateway
from mcp_gateway.policy import Policy, Rule
from mcp_gateway.scope import Entry, Scope

from helpers import GOOD_META, ask, check_reply, exchange, lines, request
from mcp_server.jsonrpc import encode, read_lines

FUZZ = settings(max_examples=300, deadline=None,
                suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])

scalars = (st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False)
           | st.text(st.characters(), max_size=40))
values = st.recursive(scalars, lambda child: st.lists(child, max_size=4)
                      | st.dictionaries(st.text(max_size=10), child, max_size=4), max_leaves=12)
methods = st.sampled_from(["server/discover", "tools/list", "tools/call", "initialize",
                           "notifications/cancelled"]) | st.text(max_size=20)
metas = st.just(GOOD_META) | values
paths = st.text(st.sampled_from(list("ab./\\: ~*$?.mdCONUL\x00ü")), max_size=30) | st.text(max_size=300)
arguments = (st.fixed_dictionaries({}, optional={
    "path": paths | values, "query": st.text(max_size=40).filter(lambda q: q != "sleep") | values,
    "k": st.integers(-5, 20) | st.floats(-5, 20) | values, "extra": values})
    | st.dictionaries(st.text(max_size=8), values, max_size=3))
params = st.fixed_dictionaries({}, optional={
    "_meta": metas, "name": st.sampled_from(["read_note", "search"]) | values,
    "arguments": arguments | values, "cursor": values, "requestId": values})
messages = st.fixed_dictionaries({}, optional={
    "jsonrpc": st.just("2.0") | values, "id": st.integers(0, 3) | values,
    "method": methods | values, "params": params | values, "result": values, "error": values})
raw_lines = (st.binary(max_size=200) | messages.map(lambda m: json.dumps(m).encode())
             | st.tuples(messages.map(lambda m: json.dumps(m).encode()), st.integers(0, 50))
             .map(lambda pair: pair[0][pair[1]:]))


def replies_are_valid(replies):
    for reply in replies:
        assert reply["jsonrpc"] == "2.0"
        assert ("result" in reply) != ("error" in reply)


@FUZZ
@given(st.lists(raw_lines, max_size=6))
def test_raw_lines(server, raw):
    data = b"".join(line + b"\n" for line in raw) + lines(request("tools/list", "last"))
    replies = exchange(server, data, max_line_bytes=4000)
    replies_are_valid(replies)
    assert any(r["id"] == "last" and "result" in r for r in replies)


@settings(FUZZ, max_examples=150)
@given(st.sampled_from(["read_note", "search"]), arguments)
def test_tool_arguments(server, name, args):
    reply = ask(server, request("tools/call", name=name, arguments=args))
    check_reply(reply)
    assert "OUTSIDE" not in json.dumps(reply) and "HIDDEN" not in json.dumps(reply)


@FUZZ
@given(st.sampled_from(["read_note", "search"]), arguments)
def test_the_listed_schema_is_the_enforced_schema(direct_server, name, args):
    tool = direct_server.tools[name]
    wire = json.loads(encode(args))
    listed = jsonschema.Draft202012Validator(tool.definition()["inputSchema"]).is_valid(wire)
    try:
        tool.arguments.model_validate(wire)
        enforced = True
    except ValueError:
        enforced = False
    assert listed == enforced


@given(st.binary(max_size=300), st.integers(1, 7))
def test_line_splitting_does_not_depend_on_chunks(data, size):
    def split(step):
        chunks = [data[i:i + step] for i in range(0, len(data), step)][::-1]
        return list(read_lines(lambda n: chunks.pop() if chunks else b"", 20))

    assert split(size) == split(len(data) or 1)


names = st.sampled_from(["work/a", "work/b", "Work/a", "work/../a", "work", "https://a.example/x",
                         "https://a.example/x/y", "https://u@a.example/x", 1, True, None])
tests = names.filter(lambda name: name is not None).map(lambda name: {"equals": name}) | st.sampled_from(
    [{"any": True}, {"under": "work"}, {"starts": "https://a.example/x"}])
entries = st.fixed_dictionaries({"tool": st.sampled_from(["a_act", "a_new"]),
                                 "args": st.dictionaries(st.sampled_from("xy"), tests, max_size=2)},
                                optional={"later": st.just(["x"])})


@settings(FUZZ, max_examples=1000)
@given(entries=st.lists(entries, max_size=5), kind=st.sampled_from(["path", "url", "name"]),
       mode=st.sampled_from(["deny_only", "settle_fixed", "settle_all"]),
       rules=st.lists(st.fixed_dictionaries(
           {"action": st.sampled_from(["allow", "allow", "ask", "deny"])},
           optional={"args": st.dictionaries(st.sampled_from("xy"), tests, max_size=2)}), max_size=4),
       args=st.dictionaries(st.sampled_from("xyz"), names | values, max_size=3),
       flow=st.sampled_from(["allow", "ask", "deny"]), pin=st.sampled_from([None, None, "changed"]),
       fits=st.sampled_from([True, True, False]), controls=st.tuples(st.booleans(), st.booleans()))
def test_a_scope_never_opens_what_is_denied(entries, kind, mode, rules, args, flow, pin, fits, controls):
    config = ScopeConfig(mode=mode, items={tool: {"argument": "x", "kind": kind} for tool in ("a_act", "a_new")})
    usable = [entry for entry in (Entry(**each) for each in entries) if entry.problem(config) is None]
    scope = Scope(usable, config, "")
    policy = Policy([Rule(id=f"r{i}", tool="a_act", **rule) for i, rule in enumerate(rules)])
    called = SimpleNamespace(upstream=SimpleNamespace(name="a"), tool="act", found=None,
                             params={"arguments": args})

    def decide(scope):
        return Gateway._decide(SimpleNamespace(
            _unapproved=lambda *_: pin, _policy=policy if controls[0] else None, _scope=scope,
            _flow=SimpleNamespace(decide=lambda *_: FlowDecision(flow, "f")) if controls[1] else None,
            _schema=lambda _: SimpleNamespace(allows=lambda _: fits)), called)

    today, now, match = decide(None), decide(scope), scope.match("a_act", args)
    if today.action == "deny":
        assert now == today
    elif match is None:
        assert now.action == "deny"
    elif today.action == "allow" or match.later or mode == "deny_only":
        assert now.action == today.action and not now.settled
    else:
        assert now.action == ("allow" if mode == "settle_all" or match.fixed else "ask")
        assert bool(now.settled) == (now.action == "allow")
