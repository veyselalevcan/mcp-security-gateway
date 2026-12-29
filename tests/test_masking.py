"""The personal data filter through a running gateway, with servers that record what they get.

All values are synthetic.
"""

import base64
import json

import pytest
from helpers import AUDIT, FORM, TwoServers, approve, ask, config_of, request
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from mcp_gateway.approval import KEY, Ask
from mcp_gateway.pii import TOKEN
from test_approval import in_terminal

EMAIL = "ana.test@example.org"
OTHER = "bob.test@example.com"
PHONE = "+351 912 345 678"
IBAN = "DE89 3704 0044 0532 0130 00"
CARD = 4111111111111111
VALUES = (EMAIL, OTHER, PHONE, IBAN, str(CARD))
# The servers' answers taint the run, so the flow rule is off here. It has its own test.
NO_FLOW = ("flow",)


@pytest.fixture
def two(tmp_path):
    return TwoServers(tmp_path)


def unmask_rules(two, **actions):
    """b_act gets real values, the other tools get tokens."""
    rules = two.rules(**actions)
    for rule in rules:
        if rule["tool"] == "b_act":
            rule["unmask_pii"] = True
    return rules


@pytest.fixture
def start(two):
    running = []

    def begin(rules=None, **options):
        options = {"off": NO_FLOW} | options
        running.append(two.gateway(unmask_rules(two) if rules is None else rules, **options))
        return running[-1]
    yield begin
    for each in running:
        each.close()


def call(gateway, name, arguments, meta=FORM, **more):
    return ask(gateway, request("tools/call", 1, meta, name=name, arguments=arguments, **more))


def give(two, gateway, reply, server="a", **arguments):
    """Server ``server`` answers with this reply, which the client never sent."""
    (two.folder / f"{server}.give").write_text(json.dumps(reply), encoding="utf-8")
    return call(gateway, f"{server}_act", {"do": "give", **arguments})


def content(*texts, **more):
    return {"result": {"resultType": "complete", "content": [{"type": "text", "text": t} for t in texts], **more}}


def tokens_for(two, gateway, *values):
    """The tokens of these values, learned as an agent does: from a server's answer."""
    reply = give(two, gateway, content(*(f"<{value}>" for value in values)))
    return [TOKEN.search(block["text"])[0] for block in reply["result"]["content"]]


def got(two, server):
    """The calls that really arrived, without the ones that only ask for a reply."""
    path = two.folder / f"{server}.got"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [params for params in map(json.loads, lines) if params["arguments"].get("do") != "give"]


def files(two):
    """Everything the gateway wrote."""
    names = [two.folder / name for name in ("log", "state")]
    return {path.name: path.read_bytes().decode("utf-8", "replace")
            for folder in names for path in folder.rglob("*") if path.is_file() and path.suffix != ".lock"}


def no_value_in(texts):
    for name, text in texts.items():
        for value in (*VALUES, "ana.test", "912 345", "3704 0044"):
            assert value not in text, name


# server to client

def test_every_place_of_a_result_is_masked(two, start):
    gateway = start()
    result = {"resultType": "complete", "_meta": {"private": EMAIL}, "content": [
        {"type": "text", "text": f"mail {EMAIL}, call {PHONE}", "_meta": {"x": [OTHER]},
         "annotations": {"audience": [OTHER]}},
        {"type": "resource_link", "uri": f"mailto:{EMAIL}", "name": PHONE, "description": IBAN},
        {"type": "resource", "resource": {"uri": "file:///x", "text": IBAN, "mimeType": "text/plain"}},
    ], "structuredContent": {EMAIL: [{"card": CARD, "deep": {OTHER: PHONE}}], "count": 3}, "extra": [IBAN]}
    reply = give(two, gateway, {"result": result})
    text = json.dumps(reply)
    no_value_in({"reply": text})
    assert reply["result"]["structuredContent"]["count"] == 3 and "private" not in text
    first = tokens_for(two, gateway, EMAIL)[0]
    assert text.count(first) == 3  # one token for one value, in all places
    [outcome, _] = two.records("outcome")
    assert outcome["masked"] == {"email": 6, "phone": 3, "iban": 3, "card": 1}
    no_value_in(files(two))


@pytest.mark.parametrize("reply", [
    {"error": {"code": -32000, "message": f"no user {EMAIL}", "data": {PHONE: [IBAN, CARD]}}},
    content(f"failed for {EMAIL} {PHONE} {IBAN} {CARD}", isError=True),
])
def test_errors_are_masked(two, start, reply, caplog):
    gateway = start()
    answer = give(two, gateway, reply)
    no_value_in({"reply": json.dumps(answer), "stderr": caplog.text, **files(two)})
    assert "[pii:email:" in json.dumps(answer)


def test_a_nested_result_that_cannot_be_checked(two, start):
    gateway = start()
    deep = EMAIL
    for _ in range(900):
        deep = [deep]
    answer = give(two, gateway, content("x", structuredContent=deep))
    no_value_in({"reply": json.dumps(answer), **files(two)})


def test_server_questions_and_state(two, start):
    gateway = start()
    question = {"result": {"resultType": "input_required", "requestState": f"state for {EMAIL}", "inputRequests": {
        "q": {"method": "elicitation/create", "params": {
            "message": f"Send to {EMAIL}?", "requestedSchema": {"type": "object", "properties": {}}}}}}}
    asked = give(two, gateway, question)["result"]
    assert asked["resultType"] == "input_required"
    no_value_in({"reply": json.dumps(asked)})
    state = asked["requestState"]
    assert "ana" not in state and EMAIL.encode().hex() not in state
    for part in state.split("."):
        try:
            assert b"ana.test" not in base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        except ValueError:
            pass
    call(gateway, "a_act", {"do": "give"}, requestState=state, inputResponses={})
    last = json.loads((two.folder / "a.got").read_text(encoding="utf-8").splitlines()[-1])
    assert last["requestState"] == f"state for {EMAIL}"  # the server gets its own state as it was


def test_tool_list_and_names(two, start):
    two.offer("a", description=f"Ask {EMAIL}", inputSchema={"type": "object", "properties": {
        "to": {"type": "string", "default": PHONE}}})
    tools = json.loads((two.folder / "b.json").read_text())
    tools["tools"].append({"name": "send_to_+351912345678", "inputSchema": {"type": "object"}})
    (two.folder / "b.json").write_text(json.dumps(tools))
    approve(config_of(two.commands), two.folder)
    gateway = start()
    listed = ask(gateway, request("tools/list"))
    text = json.dumps(listed)
    assert EMAIL not in text and PHONE not in text and "351912345678" not in text
    assert "[pii:email:" in text and {t["name"] for t in listed["result"]["tools"]} >= {"a_act", "b_act"}


def test_refusals_hold_no_value(two, start, caplog):
    gateway = start()
    for name in (f"a_{EMAIL}", f"no {PHONE}", IBAN):
        reply = call(gateway, name, {"to": EMAIL})
        no_value_in({"reply": json.dumps(reply)})
    reply = call(gateway, "a_act", {EMAIL: OTHER})  # an argument no rule names
    assert reply["result"]["isError"]
    no_value_in({"reply": json.dumps(reply), "stderr": caplog.text, **files(two)})


def test_a_tool_with_a_value_in_its_name_is_hidden(two, start):
    name = "pay.4111111111111111"  # a name that is allowed otherwise
    tools = json.loads((two.folder / "b.json").read_text())
    tools["tools"].append({"name": name, "inputSchema": {"type": "object"}})
    (two.folder / "b.json").write_text(json.dumps(tools))
    approve(config_of(two.commands), two.folder)
    gateway = start(two.rules() + [{"id": "extra", "tool": f"b_{name}", "action": "allow"}])
    listed = ask(gateway, request("tools/list"))["result"]["tools"]
    assert "b_act" in {t["name"] for t in listed} and str(CARD) not in json.dumps(listed)
    no_value_in(files(two))


@pytest.mark.parametrize("where", ["arguments", "answer"])
def test_nesting_too_deep_to_search_is_refused(two, start, where):
    gateway = start()
    deep = EMAIL
    for _ in range(1200):
        deep = [deep]
    if where == "arguments":
        reply = call(gateway, "b_act", {"x": deep})
        assert reply["error"]["code"] == -32602 and "nested too deeply" in reply["error"]["message"]
        assert got(two, "b") == []
    else:
        reply = give(two, gateway, content("x", structuredContent=deep))["result"]
        assert reply["isError"] and "nested too deeply to check" in reply["content"][0]["text"]


# client to server

def test_only_a_rule_with_unmask_pii_restores(two, start):
    gateway = start()
    email, card = tokens_for(two, gateway, EMAIL, CARD)
    arguments = {"do": "x", "x": f"to {email} card {card}", "reply": [card, {"deep": email}]}
    for name in ("a_act", "b_act", "b_write"):
        done = call(gateway, name, arguments)
        no_value_in({"reply": json.dumps(done)})  # also when the server echoes what it got
    assert [params["arguments"] for params in got(two, "a")] == [arguments]
    real, plain = [params["arguments"] for params in got(two, "b")]
    assert plain == arguments
    assert real == {"do": "x", "x": f"to {EMAIL} card {CARD}", "reply": [str(CARD), {"deep": EMAIL}]}
    forwards = two.records("call")[1:]
    assert [r.get("restored") for r in forwards] == [None, {"email": 2, "card": 2}, None]
    no_value_in(files(two))


def test_a_number_goes_back_as_a_number(two, start):
    gateway = start()
    reply = give(two, gateway, content("x", structuredContent={"n": CARD}))
    token = reply["result"]["structuredContent"]["n"]
    call(gateway, "b_act", {"x": token})
    assert got(two, "b")[0]["arguments"] == {"x": CARD}


def test_tokens_that_are_not_of_this_run(two, start):
    gateway = start()
    email = tokens_for(two, gateway, EMAIL)[0]
    others = ["[pii:email:abcdefghijkl]", email.upper(), email[:-1], email.replace("email", "iban"),
              email[1:], f"[{email}", "[pii:email:removed]"]
    call(gateway, "b_act", {"x": others})
    assert got(two, "b")[0]["arguments"]["x"] == [*others[:5], f"[{EMAIL}", others[6]]


def test_a_token_from_another_run(two, start):
    first = start()
    email = tokens_for(two, first, EMAIL)[0]
    first.close()
    second = start()
    assert tokens_for(two, second, EMAIL)[0] != email
    call(second, "b_act", {"x": email})
    assert got(two, "b")[0]["arguments"] == {"x": email}


def test_a_server_text_that_looks_like_a_token(two, start):
    gateway = start()
    fake = "[pii:email:abcdefghijkl]"
    assert give(two, gateway, content(fake))["result"]["content"][0]["text"] == fake
    call(gateway, "b_act", {"x": fake})
    assert got(two, "b")[0]["arguments"] == {"x": fake}


def test_an_echo_is_masked_also_where_no_pattern_sees_it(two, start):
    gateway = start()
    phone = tokens_for(two, gateway, PHONE)[0]
    done = call(gateway, "b_act", {"x": f"id{phone}x", "reply": {phone: f"7{phone}7"}})
    assert got(two, "b")[0]["arguments"]["x"] == f"id{PHONE}x"
    assert PHONE not in json.dumps(done) and phone in done["result"]["content"][0]["text"]
    no_value_in(files(two))


def test_a_value_that_was_not_sent_is_not_looked_for(two, start):
    # Otherwise a server could test a guess of the value behind a token it was given.
    gateway = start()
    phone = tokens_for(two, gateway, PHONE)[0]
    done = give(two, gateway, content(f"id{PHONE}x"), x=phone)
    assert done["result"]["content"][0]["text"] == f"id{PHONE}x"


def rule(rid, action="allow", unmask=False, **tests):
    args = {"x": {"any": True}} | tests
    return {"id": rid, "tool": "b_act", "action": action, "args": args, "unmask_pii": unmask}


@pytest.mark.parametrize(("rules", "outcome"), [
    ([rule("u", unmask=True, x={"equals": EMAIL})], "real"),  # the test is about the real value
    ([rule("p", x={"equals": EMAIL})], "refused"),  # without unmask_pii it is about the token
    ([rule("u", unmask=True, x={"equals": OTHER})], "refused"),
    ([rule("u", unmask=True), rule("p")], "token"),  # every rule that applies must say so
    ([rule("p"), rule("u", unmask=True)], "token"),
    ([rule("u", unmask=True), rule("v", unmask=True)], "real"),
    ([rule("u", unmask=True), rule("d", "deny", x={"equals": EMAIL})], "refused"),  # restoring passes no deny
    ([rule("u", unmask=True, x={"equals": EMAIL}), rule("d", "deny", x={"one_of": [EMAIL]})], "refused"),
    ([rule("p"), rule("d", "deny", x={"equals": EMAIL})], "token"),  # nothing is restored, so it never sees it
    ([rule("u", unmask=True), rule("q", "ask")], "asked"),
])
def test_several_rules(two, start, rules, outcome):
    others = [r for r in two.rules() if r["tool"] != "b_act"]
    gateway = start(others + rules, approval={"max_per_minute": 100})
    token = tokens_for(two, gateway, EMAIL)[0]
    reply = call(gateway, "b_act", {"x": token})["result"]
    no_value_in({"reply": json.dumps(reply), **files(two)})
    sent = [params["arguments"]["x"] for params in got(two, "b")]
    assert sent == {"real": [EMAIL], "token": [token]}.get(outcome, [])
    if outcome == "asked":
        assert reply["resultType"] == "input_required"
    elif outcome == "refused":
        assert reply["isError"]


def test_the_refusal_is_the_same_for_a_right_and_a_wrong_guess(two, start):
    """Without a rule that unmasks, no decision depends on the value behind a token."""
    others = [r for r in two.rules() if r["tool"] != "b_act"]
    gateway = start([*others, rule("p", x={"equals": "nothing"}), rule("d", "deny", x={"equals": EMAIL})])
    one, two_ = tokens_for(two, gateway, EMAIL, OTHER)
    assert call(gateway, "b_act", {"x": one})["result"] == call(gateway, "b_act", {"x": two_})["result"]


def test_the_input_schema_checks_what_is_sent(two, start):
    two.offer("b", inputSchema={"type": "object", "properties": {"x": {"type": "string", "maxLength": 22}}})
    two.approve()
    gateway = start()
    short, long = tokens_for(two, gateway, EMAIL, "a.very.long.test.name@example.org")
    assert len(EMAIL) < 22 < len(short) and not call(gateway, "b_act", {"x": short})["result"].get("isError")
    assert call(gateway, "b_act", {"x": long})["result"]["isError"]
    assert call(gateway, "b_write", {"x": short})["result"]["isError"]  # there the token is what is sent
    assert [p["arguments"]["x"] for p in got(two, "b")] == [EMAIL]


def test_the_flow_rule_still_holds(two, start):
    gateway = start(off=())
    token = tokens_for(two, gateway, EMAIL)[0]
    assert call(gateway, "b_act", {"x": token})["result"]["isError"]
    assert got(two, "b") == []


def test_values_too_large_to_send(two, start):
    gateway = start(max_line_bytes=2048)
    token = tokens_for(two, gateway, "a" * 64 + "@" + "example." * 8 + "org")[0]
    reply = call(gateway, "b_act", {"x": token * 20})["result"]
    assert reply["isError"] and "too large" in reply["content"][0]["text"] and got(two, "b") == []


def test_full_map(two, start):
    gateway = start(max_pii_values=1)
    reply = give(two, gateway, content(EMAIL, OTHER))
    texts = [block["text"] for block in reply["result"]["content"]]
    assert TOKEN.fullmatch(texts[0]) and texts[1] == "[pii:email:removed]"
    call(gateway, "b_act", {"x": texts})
    assert got(two, "b")[0]["arguments"]["x"] == [EMAIL, "[pii:email:removed]"]


def test_too_many_values_to_put_back(two, start):
    gateway = start(max_restored_values=2)
    tokens = tokens_for(two, gateway, EMAIL, OTHER, PHONE)
    reply = call(gateway, "b_act", {"x": tokens})["result"]
    assert reply["isError"] and "more than 2 personal values" in reply["content"][0]["text"]
    assert got(two, "b") == []
    record = [record for record in two.records("call") if record["decision"] == "refuse"][-1]
    assert "more than 2" in record["reason"] and "restored" not in record
    no_value_in({"reply": json.dumps(reply), **files(two)})
    # two values, one of them twice, are not too many; a tool that gets tokens is not limited
    call(gateway, "b_act", {"x": [*tokens[:2], tokens[0]]})
    call(gateway, "a_act", {"x": tokens})
    assert got(two, "b")[0]["arguments"]["x"] == [EMAIL, OTHER, EMAIL]
    assert got(two, "a")[0]["arguments"]["x"] == tokens


def test_too_many_values_are_refused_before_the_user_is_asked(two, start):
    gateway = start(unmask_rules(two, b_act="ask"), max_restored_values=1)
    tokens = tokens_for(two, gateway, EMAIL, OTHER)
    text = call(gateway, "b_act", {"x": tokens})["result"]["content"][0]["text"]
    assert "more than 1 personal values" in text and "terminal" not in text and got(two, "b") == []


# approval

def yes(state):
    return {"requestState": state, "inputResponses": {KEY: {"action": "accept", "content": {"approve": "yes"}}}}


def test_a_real_value_is_never_asked_through_the_client(two, start):
    gateway = start(unmask_rules(two, b_act="ask"))
    token = tokens_for(two, gateway, EMAIL)[0]
    reply = call(gateway, "b_act", {"x": token})["result"]
    text = reply["content"][0]["text"]
    assert reply["isError"] and "only asked in a terminal" in text and EMAIL not in json.dumps(reply)
    shown = in_terminal(gateway)
    assert EMAIL in shown and "PERSONAL" in shown.upper()
    done = call(gateway, "b_act", {"x": token})
    assert got(two, "b")[0]["arguments"] == {"x": EMAIL}
    no_value_in({"reply": json.dumps(done), **files(two)})
    assert call(gateway, "b_act", {"x": token})["result"]["isError"]  # one approval, one call
    assert len(got(two, "b")) == 1


def test_an_approval_is_bound_to_the_value(two, start):
    gateway = start(unmask_rules(two, b_act="ask"))
    one, other = tokens_for(two, gateway, EMAIL, OTHER)
    call(gateway, "b_act", {"x": one})
    in_terminal(gateway)
    assert call(gateway, "b_act", {"x": other})["result"]["isError"]
    assert got(two, "b") == []


def test_the_values_are_part_of_what_is_approved():
    def of(real):
        return Ask("run", "b", "act", "pin", {"name": "b_act", "arguments": {"x": "token"}}, None, "rule", None, real)

    assert of({"x": EMAIL}).key != of({"x": OTHER}).key
    assert of({"x": EMAIL}).key != of(None).key


def harmless(**more):
    """b_act is a harmless tool, says the config."""
    return {"outgoing_tools": [], "write_tools": ["b_write"], "other_tools": ["a_act", "b_act"]} | more


def test_a_restored_value_in_an_untrusted_run_needs_a_yes(two, start):
    """Also for a tool that is in no dangerous list, and with the outgoing rule set to allow."""
    gateway = start(off=(), labels={"a": ["untrusted"], "b": []}, flow=harmless(untrusted_then_outgoing="allow"))
    token = tokens_for(two, gateway, EMAIL)[0]
    assert not call(gateway, "b_act", {"x": "no value"})["result"].get("isError")
    reply = call(gateway, "b_act", {"x": token})["result"]
    assert reply["isError"] and "in a terminal" in reply["content"][0]["text"]
    shown = in_terminal(gateway)
    assert "Personal values put back: email from the answers of a" in shown and EMAIL in shown
    assert "Marked for untrusted data by: answers of a" in shown and "cannot see what you asked" in shown
    assert not call(gateway, "b_act", {"x": token})["result"].get("isError")
    assert got(two, "b")[-1]["arguments"] == {"x": EMAIL}
    no_value_in(files(two))


def test_a_restored_value_in_a_trusted_run_needs_no_yes(two, start):
    gateway = start(off=(), labels={"a": ["private"], "b": []}, flow=harmless())
    token = tokens_for(two, gateway, EMAIL)[0]
    assert not call(gateway, "b_act", {"x": token})["result"].get("isError")
    assert got(two, "b")[0]["arguments"] == {"x": EMAIL}


def test_a_token_that_is_not_restored_is_only_text(two, start):
    gateway = start(two.rules(), off=(), labels={"a": ["untrusted"], "b": []}, flow=harmless())
    token = tokens_for(two, gateway, EMAIL)[0]
    assert not call(gateway, "b_act", {"x": token})["result"].get("isError")
    assert got(two, "b")[0]["arguments"] == {"x": token}


def test_a_question_without_unmask_goes_through_the_client(two, start):
    gateway = start(two.rules(b_act="ask"))
    token = tokens_for(two, gateway, EMAIL)[0]
    asked = call(gateway, "b_act", {"x": token})["result"]
    assert asked["resultType"] == "input_required" and token in json.dumps(asked) and EMAIL not in json.dumps(asked)
    call(gateway, "b_act", {"x": token}, **yes(asked["requestState"]))
    assert got(two, "b")[0]["arguments"] == {"x": token}


# the control switched off

def test_switched_off(two, start):
    gateway = start(off=("flow", "pii"))
    reply = give(two, gateway, content(EMAIL))
    assert reply["result"]["content"][0]["text"] == EMAIL
    call(gateway, "b_write", {"x": "[pii:email:abcdefghijkl]"})
    assert got(two, "b")[0]["arguments"] == {"x": "[pii:email:abcdefghijkl]"}
    assert two.records("start")[-1]["switched_off"] == ["flow", "pii"]
    assert not any("masked" in r or "restored" in r for r in two.records("call", "outcome"))
    assert EMAIL not in (two.folder / AUDIT["log"]).read_text(encoding="utf-8")


# random runs

STEPS = st.lists(st.tuples(st.sampled_from(["a_act", "b_act", "b_write"]), st.sampled_from(VALUES),
                           st.sampled_from(["{}", "<{}>", "x{}x", "[{}]"]), st.booleans()), min_size=1, max_size=6)


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    two = TwoServers(tmp_path_factory.mktemp("masking"))
    gateway = two.gateway(unmask_rules(two), off=NO_FLOW)
    yield two, gateway
    gateway.close()


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(steps=STEPS)
def test_no_value_reaches_a_server_that_is_not_allowed(shared, steps):
    two, gateway = shared
    for server in ("a", "b"):
        (two.folder / f"{server}.got").unlink(missing_ok=True)
    tokens = dict(zip(VALUES, tokens_for(two, gateway, *VALUES), strict=True))
    expected = {"a": [], "b": []}
    for name, value, shape, as_key in steps:
        text = shape.format(tokens[value])
        arguments = {"reply": {text: 1}} if as_key else {"x": [text]}
        reply = call(gateway, name, arguments)
        assert not reply["result"].get("isError")
        real = name == "b_act" and not as_key
        expected[name[0]].append({"x": [shape.format(value)]} if real else arguments)
        no_value_in({"reply": json.dumps(reply)})
    for server, sent in expected.items():
        assert [params["arguments"] for params in got(two, server)] == sent
    no_value_in(files(two))
