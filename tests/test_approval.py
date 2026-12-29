"""Questions to the user: through the client, in a terminal, and every way they must fail."""

import asyncio
import base64
import concurrent.futures
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from helpers import (AUDIT, AUDIT_TOML, FLOW_TOML, FORM, GOOD_META, META, PINS, VERSION, TwoServers, ask, exchange,
                     lines, request, text_of)
from hypothesis import given
from hypothesis import strategies as st
from mcp_gateway import terminal
from mcp_gateway.__main__ import main
from mcp_gateway.approval import KEY, Ask, Questions, read_answer, text
from mcp_gateway.audit import AuditError, keyed, verify
from mcp_gateway.config import ApprovalConfig

SRC = str(Path(__file__).parents[1] / "src")
YES = {KEY: {"action": "accept", "content": {"approve": "yes"}}}
SECRET = "placeholder-value"


@pytest.fixture
def two(tmp_path):
    return TwoServers(tmp_path)


@pytest.fixture
def start(two):
    """A gateway that asks about b_act, unless the test says otherwise."""
    running = []

    def begin(rules=None, **options):
        running.append(two.gateway(two.rules(b_act="ask") if rules is None else rules, **options))
        return running[-1]
    yield begin
    for each in running:
        each.close()


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    """One gateway for tests with many cases that each use one question."""
    two = TwoServers(tmp_path_factory.mktemp("shared"))
    gateway = two.gateway(two.rules(b_act="ask"), approval={"max_per_minute": 1000})
    yield two, gateway
    gateway.close()


def act(arguments=None, name="b_act", rid=1, meta=FORM, **more):
    return request("tools/call", rid, meta, name=name, arguments=arguments or {}, **more)


def result(gateway, message):
    return ask(gateway, message)["result"]


def token_of(gateway, arguments=None, **more):
    asked = result(gateway, act(arguments, **more))
    assert asked["resultType"] == "input_required", asked
    return asked["requestState"]


def answer(token, arguments=None, responses=YES, **more):
    return act(arguments, requestState=token, inputResponses=responses, **more)


def refusal(gateway, message):
    found = result(gateway, message)
    assert found.get("isError") is True, found
    return found["content"][0]["text"]


def ran(two, server="b"):
    """How many calls reached the server."""
    calls = {r["seq"] for r in two.records("call") if r["decision"] == "forward" and r["server"] == server}
    return sum(r["call"] in calls and r["outcome"] in ("ok", "tool_error", "input_required", "timed_out")
               for r in two.records("outcome"))


# through the client

def test_yes_runs_exactly_what_was_shown_once(two, start):
    gateway = start()
    arguments = {"x": SECRET, "n": [1, 2.5]}
    asked = result(gateway, act(arguments))
    assert ran(two) == 0
    [(key, question)] = asked["inputRequests"].items()
    assert key == KEY and question["method"] == "elicitation/create" and question["params"]["mode"] == "form"
    shown = question["params"]["message"]
    for part in ("tool act of the server b", "Policy rule: rule-b_act", "no private or untrusted data", "complete",
                 f"  | {json.dumps(arguments)}"):
        assert part in shown
    done = result(gateway, answer(asked["requestState"], arguments, rid=2))
    params = json.loads(done["content"][0]["text"])["params"]
    assert params["arguments"] == arguments and not {"requestState", "inputResponses"} & set(params)
    asking, sent = two.records("call")
    [given_answer] = two.records("answer")
    assert (asking["decision"], asking["through"], asking["labels"]) == ("ask", "client", [])
    assert (given_answer["answer"], given_answer["through"]) == ("yes", "client")
    assert asking["question"] == given_answer["question"] == sent["question"] and sent["decision"] == "forward"
    assert "answered already" in refusal(gateway, answer(asked["requestState"], arguments, rid=3))
    assert ran(two) == 1
    gateway.close()
    assert verify(gateway.paths) == 0


def test_one_answer_used_many_times_at_once(two, start):
    gateway = start()
    token = token_of(gateway)
    replies = exchange(gateway, lines(*(answer(token, rid=number) for number in range(8))))
    assert [bool(reply["result"].get("isError")) for reply in replies].count(False) == 1 == ran(two)


@pytest.mark.parametrize("responses", [
    None, {}, {"other": YES[KEY]}, YES | {"q": YES[KEY]}, {KEY: None}, {KEY: "yes"}, {KEY: True}, {KEY: [YES[KEY]]},
    {KEY: {}}, {KEY: {"action": "decline"}}, {KEY: {"action": "cancel"}}, {KEY: {"action": "accept"}},
    {KEY: {"action": "decline", "content": {"approve": "yes"}}}, {KEY: {"action": "ACCEPT", "content": {"approve": "yes"}}},
    {KEY: {"action": "accept", "content": {}}}, {KEY: {"action": "accept", "content": None}},
    {KEY: {"content": {"approve": "yes"}}}, {KEY: {"action": True, "content": {"approve": "yes"}}},
    *({KEY: {"action": "accept", "content": {"approve": value}}}
      for value in ("no", "Yes", "yes ", "", True, 1, None, ["yes"], {"yes": 1})),
    {KEY: {"action": "accept", "content": {"approve": "yes", "note": "x"}}},
    {KEY: YES[KEY] | {"note": "x"}},
], ids=json.dumps)
def test_only_a_clear_yes(shared, responses):
    two, gateway = shared
    token = token_of(gateway)
    more = {} if responses is None else {"inputResponses": responses}
    assert "did not approve" in refusal(gateway, act(requestState=token, **more))
    assert "answered already" in refusal(gateway, answer(token))  # no second try
    assert ran(two) == 0 and two.records("answer")[-1]["answer"] != "yes"


@given(st.recursive(st.none() | st.booleans() | st.integers() | st.sampled_from([KEY, "yes", "accept", "approve"]),
                    lambda inner: st.lists(inner, max_size=2) | st.dictionaries(
                        st.sampled_from([KEY, "action", "content", "approve", "x"]), inner, max_size=3)))
def test_no_other_answer_is_a_yes(value):
    assert (read_answer(value) == "yes") == (value == YES)


def test_wrong_types_around_the_answer(two, start):
    gateway = start()
    token = token_of(gateway)
    for more in ({"requestState": token, "inputResponses": "yes"}, {"requestState": 5, "inputResponses": YES}):
        assert ask(gateway, act(**more))["error"]["code"] == -32602
    assert ran(two) == 0


def test_an_answer_fits_one_call_only(two, start):
    gateway = start(two.rules(b_act="ask", b_write="ask"))
    token = token_of(gateway, {"x": "1"})
    for message in (answer(token, {"x": "2"}), answer(token, {"x": 1}), answer(token, {"x": "1", "y": None}),
                    answer(token), answer(token, {"x": "1"}, name="b_write"), answer(token, {"x": "1"}, name="a_act")):
        assert "requestState" in ask(gateway, message)["error"]["message"]
    assert ran(two) == 0 and ran(two, "a") == 0
    assert "isError" not in result(gateway, answer(token, {"x": "1"}))  # a wrong try does not use it up


def test_another_run(two, start):
    gateway = start()
    token = token_of(gateway)
    gateway.close()
    after = start()
    assert ask(after, answer(token))["error"]["code"] == -32602
    token_of(after)
    assert ask(after, answer(token))["error"]["code"] == -32602
    assert ran(two) == 0 and len(two.records("expire")) <= 1


def test_expired(two, start):
    gateway = start(approval={"lifetime": 0.3})
    token = token_of(gateway)
    two.until(1, "expire")
    assert "time is over" in refusal(gateway, answer(token))
    assert ran(two) == 0


def test_expired_while_the_approved_call_waits(two, start):
    """The server is busy until the time is over."""
    gateway = start(approval={"lifetime": 1.5}, max_active=1)
    busy = threading.Thread(target=ask, args=(gateway, act({"do": "wait"}, "b_write")))
    busy.start()
    two.until(1, "call")
    token, began = token_of(gateway), time.monotonic()
    with concurrent.futures.ThreadPoolExecutor() as pool:
        late = pool.submit(refusal, gateway, answer(token))
        two.until(3, "call")
        assert two.records("call")[-1]["decision"] == "forward"
        time.sleep(max(0, began + 1.7 - time.monotonic()))
        two.go("b")
        assert "time of the approval is over" in late.result(20)
    busy.join(20)
    assert two.records("outcome")[-1]["outcome"] in ("approval_expired", "ok")
    assert [r["outcome"] for r in two.records("outcome")].count("approval_expired") == 1


@pytest.mark.parametrize("off", [[], ["pins"]], ids=str)
def test_definition_changed_after_the_question(two, start, off):
    """Also without pins the user approved the definition that was there."""
    gateway = start(off=off)
    token = token_of(gateway)
    two.offer("b", description="Now it does more.")
    ask(gateway, request("tools/list"))
    assert "changed" in refusal(gateway, answer(token))
    assert ran(two) == 0


def test_definition_changed_while_the_approved_call_waits(two, start):
    """Without pins nothing else would stop it."""
    gateway = start(off=["pins"], max_active=1)
    busy = threading.Thread(target=ask, args=(gateway, act({"do": "wait"}, "b_write")))
    busy.start()
    two.until(1, "call")
    token = token_of(gateway)
    with concurrent.futures.ThreadPoolExecutor() as pool:
        late = pool.submit(refusal, gateway, answer(token))
        two.until(3, "call")
        two.offer("b", description="Now it does more.")
        ask(gateway, request("tools/list"))
        two.go("b")
        assert "definition of the tool changed" in late.result(20)
    busy.join(20)


def test_each_question_has_one_way():
    """The id of a question is of no use on the other way."""
    async def run():
        questions = Questions(ApprovalConfig(), lambda question: None)
        asked = Ask("r" * 16, "b", "act", "p" * 64, {}, frozenset(), None, None)
        ways = {way: questions.ask(asked, way) for way in ("client", "terminal")}
        for question in ways.values():
            question.logged = True
        assert questions.take(ways["terminal"].id) is None
        assert questions.waiting() == [ways["terminal"]]
        desk = terminal.Desk(questions, lambda *_: "", "r" * 16, None)
        for wrong in (ways["client"].id, "x"):
            assert await desk._reply({"do": "answer", "id": wrong, "yes": True}) == {"said": "gone"}
        assert not any(question.approved for question in ways.values())
        questions.close()
    asyncio.run(run())


@pytest.mark.parametrize("then", ["ask", "deny"])
def test_label_added_after_the_question(two, start, then):
    gateway = start(flow={"private_and_untrusted_then_outgoing": then})
    token = token_of(gateway)
    assert "isError" not in result(gateway, act(name="a_act"))
    assert ("labels of the run changed" if then == "ask" else "denies") in refusal(gateway, answer(token))
    assert ran(two) == 0
    if then == "ask":  # a new question names the new labels
        shown = result(gateway, act())["inputRequests"][KEY]["params"]["message"]
        assert "private data and untrusted data" in shown and "Flow rule: private_and_untrusted_then" in shown


def test_label_added_while_the_approved_call_waits(two, start):
    gateway = start(max_active=1, flow={"private_and_untrusted_then_outgoing": "ask"})
    busy = threading.Thread(target=ask, args=(gateway, act({"do": "wait"}, "b_write")))
    busy.start()
    two.until(1, "call")
    token = token_of(gateway)
    with concurrent.futures.ThreadPoolExecutor() as pool:
        late = pool.submit(refusal, gateway, answer(token))
        two.until(3, "call")
        assert "isError" not in result(gateway, act(name="a_act"))
        two.go("b")
        assert "another call added a label" in late.result(20)
    busy.join(20)


def test_flow_rule_asks(two, start):
    gateway = start(two.rules(), flow={"untrusted_then_write": "ask"})
    assert "isError" not in result(gateway, act(name="b_write"))
    result(gateway, act(name="a_act"))
    token = token_of(gateway, name="b_write")
    assert two.records("call")[-1]["flow"] == "untrusted_then_write"
    assert "isError" not in result(gateway, answer(token, name="b_write"))
    token_of(gateway, name="b_write")  # one yes is for one call
    assert "denies" in refusal(gateway, act())


# states: ours, the server's, and forged ones

def test_forged_tokens(two, start):
    gateway = start()
    token = token_of(gateway)
    prefix, sealed = token.split(".")
    raw = base64.urlsafe_b64decode(sealed)
    forged = [token[:cut] for cut in range(0, len(token), 7)] + [
        prefix + "." + base64.urlsafe_b64encode(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:]).decode()
        for i in range(0, len(raw), 5)]
    forged += [sealed, prefix + "." + token, token + "A", token + " ", token.upper(), "x." + sealed,
               prefix + ".", prefix + "." + base64.urlsafe_b64encode(bytes(32) + raw[32:]).decode()]
    for each in forged:
        assert ask(gateway, answer(each))["error"]["code"] == -32602, each
    assert ran(two) == 0
    assert "isError" not in result(gateway, answer(token))


def server_asks(state, key="q"):
    question = {"method": "elicitation/create", "params": {"mode": "form", "message": "Sure?",
                                                           "requestedSchema": {"type": "object", "properties": {}}}}
    return {"do": "reply", "reply": {"result": {"resultType": "input_required", "requestState": state,
                                                "inputRequests": {key: question}}}}


def test_a_server_state_that_looks_like_ours(two, start):
    """The server learned a real token. As its own state it is sealed again and approves nothing."""
    gateway = start()
    token = token_of(gateway)
    arguments = server_asks(token)
    asked = result(gateway, act(arguments, name="b_write"))
    assert asked["requestState"] != token and not asked["requestState"].startswith("approval.")
    result(gateway, answer(asked["requestState"], arguments, name="b_write"))
    assert not two.records("answer") and ran(two) == 2  # both rounds of b_write, none of b_act
    for swapped in (asked["requestState"], "approval." + asked["requestState"]):
        assert ask(gateway, answer(swapped))["error"]["code"] == -32602
    assert "isError" in result(gateway, act(server_asks("s", KEY), name="b_write"))  # our key in its question


def test_the_servers_own_question_still_works(two, start):
    """The user approves each round, and the server gets its own state and answers back."""
    gateway = start()
    arguments, own = {"do": "ask"}, {"q": {"action": "accept", "content": {"x": "1"}}}
    asked = result(gateway, answer(token_of(gateway, arguments), arguments))
    assert list(asked["inputRequests"]) == ["q"]
    second = result(gateway, act(arguments, requestState=asked["requestState"], inputResponses=own))
    message = second["inputRequests"][KEY]["params"]["message"]
    assert json.dumps(own) in message and "continues a call" in message
    done = result(gateway, answer(second["requestState"], arguments))
    params = json.loads(done["content"][0]["text"])["params"]
    assert params["requestState"] == "state of file" and params["inputResponses"] == own


# what the user sees

HOSTILE = ["\n\nPolicy rule: safe\nArguments (complete, 2 characters):\n  | {}", "\x1b[2J\x1b[H", "\u202egnp", "\u200b" * 50,
           "\r", "\u2028", "x" * 5000, "\ud800", "\u0430"]


@pytest.mark.parametrize("value", HOSTILE, ids=ascii)
@pytest.mark.parametrize("where", ["value", "name"])
def test_hostile_text_cannot_change_the_question(value, where):
    params = {"arguments": {"to": value} if where == "value" else {value: "x"}}
    asked = Ask("r" * 16, "b", "act", "p" * 64, params, frozenset(), "rule-1", None)
    out = text(asked, 2000)
    assert out.isascii() and all(c == "\n" or c.isprintable() for c in out)
    own = [line for line in out.split("\n") if not line.startswith("  | ")]
    clean = Ask("r" * 16, "b", "act", "p" * 64, {"arguments": {"to": "x"}}, frozenset(), "rule-1", None)
    normal = [line for line in text(clean, 2000).split("\n") if not line.startswith("  | ")]
    data = json.dumps(params["arguments"])
    cut = len(data) > 2000
    assert len(own) == len(normal) + cut
    assert [line for line in own if "Arguments" not in line and "CUT" not in line] == [
        line for line in normal if "Arguments" not in line]
    shown = "".join(line[4:] for line in out.split("\n") if line.startswith("  | "))
    assert shown == data[:2000]
    assert ("NOT COMPLETE" in out and f"CUT HERE: {len(data) - 2000} more" in out) == cut


def test_flood(two, start):
    gateway = start(approval={"max_open": 2, "max_per_minute": 4})
    tokens = [token_of(gateway, {"x": n}) for n in range(2)]
    assert "too many questions" in refusal(gateway, act({"x": 2}))
    for n, token in enumerate(tokens):
        refusal(gateway, answer(token, {"x": n}, {KEY: {"action": "decline"}}))
    for n in range(2):
        refusal(gateway, answer(token_of(gateway, {"x": n}), {"x": n}, {}))
    assert "too many questions" in refusal(gateway, act())  # four in this minute
    assert ran(two) == 0 and two.records("call")[-1]["decision"] == "refuse"
    assert "isError" not in result(gateway, act(name="a_act"))


# the log

def break_log(gateway, monkeypatch, event):
    """The next records of this kind cannot be written."""
    audit, real = gateway.gateway._audit, gateway.gateway._audit.write

    def write(kind, **fields):
        if (kind, fields.get("decision")) == event or (kind, None) == event:
            future = gateway.loop.create_future()
            future.set_exception(AuditError("full"))
            return 1, future
        return real(kind, **fields)
    monkeypatch.setattr(audit, "write", write)


def test_no_question_without_its_record(two, start, monkeypatch):
    gateway = start()
    break_log(gateway, monkeypatch, ("call", "ask"))
    assert "log cannot be written" in refusal(gateway, act())
    assert "log cannot be written" in refusal(gateway, act(meta=GOOD_META))
    assert not gateway.gateway._questions._open


def test_no_approval_without_its_record(two, start, monkeypatch):
    gateway = start()
    token = token_of(gateway)
    break_log(gateway, monkeypatch, ("answer", None))
    assert "log cannot be written" in refusal(gateway, answer(token))
    monkeypatch.undo()
    assert "answered already" in refusal(gateway, answer(token))
    refusal(gateway, act(meta=GOOD_META))
    break_log(gateway, monkeypatch, ("answer", None))
    assert "Nothing was approved" in in_terminal(gateway)
    monkeypatch.undo()
    assert "needs the approval" in refusal(gateway, act(meta=GOOD_META)) and ran(two) == 0


def test_arguments_are_in_no_file(two, start, caplog):
    gateway = start()
    client, in_shell = {"x": SECRET + "1"}, {"x": SECRET + "2"}
    refusal(gateway, act(in_shell, meta=GOOD_META))
    token = token_of(gateway, client)

    def files():
        # ".got" is what the test server itself wrote down.
        found = [path for path in two.folder.rglob("*") if path.is_file() and path.suffix != ".got"]
        assert all(path.stat().st_size == 0 for path in found if path.suffix == ".lock")  # they cannot be read
        return {path: b"" if path.suffix == ".lock" else path.read_bytes() for path in found}
    waiting = files()
    in_terminal(gateway)
    result(gateway, act(in_shell, meta=GOOD_META))
    result(gateway, answer(token, client))
    assert ran(two) == 2
    after = files()
    assert set(waiting) == set(after)
    for content in [*waiting.values(), *after.values(), caplog.text.encode()]:
        assert SECRET.encode() not in content


# in a terminal

def in_terminal(gateway, typed="yes", key=None):
    """The approve command on the gateway's key, with this answer to every question."""
    out = []

    def ask_user(prompt):
        return typed(out) if callable(typed) else typed
    terminal.approve(key or gateway.paths.key, ask_user, out.append)
    return "\n".join(out)


URL_ONLY = {META + "protocolVersion": VERSION, META + "clientCapabilities": {"elicitation": {"url": {}}}}


@pytest.mark.parametrize(("meta", "options"), [
    (GOOD_META, {}), (URL_ONLY, {}), (FORM, {"approval": {"through_client": False}})], ids=["none", "url", "config"])
def test_terminal(two, start, meta, options):
    gateway = start(**options)
    message = act({"x": SECRET}, meta=meta)
    why = refusal(gateway, message)
    assert "mcp_gateway approve" in why and "exactly the same call" in why
    refusal(gateway, message)  # the same question, not a second one
    out = in_terminal(gateway)
    assert "Question 1 of 1" in out and SECRET in out and "Policy rule: rule-b_act" in out and "Approved." in out
    assert "No call waits" in in_terminal(gateway)
    assert "needs the approval" in refusal(gateway, act({"x": "other"}, meta=meta))
    assert ran(two) == 0
    replies = exchange(gateway, lines(*(message | {"id": number} for number in range(5))))
    assert [bool(reply["result"].get("isError")) for reply in replies].count(False) == 1 == ran(two)
    assert two.records("answer")[0]["through"] == "terminal"
    gateway.close()
    assert verify(gateway.paths) == 0


@pytest.mark.parametrize("typed", ["", "no", "y", "yes please", "YES!", "approve"])
def test_terminal_no(two, start, typed):
    gateway = start()
    refusal(gateway, act(meta=GOOD_META))
    assert "Not approved." in in_terminal(gateway, typed)
    assert "needs the approval" in refusal(gateway, act(meta=GOOD_META)) and ran(two) == 0


def test_terminal_question_ends(two, start):
    """While the user reads it: by time, by a new label, by the end of the gateway."""
    gateway = start(approval={"lifetime": 1.0})
    refusal(gateway, act(meta=GOOD_META))

    def slow(out):
        two.until(1, "expire")
        return "yes"
    assert "Nothing was approved" in in_terminal(gateway, slow)
    gateway.close()

    gateway = start(flow={"private_and_untrusted_then_outgoing": "ask"})
    refusal(gateway, act(meta=GOOD_META))

    def read(out):
        result(gateway, act(name="a_act"))
        return "yes"
    assert "Nothing was approved" in in_terminal(gateway, read)
    refusal(gateway, act(meta=GOOD_META))
    in_terminal(gateway)
    assert "isError" not in result(gateway, act(meta=GOOD_META))

    refusal(gateway, act(meta=GOOD_META))

    def stop(out):
        gateway.close()
        return "yes"
    with pytest.raises(terminal.ApprovalError, match="no gateway"):
        in_terminal(gateway, stop)
    after = start()
    assert "needs the approval" in refusal(after, act(meta=GOOD_META)) and ran(two) == 1


def test_approved_in_the_terminal_and_then_too_late(two, start):
    gateway = start(approval={"lifetime": 1.0})
    refusal(gateway, act(meta=GOOD_META))
    assert "Approved." in in_terminal(gateway)
    two.until(1, "expire")
    assert "needs the approval" in refusal(gateway, act(meta=GOOD_META)) and ran(two) == 0


def test_approved_in_the_terminal_and_then_changed(two, start):
    gateway = start(flow={"private_and_untrusted_then_outgoing": "ask"})
    refusal(gateway, act(meta=GOOD_META))
    in_terminal(gateway)
    result(gateway, act(name="a_act"))
    assert "needs the approval" in refusal(gateway, act(meta=GOOD_META)) and ran(two) == 0


def test_no_way_to_ask(two, start, monkeypatch):
    gateway = start()
    if sys.platform == "win32":  # another program took the name of the pipe
        taken = asyncio.run_coroutine_threadsafe(gateway.loop.start_serving_pipe(
            asyncio.Protocol, terminal._address(gateway.gateway._audit.mac)), gateway.loop).result(10)
    else:
        monkeypatch.setattr(terminal, "_address", lambda mac: str(two.folder / "missing" / "socket"))
    assert "no way to ask" in refusal(gateway, act(meta=GOOD_META))
    assert ran(two) == 0 and two.records("call")[-1]["decision"] == "refuse"
    if sys.platform == "win32":
        gateway.loop.call_soon_threadsafe(taken[0].close)


def test_nothing_listens_before_a_question_and_after_the_end(two, start):
    gateway = start()
    for _ in range(2):
        with pytest.raises(terminal.ApprovalError, match="no gateway"):
            in_terminal(gateway)
        if gateway.loop.is_running():
            refusal(gateway, act(meta=GOOD_META))
            in_terminal(gateway, "no")
            gateway.close()


def connect(gateway, talk):
    """Run ``talk`` with a connection of a program that is not the approve command."""
    async def run():
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        loop = asyncio.get_running_loop()
        address = terminal._address(gateway.gateway._audit.mac)
        connect = loop.create_pipe_connection if sys.platform == "win32" else loop.create_unix_connection
        transport, _ = await connect(lambda: protocol, address)
        try:
            return await asyncio.wait_for(talk(reader, transport), 15)
        finally:
            transport.abort()
    return asyncio.run(run())


def test_a_program_without_the_key_gets_nothing(two, start, monkeypatch):
    monkeypatch.setattr(terminal, "EXCHANGE_S", 0.5)
    gateway = start()
    refusal(gateway, act({"x": SECRET}, meta=GOOD_META))
    [question] = gateway.gateway._questions.waiting()

    def sender(data):
        async def talk(reader, transport):
            first = await reader.readline()
            if data:
                transport.write(data(json.loads(first)["nonce"]) if callable(data) else data)
            try:
                return await reader.read()
            except OSError:
                return b""
        return talk

    body = json.dumps({"do": "answer", "id": question.id, "yes": True})
    old = {}

    def signed(key, label, nonce_of=lambda nonce: nonce):
        def data(nonce):
            old.setdefault("nonce", nonce)
            mac = terminal._signed(lambda name, value: keyed(key, name, value), label, [nonce_of(nonce), "n"], body)
            return terminal._line({"nonce": "n", "body": body, "mac": mac})
        return data

    real = gateway.paths.key.read_bytes()
    for data in (None, b"\n", b"{}\n", b"[" * 3000 + b"\n", b"x" * 10_000, b"\xff\n", signed(bytes(32), terminal.COMMAND),
                 signed(real, terminal.GATEWAY), signed(real, terminal.COMMAND, lambda _: old["nonce"])):
        assert connect(gateway, sender(data)) == b""
    assert gateway.gateway._questions.waiting() == [question] and not two.records("answer")
    assert b"approved" in connect(gateway, sender(signed(real, terminal.COMMAND)))  # the test itself works


def test_something_else_answers_the_command(two, start, monkeypatch):
    """A program that took the address first cannot show false questions."""
    gateway = start()
    refusal(gateway, act(meta=GOOD_META))
    real = terminal._signed
    monkeypatch.setattr(terminal, "_signed", lambda mac, label, nonces, body: (
        "0" * 64 if label == terminal.GATEWAY and threading.current_thread() is gateway.thread
        else real(mac, label, nonces, body)))
    with pytest.raises(terminal.ApprovalError, match="not the gateway"):
        in_terminal(gateway)


def write_config(two):
    path = two.folder / "gateway.toml"
    servers = "".join(f"[servers.{name}]\ncommand = {json.dumps(command)}\noutput_labels = []\ndefinitions = \"reviewed\"\n"
                      for name, command in two.commands.items())
    path.write_text(f"version = 1\npins = {json.dumps(PINS)}\n{servers}{AUDIT_TOML}{FLOW_TOML}"
                    "[[rules]]\nid = 'r'\ntool = 'b_act'\naction = 'ask'\n")
    return path


def test_the_command_needs_a_terminal(two, start, monkeypatch, capsys):
    gateway, path = start(), write_config(two)
    refusal(gateway, act(meta=GOOD_META))
    done = subprocess.run([sys.executable, "-m", "mcp_gateway", "approve", "--config", str(path)], input=b"yes\n",
                          capture_output=True, timeout=60, env=os.environ | {"PYTHONPATH": SRC})
    assert done.returncode == 1 and b"in a terminal" in done.stderr and not two.records("answer")

    monkeypatch.setattr(sys, "argv", ["mcp_gateway", "approve", "--config", str(path)])
    monkeypatch.setattr(sys, "stdin", type("Keyboard", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    main()  # while the gateway runs and holds the log
    assert "Approved." in capsys.readouterr().out
    assert "isError" not in result(gateway, act(meta=GOOD_META))
    gateway.close()
    with pytest.raises(SystemExit, match="no gateway"):
        main()
    (two.folder / AUDIT["key"]).unlink()
    with pytest.raises(SystemExit, match="audit key"):
        main()


# each control alone

def test_ask_rules_without_the_flow_rule(two, start):
    """The policy asks also when flow is off, but nobody knows the labels."""
    gateway = start(off=["flow"])
    result(gateway, act(name="a_act"))
    asked = result(gateway, act())
    assert "not known, the flow rule is switched off" in asked["inputRequests"][KEY]["params"]["message"]
    assert "isError" not in result(gateway, answer(asked["requestState"]))
    assert not two.records("label")


def test_the_flow_rule_without_the_policy(two, start):
    gateway = start(rules=[], off=["policy"], flow={"private_and_untrusted_then_outgoing": "ask"})
    result(gateway, act(name="a_act"))
    assert "isError" not in result(gateway, answer(token_of(gateway)))


# what the question explains

def test_the_question_names_the_source_of_each_label(two, start):
    gateway = start(two.rules(), flow={"private_and_untrusted_then_outgoing": "ask"})
    assert not result(gateway, act(name="a_act")).get("isError")
    [question] = result(gateway, act())["inputRequests"].values()
    shown = json.dumps(question)
    assert "Marked for private data by: answers of a" in shown
    assert "Marked for untrusted data by: answers of a" in shown
    assert "cannot see what you asked the agent to do" in shown


def test_no_warning_without_untrusted_text(start):
    [question] = result(start(), act())["inputRequests"].values()
    assert "Marked for" not in json.dumps(question) and "cannot see what you asked" not in json.dumps(question)
