"""What only the gateway does: several servers, own ids, _meta, input_required, bad servers."""

import asyncio
import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from helpers import OPEN_TOML, GOOD_META, GatewayTarget, call, cancel, exchange, lines, request
from hypothesis import given, settings
from hypothesis import strategies as st
from mcp_gateway.config import ConfigError, load_config
from mcp_gateway.state import StateSigner

from mcp_server.jsonrpc import Request, RpcError
from mcp_server.protocol import META

HERE = Path(__file__).parent
ODD = [sys.executable, str(HERE / "odd_server.py")]


@contextmanager
def gateway(limits=None, **modes):
    target = GatewayTarget({name.replace("_", "-"): [*ODD, mode] for name, mode in modes.items()},
                           **(limits or {}))
    try:
        yield target
    finally:
        target.close()


def handle(target, method, meta=GOOD_META, **params):
    return target.gateway.handle(Request(1, method, {**params, "_meta": meta}))


def act(target, server="a", *, params=None, meta=GOOD_META, **arguments):
    return target.run(handle(target, "tools/call", meta, name=f"{server}_act", arguments=arguments,
                             **(params or {})))


def names(target):
    return [tool["name"] for tool in target.run(handle(target, "tools/list"))["tools"]]


def value(result):
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


def failure(result):
    assert result["isError"] is True
    return result["content"][0]["text"]


@pytest.fixture(scope="module")
def pair():
    with gateway(a="", b="") as target:
        yield target


# two servers

def test_tools_of_both_servers_in_config_order(pair):
    result = pair.run(handle(pair, "tools/list"))
    assert [tool["name"] for tool in result["tools"]] == ["a_act", "b_act"]
    assert result["ttlMs"] == 60000 and result["cacheScope"] == "private"


def test_calls_reach_the_right_server(pair):
    pids = {}
    for server in "ab":
        env_pid = value(act(pair, server, do="spawn"))
        pids[server] = env_pid[0]
    assert pids["a"] != pids["b"]


@pytest.mark.parametrize("name", ["act", "c_act", "a_none", "a_", "_act", "a.act", "A_act", "a_a_act"])
def test_unknown_names(pair, name):
    with pytest.raises(RpcError) as error:
        pair.run(handle(pair, "tools/call", name=name))
    assert (error.value.code, error.value.message) == (-32602, f"Unknown tool: {name}")


def test_discover_offers_tools_only(pair):
    assert pair.run(handle(pair, "server/discover"))["capabilities"] == {"tools": {}}


@pytest.mark.parametrize("bad", ["exit", "silent", "flood", "old", "bad-list"])
def test_one_bad_server_does_not_stop_the_other(bad):
    with gateway({"start_timeout": 4}, bad=bad, good="") as target:
        started = time.monotonic()
        assert value(act(target, "good"))["params"]["name"] == "act"
        result = target.run(handle(target, "tools/list"))
        assert [tool["name"] for tool in result["tools"]] == ["good_act"] and result["ttlMs"] == 0
        assert failure(act(target, "bad")).startswith("Gateway: ")
        assert time.monotonic() - started < 12


# listing

def test_pages_are_joined():
    with gateway(a="pages") as target:
        assert names(target) == ["a_tool-None", "a_tool-", "a_tool-b"]


def test_endless_pages_end():
    with gateway(a="endless") as target:
        assert names(target) == []


def test_unusable_tools_are_hidden_and_not_callable():
    with gateway(a="names") as target:
        result = target.run(handle(target, "tools/list"))
        assert [tool["name"] for tool in result["tools"]] == ["a_good", "a_a.b", "a_c_d"]
        assert "secret" not in json.dumps(result)
        with pytest.raises(RpcError):
            target.run(handle(target, "tools/call", name="a_twice"))


def test_tool_limits():
    with gateway({"max_tools": 7}, a="many") as target:
        assert len(names(target)) == 7
    with gateway({"max_definition_bytes": 1024}, a="many") as target:
        assert 0 < len(names(target)) < 30


def test_server_without_tools():
    with gateway(a="no-tools", b="") as target:
        assert names(target) == ["b_act"]


# ids and _meta

def test_ids_are_our_own_and_clients_ids_come_back(pair):
    ids = ["text", 7, 0, -3, "7"]
    replies = exchange(pair, lines(*(call("a_act", {"n": i}, rid) for i, rid in enumerate(ids))))
    assert sorted(map(repr, (r["id"] for r in replies))) == sorted(map(repr, ids))
    upstream = set()
    for reply in replies:
        got = value(reply["result"])
        assert ids[got["params"]["arguments"]["n"]] == reply["id"]
        upstream.add(got["id"])
    assert len(upstream) == len(ids) and all(type(i) is int for i in upstream)


def test_only_needed_meta_is_forwarded(pair):
    meta = GOOD_META | {
        "vendor/path": "C:/private", "progressToken": 5, "traceparent": "00-a-b-01",
        META + "clientInfo": {"name": "secret-client", "version": "1"},
        META + "clientCapabilities": {"roots": {"x": 1}, "elicitation": {"form": {"v": 1}, "odd": {}},
                                      "experimental": {"private": {}}, "extensions": {"private": {}}}}
    got = value(act(pair, meta=meta, params={"extra": "private"}))["params"]
    assert set(got) == {"name", "arguments", "_meta"}
    assert set(got["_meta"]) == {META + key for key in
                                 ("protocolVersion", "clientInfo", "clientCapabilities")}
    assert got["_meta"][META + "clientInfo"]["name"] == "mcp-gateway"
    assert got["_meta"][META + "clientCapabilities"] == {"roots": {}, "elicitation": {"form": {}}}


def test_meta_of_a_server_is_not_passed_on(pair):
    result = act(pair, do="reply", reply={"result": {"content": [], "_meta": {"vendor": 1}, "x": 2}})
    assert result["x"] == 2 and set(result["_meta"]) == {META + "serverInfo"}
    assert result["_meta"][META + "serverInfo"]["name"] == "mcp-gateway"


# cancellation and limits on calls

def test_cancellation_reaches_the_right_request():
    with gateway(a="", b="") as target:
        names(target)

        async def cancel_one():
            task = asyncio.create_task(handle(target, "tools/call", name="a_act",
                                              arguments={"do": "hang"}))
            await asyncio.sleep(0.3)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        target.run(cancel_one())
        seen = value(act(target, "a", do="seen"))
        hanging = [rid for method, rid in seen if method == "tools/call"][0]
        assert ["notifications/cancelled", hanging] in seen
        assert "notifications/cancelled" not in dict(value(act(target, "b", do="seen")))


def test_cancelled_request_gets_no_reply(pair):
    names(pair)
    data = lines(call("a_act", {"do": "hang"}, 1), cancel(1), cancel("unknown"), call("a_act", {}, 2))
    assert [reply["id"] for reply in exchange(pair, data)] == [2]


def test_time_out_cancels_and_the_server_lives_on():
    with gateway({"call_timeout": 0.6}, a="") as target:
        names(target)
        assert "no answer in time" in failure(act(target, do="hang"))
        assert "notifications/cancelled" in dict(value(act(target, do="seen")))


def test_too_many_calls_fail_at_once_and_free_slots_again():
    with gateway({"max_active": 1, "max_queued": 1, "call_timeout": 1.0}, a="", b="") as target:
        names(target)

        async def many():
            return await asyncio.gather(*(handle(target, "tools/call", name="a_act",
                                                 arguments={"do": "hang"}) for _ in range(4)),
                                        handle(target, "tools/call", name="b_act"))
        *hung, other = target.run(many())
        assert value(other)
        assert sorted("too many calls" in failure(r) for r in hung) == [False, False, True, True]
        assert value(act(target))


def test_too_many_requests():
    with gateway({"max_requests": 2}, a="") as target:
        names(target)
        data = lines(*(call("a_act", {"do": "hang"}, i) for i in range(3)))
        [reply] = exchange(target, data, grace=0.3)
        assert reply["id"] == 2 and reply["error"]["message"] == "Too many requests in progress"


# servers that go wrong during a call

@pytest.mark.parametrize("do", ["garbage", "stderr"])
def test_noise_does_not_disturb_a_call(pair, do, caplog, capfd):
    assert value(act(pair, do=do))["params"]["arguments"] == {"do": do}
    assert "private text" not in caplog.text + "".join(capfd.readouterr())


@pytest.mark.parametrize("do", ["crash", "flood", "spawn-crash"])
def test_restart_after_a_crash(do):
    with gateway(a="", b="") as target:
        names(target)
        first = act(target, do=do)
        if do == "spawn-crash":  # the child keeps the server's output open
            time.sleep(1.2)
        else:
            assert "may have run" in failure(first)
        assert value(act(target, "b"))
        assert value(act(target, "a"))["id"] <= 3  # a new process counts from the start


def test_server_that_stops_reading_does_not_block():
    limits = {"call_timeout": 1.0, "max_line_bytes": 4 << 20}
    with gateway(limits, a="", b="") as target:
        names(target)

        async def both():
            def big():
                return asyncio.ensure_future(handle(
                    target, "tools/call", name="a_act", arguments={"do": "stop-reading", "x": "y" * 3_000_000}))

            calls = [big()]
            await asyncio.sleep(0.3)  # the server has read it and sleeps
            calls += [big(), big()]  # the last one passes the limit of unread bytes
            slow = asyncio.gather(*calls)
            started = time.monotonic()
            assert value(await handle(target, "tools/call", name="b_act"))
            assert time.monotonic() - started < 0.9
            return await slow
        assert all(failure(result) for result in target.run(both()))
        assert value(act(target, "a"))  # it was stuck, so it was restarted


def test_silent_server_is_restarted_after_three_time_outs():
    with gateway({"call_timeout": 0.5}, a="") as target:
        names(target)
        for _ in range(3):
            assert "no answer in time" in failure(act(target, do="stop-reading"))
        time.sleep(0.2)
        assert value(act(target))


def test_result_size_limit():
    with gateway({"max_result_bytes": 4096, "call_timeout": 5}, a="") as target:
        names(target)
        assert "too large" in failure(act(target, do="long", size=5000))
        assert value(act(target))


def test_environment_is_minimal(monkeypatch):
    monkeypatch.setenv("LAB_SECRET", "x")
    with gateway(a="") as target:
        assert "LAB_SECRET" not in value(act(target, do="env"))


# replies

@pytest.mark.parametrize("reply", [
    {"result": {"resultType": "complete"}}, {"result": {"content": "text"}}, {"result": []},
    {"result": {"resultType": "other", "content": []}}, {"error": {"code": "x", "message": "y"}},
    {"error": 5}, {}, {"result": {}, "error": {}}, {"result": {"resultType": "input_required"}},
    {"result": {"resultType": "input_required", "requestState": 5}},
    {"result": {"resultType": "input_required", "inputRequests": {"q": {"method": "roots/list"}}}},
])
def test_invalid_answers(pair, reply):
    assert "not valid" in failure(act(pair, do="reply", reply=reply))


@pytest.mark.parametrize("code,expected", [(-32602, -32602), (5, 5), (-32021, -32021), (-32022, -32603),
                                           (-32050, -32603)])
def test_errors_of_a_server(pair, code, expected):
    with pytest.raises(RpcError) as error:
        act(pair, do="reply", reply={"error": {"code": code, "message": "m", "data": {"d": 1}}})
    assert error.value.code == expected
    assert (error.value.data == {"d": 1}) == (code == expected)


JSON = st.recursive(st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | st.text(),
                    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(
                        st.sampled_from(["resultType", "content", "requestState", "inputRequests", "method",
                                         "code", "message", "params", "mode"]) | st.text(), inner, max_size=4),
                    max_leaves=12)
KINDS = st.sampled_from(["complete", "input_required"])


@settings(max_examples=150, deadline=None)
@given(reply=st.fixed_dictionaries({}, optional={"error": JSON, "result": JSON | st.fixed_dictionaries(
    {"resultType": KINDS}, optional={"content": JSON, "requestState": JSON, "inputRequests": JSON})}))
def test_any_answer_gives_a_valid_reply(pair, reply):
    [answer] = exchange(pair, lines(call("a_act", {"do": "reply", "reply": reply})))
    assert answer["id"] == 1 and ("result" in answer) != ("error" in answer)
    if "error" in answer:
        assert answer["error"]["message"] != "Internal error" or "error" in reply
    else:
        assert answer["result"]["resultType"] in ("complete", "input_required")


# input_required

ASKING = GOOD_META | {META + "clientCapabilities": {"elicitation": {}}}


def test_input_required_round_trip(pair):
    first = act(pair, meta=ASKING, do="ask")
    assert first["resultType"] == "input_required" and first["inputRequests"]["q"]
    assert "state of" not in first["requestState"]
    answers = {"q": {"action": "accept", "content": {}}}
    state = {"requestState": first["requestState"], "inputResponses": answers}
    got = value(act(pair, meta=ASKING, params=state, do="ask"))["params"]
    assert got["requestState"] == "state of " and got["inputResponses"] == answers

    for server, arguments in (("b", {"do": "ask"}), ("a", {"do": "ask", "more": 1})):
        with pytest.raises(RpcError, match="requestState is not valid"):
            act(pair, server, meta=ASKING, params=state, **arguments)
    for wrong in ("", "abc", "é", first["requestState"][:-4], "A" + first["requestState"][1:] + "AAAA"):
        with pytest.raises(RpcError, match="requestState is not valid"):
            act(pair, meta=ASKING, params={"requestState": wrong}, do="ask")


def test_server_may_not_ask_for_what_the_client_cannot_do(pair):
    assert "not valid" in failure(act(pair, do="ask"))
    url = {"result": {"resultType": "input_required", "inputRequests": {
        "q": {"method": "elicitation/create", "params": {"mode": "url", "url": "https://example.com"}}}}}
    assert "not valid" in failure(act(pair, meta=ASKING, do="reply", reply=url))


def test_state_expires(monkeypatch):
    signer = StateSigner()
    token = signer.seal(["a"], "s")
    assert signer.open(["a"], token) == "s"
    later = time.monotonic() + 901
    monkeypatch.setattr(time, "monotonic", lambda: later)
    with pytest.raises(RpcError):
        signer.open(["a"], token)


# config

@pytest.mark.parametrize("text,problem", [
    ("version = 2\n[servers.a]\ncommand = ['x']", "version"),
    ("version = 1", "servers"),
    ("version = 1\n[servers]", "servers"),
    ("version = 1\nrules = [1]\n[servers.a]\ncommand = ['x']", "rules"),
    ("version = 1\n[servers.a]\ncommand = ['x']\nshell = true", "servers.a.shell"),
    ("version = 1\n[servers.'a.b']\ncommand = ['x']", "servers.a.b"),
    ("version = 1\n[servers.a]\ncommand = 'x y'", "servers.a.command"),
    ("version = 1\n[servers.a]\ncommand = []", "servers.a.command"),
    ("version = 1\n[servers.a]\ncommand = ['./x']", "servers.a.command"),
    ("version = 1\n[servers.a]\ncommand = ['x.cmd']", "servers.a.command"),
    ("version = 1\n[servers.a]\ncommand = ['x']\nenv = ['LAB_NOT_SET']", "LAB_NOT_SET"),
    ("version = 1\n[servers.a]\ncommand = ['x']\n[limits]\nmax_tools = 0", "limits.max_tools"),
    ("version = 1\n[servers.a]\ncommand = ['x']\n[limits]\ncall_timeout = inf", "limits.call_timeout"),
    ("version = ", "TOML"),
])
def test_config_errors(tmp_path, text, problem):
    path = tmp_path / "gateway.toml"
    path.write_text(f"{text}\n{OPEN_TOML}")
    with pytest.raises(ConfigError, match=problem):
        load_config(path)


# processes

def write_config(folder, env=""):
    path = folder / "gateway.toml"
    path.write_text(f"version = 1\n[servers.odd]\ncommand = {json.dumps(ODD)}\n{env}\n{OPEN_TOML}")
    return path


def alive(pid):
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True
    import ctypes
    kernel = ctypes.WinDLL("kernel32")
    kernel.OpenProcess.restype = ctypes.c_void_p
    handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return False
    running = kernel.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 0x102
    kernel.CloseHandle(ctypes.c_void_p(handle))
    return running


def assert_gone(pids, seconds=15):
    end = time.monotonic() + seconds
    while any(map(alive, pids)) and time.monotonic() < end:
        time.sleep(0.05)
    assert not [pid for pid in pids if alive(pid)]


@pytest.mark.parametrize("way", ["stdin closes", "gateway is killed"])
def test_no_process_is_left(tmp_path, way):
    process = subprocess.Popen([sys.executable, "-m", "mcp_gateway", "--config", write_config(tmp_path)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    process.stdin.write(lines(call("odd_act", {"do": "spawn"})))
    process.stdin.flush()
    pids = value(json.loads(process.stdout.readline())["result"])
    assert all(map(alive, pids))
    if way == "stdin closes":
        assert process.communicate(timeout=20) == (b"", None)
        assert process.returncode == 0
        assert_gone(pids, 0)
    else:
        process.kill()
        process.communicate()
        if os.name == "nt":  # elsewhere only the server itself notices, by its closed input
            assert_gone(pids)


@pytest.mark.parametrize("way", ["ctrl-c", "wait"])
def test_no_process_is_left_after_ctrl_c_or_a_client_crash(tmp_path, way):
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {
        "start_new_session": True}
    client = subprocess.Popen([sys.executable, HERE / "ctrl_c_client.py", write_config(tmp_path), way],
                              stdout=subprocess.PIPE, **options)
    pids = value(json.loads(client.stdout.readline())["result"])
    assert all(map(alive, pids))
    if way == "wait":
        client.kill()
        client.communicate()
        assert_gone(pids)
    else:
        assert client.communicate(timeout=30)[0].strip() == b"130"
        assert_gone(pids, 0)


def test_configured_variable_is_passed_and_nothing_private_is_logged(tmp_path):
    env = os.environ | {"LAB_WANTED": "yes", "LAB_OTHER": "no"}
    meta = GOOD_META | {"vendor/path": "C:/private-path"}
    data = lines(request("tools/call", 1, meta, name="odd_act", arguments={"do": "env"}),
                 request("tools/call", 2, meta, name="odd_act", arguments={"do": "stderr"}))
    done = subprocess.run([sys.executable, "-m", "mcp_gateway", "--config",
                           write_config(tmp_path, "env = ['LAB_WANTED']")],
                          input=data, capture_output=True, timeout=30, env=env)
    replies = {reply["id"]: reply["result"] for reply in map(json.loads, done.stdout.splitlines())}
    got = value(replies[1])
    assert got["LAB_WANTED"] == "yes" and "LAB_OTHER" not in got
    assert b"private" not in done.stderr


def test_config_error_ends_with_a_message(tmp_path):
    done = subprocess.run([sys.executable, "-m", "mcp_gateway", "--config", tmp_path / "none.toml"],
                          capture_output=True, timeout=30)
    assert done.returncode == 2 and b"cannot read the config file" in done.stderr and not done.stdout
