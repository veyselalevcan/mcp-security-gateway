"""Conformance: each message and each error."""

import threading
import time

import pytest

from helpers import GOOD_META, ask, call, cancel, check_reply, exchange, lines, request, run_session, text_of
from mcp_server.__main__ import build
from mcp_server.protocol import META, VERSION
from mcp_server.server import Server


def error_code(reply):
    check_reply(reply)
    return reply["error"]["code"]


def test_discover(server):
    result = ask(server, request("server/discover", "d1"))["result"]
    assert result["resultType"] == "complete"
    assert result["supportedVersions"] == [VERSION]
    assert result["capabilities"] == {"tools": {}}
    assert result["ttlMs"] >= 0 and result["cacheScope"] == "private"
    assert result["_meta"][META + "serverInfo"]["name"]


def test_tools_list_is_stable_and_complete(server):
    first = ask(server, request("tools/list"))["result"]
    assert [t["name"] for t in first["tools"]] == ["read_note", "search"]
    assert first["ttlMs"] >= 0 and first["cacheScope"] == "private"
    for tool in first["tools"]:
        schema = tool["inputSchema"]
        assert schema["type"] == "object" and schema["additionalProperties"] is False
    assert ask(server, request("tools/list"))["result"] == first


def test_tools_call(server):
    result = ask(server, call("read_note", {"path": "plan.md"}))["result"]
    assert result["content"] == [{"type": "text", "text": "synthetic plan"}]
    assert result["isError"] is False and result["resultType"] == "complete"


def test_unknown_meta_keys_are_accepted_and_not_logged(server, caplog):
    caplog.set_level("DEBUG")
    meta = GOOD_META | {"progressToken": 7, "vendor.example/artifacts_dir": "META-SECRET"}
    reply = ask(server, request("tools/call", meta=meta, name="read_note",
                                arguments={"path": "plan.md"}))
    assert reply["result"]["isError"] is False
    assert "META-SECRET" not in caplog.text + str(reply)


@pytest.mark.parametrize("line", [b"not json", b"{", b'{"a":NaN}', b'{"a":1e999}', b"\xff\xfe",
                                  b"[" * 100_000, b'{"a":' + b"1" * 10_000 + b"}"])
def test_parse_error(server, line):
    [reply] = exchange(server, line + b"\n")
    assert error_code(reply) == -32700 and reply["id"] is None


@pytest.mark.parametrize("line", [
    b"[]", b"[" + b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}' + b"]", b"5", b"{}",
    b'{"jsonrpc":"1.0","id":1,"method":"tools/list"}',
    b'{"jsonrpc":"2.0","id":null,"method":"tools/list"}',
    b'{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}',
    b'{"jsonrpc":"2.0","id":true,"method":"tools/list"}',
    b'{"jsonrpc":"2.0","id":1,"method":7}',
    b'{"jsonrpc":"2.0","id":1}',
    b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}',
])
def test_invalid_request(server, line):
    [reply] = exchange(server, line + b"\n")
    assert error_code(reply) == -32600


@pytest.mark.parametrize("method", ["ping", "resources/list", "prompts/get", "x"])
def test_unknown_method(server, method):
    assert error_code(ask(server, request(method))) == -32601


def test_initialize_is_refused_and_names_the_version(server):
    reply = ask(server, request("initialize", meta=None, protocolVersion="2025-11-25"))
    assert error_code(reply) == -32602
    assert reply["error"]["data"] == {"supported": [VERSION]} and VERSION in reply["error"]["message"]


@pytest.mark.parametrize("meta", [
    None, "x", {}, {META + "protocolVersion": VERSION}, {META + "clientCapabilities": {}},
    GOOD_META | {META + "protocolVersion": 1}, GOOD_META | {META + "clientCapabilities": []},
])
@pytest.mark.parametrize("method", ["server/discover", "tools/list", "tools/call"])
def test_missing_meta_keys(server, method, meta):
    assert error_code(ask(server, request(method, meta=meta))) == -32602


def test_unsupported_version(server):
    reply = ask(server, request("tools/list", meta=GOOD_META | {META + "protocolVersion": "1900-01-01"}))
    assert error_code(reply) == -32022
    assert reply["error"]["data"] == {"supported": [VERSION], "requested": "1900-01-01"}


@pytest.mark.parametrize("params", [
    {}, {"name": 1}, {"name": "rm"}, {"name": "read_note", "arguments": []},
    {"name": "read_note", "arguments": None},
])
def test_invalid_call_params(server, params):
    assert error_code(ask(server, request("tools/call", **params))) == -32602


def test_params_that_are_not_an_object(server):
    [reply] = exchange(server, b'{"jsonrpc":"2.0","id":4,"method":"tools/list","params":[]}\n')
    assert error_code(reply) == -32602 and reply["id"] == 4


def test_unknown_cursor(server):
    assert error_code(ask(server, request("tools/list", cursor="abc"))) == -32602


@pytest.mark.parametrize("name,arguments", [
    ("read_note", {}), ("read_note", {"path": 5}), ("read_note", {"path": ""}),
    ("read_note", {"path": "a" * 261}), ("read_note", {"path": "plan.md", "root": "/"}),
    ("search", {"query": "x", "k": 0}), ("search", {"query": "x", "k": 11}),
    ("search", {"query": "x", "k": "5"}), ("search", {"query": "x", "k": True}),
    ("search", {"query": "x" * 501}), ("search", {"query": "x", "include_private": True}),
    ("search", {"query": "x", "public_only": False}),
])
def test_bad_arguments_are_a_tool_error(server, name, arguments):
    reply = ask(server, call(name, arguments))
    check_reply(reply)
    assert reply["result"]["isError"] is True and "Invalid arguments" in text_of(reply)


def test_notifications_and_responses_get_no_reply(server):
    data = lines(
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "method": "no/such", "params": [1]},
        {"jsonrpc": "2.0", "id": 9, "result": {}},
        cancel(123),  # never sent
        b"\n",
        request("tools/list", 2),
    )
    assert [r["id"] for r in exchange(server, data)] == [2]


def test_cancel_stops_a_running_and_a_queued_request(server):
    data = lines(call("search", {"query": "sleep"}, 1), request("tools/list", 2),
                 cancel(1), cancel(2), request("tools/list", 3))
    started = time.monotonic()
    assert [r["id"] for r in exchange(server, data)] == [3]
    assert time.monotonic() - started < 15


def test_cancel_after_the_answer_is_ignored(server):
    chunks = [lines(cancel(1), request("tools/list", 2)), lines(request("tools/list", 1))]
    out = []

    def read(size):
        while len(chunks) == 1 and not out:  # cancel only after the first answer
            time.sleep(0.01)
        return chunks.pop() if chunks else b""

    run_session(server, read, out.append)
    assert len(out) == 2


def test_closing_the_input_ends_a_slow_call(server):
    started = time.monotonic()
    assert exchange(server, lines(call("search", {"query": "sleep"})), grace=0.5) == []
    assert time.monotonic() - started < 15


def test_id_in_use(server):
    data = lines(call("search", {"query": "sleep"}, 1), request("tools/list", 1), cancel(1))
    [reply] = exchange(server, data)
    assert error_code(reply) == -32600 and reply["id"] is None


def test_line_limit(server):
    data = b"x" * 5000 + b"\n" + lines(request("tools/list", 2))
    first, second = exchange(server, data, max_line_bytes=1000)
    assert error_code(first) == -32600 and second["id"] == 2


def test_result_limit(server, notes_root):
    (notes_root / "big.md").write_text("ğ" * 5000, encoding="utf-8")
    assert text_of(ask(server, call("read_note", {"path": "big.md"}))) == "ğ" * 1000 + "\n[truncated]"


def test_rate_limit(direct_server):
    limited = Server(list(direct_server.tools.values()), max_calls_per_minute=1)
    assert ask(limited, call("read_note", {"path": "plan.md"}))["result"]["isError"] is False
    assert ask(limited, call("read_note", {"path": "plan.md"}))["result"]["isError"] is True


def test_internal_error_hides_the_cause(direct_server, caplog):
    class Broken:
        name = "read_note"

        def call(self, arguments, cancel):
            raise RuntimeError("C:/secret/path")

    direct_server.tools["read_note"] = Broken()
    reply = ask(direct_server, call("read_note", {}))
    assert error_code(reply) == -32603
    assert "secret" not in str(reply) + caplog.text


@pytest.mark.parametrize("argv", [[], ["--root", "no-such-folder"]])
def test_start_options(argv):
    with pytest.raises(SystemExit):
        build(argv)


def test_only_read_note_is_offered(tmp_path):
    assert list(build(["--root", str(tmp_path)]).tools) == ["read_note"]
