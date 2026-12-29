import json
import subprocess
import sys
from pathlib import Path

import pytest
from hypothesis import given, strategies as st

from capture_client import LEGACY, META, MODERN, CaptureServer

TOOL = Path(__file__).parents[1] / "tools" / "capture_client.py"


def request(method, rid=1, modern=True, capabilities=None, **params):
    if modern:
        params["_meta"] = {META + "protocolVersion": MODERN,
                           META + "clientCapabilities": capabilities or {}}
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def initialize(version="2025-11-25", capabilities=None):
    msg = request("initialize", modern=False, protocolVersion=version)
    msg["params"]["capabilities"] = capabilities or {}
    return msg


def one(server, msg):
    [reply] = server.handle(msg)
    return reply


def call(modern, **kwargs):
    return request("tools/call", 3, modern, name="echo", arguments={"text": "hi"}, **kwargs)


@pytest.mark.parametrize("mode", ["modern", "both"])
def test_modern_path(mode):
    server = CaptureServer(mode)
    assert one(server, request("server/discover"))["result"]["supportedVersions"] == [MODERN]
    tools = one(server, request("tools/list", 2))["result"]
    assert [t["name"] for t in tools["tools"]] == ["echo"]
    assert tools["resultType"] == "complete"
    assert one(server, call(True))["result"]["content"][0]["text"] == "hi"


@pytest.mark.parametrize("mode", ["legacy", "both"])
def test_legacy_path(mode):
    server = CaptureServer(mode)
    assert one(server, initialize("2025-06-18"))["result"]["protocolVersion"] == "2025-06-18"
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) == []
    tools = one(server, request("tools/list", 2, modern=False))["result"]
    assert "resultType" not in tools
    assert one(server, call(False))["result"]["content"][0]["text"] == "hi"


def test_unknown_legacy_version_gets_the_latest():
    reply = one(CaptureServer("legacy"), initialize("1999-01-01"))
    assert reply["result"]["protocolVersion"] == LEGACY[0]


def test_modern_only_refuses_initialize_and_names_its_version():
    error = one(CaptureServer("modern"), initialize())["error"]
    assert error["code"] == -32022 and error["data"]["supported"] == [MODERN]


def test_legacy_only_does_not_know_discover():
    server = CaptureServer("legacy")
    assert one(server, request("server/discover"))["error"]["code"] == -32601


def test_modern_only_requires_meta():
    server = CaptureServer("modern")
    assert one(server, request("tools/list", modern=False))["error"]["code"] == -32602


def test_unsupported_modern_version():
    msg = request("tools/list")
    msg["params"]["_meta"][META + "protocolVersion"] = "1900-01-01"
    assert one(CaptureServer(), msg)["error"]["code"] == -32022


def test_unknown_tool():
    msg = request("tools/call", name="rm", arguments={})
    assert one(CaptureServer(), msg)["error"]["code"] == -32602


def test_ask_modern_uses_input_required():
    server = CaptureServer("modern", ask=True)
    caps = {"elicitation": {}}
    first = one(server, call(True, capabilities=caps))["result"]
    assert first["resultType"] == "input_required"
    retry = call(True, capabilities=caps, requestState=first["requestState"],
                 inputResponses={"allow": {"action": "cancel"}})
    assert "cancel" in one(server, retry)["result"]["content"][0]["text"]


def test_ask_is_not_sent_without_the_capability():
    result = one(CaptureServer("modern", ask=True), call(True))["result"]
    assert result["resultType"] == "complete"


def test_ask_legacy_uses_elicitation_request():
    server = CaptureServer("legacy", ask=True)
    server.handle(initialize(capabilities={"elicitation": {}}))
    question = one(server, call(False))
    assert question["method"] == "elicitation/create"
    answer = {"jsonrpc": "2.0", "id": question["id"], "result": {"action": "decline"}}
    final = one(server, answer)
    assert final["id"] == 3 and "decline" in final["result"]["content"][0]["text"]


json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(),
    lambda children: st.lists(children) | st.dictionaries(st.text(), children),
    max_leaves=10,
)


@given(
    json_values | st.fixed_dictionaries({
        "id": json_values,
        "method": st.sampled_from(["initialize", "server/discover", "tools/call"]) | json_values,
        "params": json_values,
    }),
    st.sampled_from(["modern", "legacy", "both"]),
)
def test_handle_never_raises(msg, mode):
    CaptureServer(mode, ask=True).handle(msg)


def test_stdio_process_logs_every_line(tmp_path):
    log = tmp_path / "capture.jsonl"
    sent = [json.dumps(request("server/discover")), "not json"]
    done = subprocess.run(
        [sys.executable, str(TOOL), "--mode", "modern", "--log", str(log)],
        input="".join(line + "\n" for line in sent).encode(),
        capture_output=True, timeout=30, check=True,
    )
    replies = [json.loads(line) for line in done.stdout.splitlines()]
    assert replies[0]["result"]["supportedVersions"] == [MODERN]
    assert replies[1]["error"]["code"] == -32700
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [e["line"] for e in entries if e["dir"] == "in"] == sent
