"""A synthetic MCP server that misbehaves on request: python odd_server.py [MODE] [FILE].

MODE changes how it starts or lists its tools; the argument "do" changes how a call goes.
"""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

MODE = sys.argv[1] if len(sys.argv) > 1 else ""
META = "io.modelcontextprotocol/"
SCHEMA = {"type": "object"}
seen = []


def send(message):
    os.write(1, json.dumps(message).encode() + b"\n")


def text(value):
    return {"resultType": "complete", "content": [{"type": "text", "text": json.dumps(value)}]}


def flood():
    while True:
        os.write(1, b"not json\n" * 5000)


def tool_page(params):
    cursor = params.get("cursor")
    if MODE == "pages":  # "" is a valid cursor
        following = {None: "", "": "b", "b": None}[cursor]
        page = {"tools": [{"name": f"tool-{cursor}", "inputSchema": SCHEMA}], "ttlMs": 5000}
        return page | ({} if following is None else {"nextCursor": following})
    if MODE == "endless":
        return {"tools": [], "nextCursor": "again"}
    if MODE == "names":
        names = ["good", "twice", "twice", "with space", "", "x" * 128, 5, None, "a.b", "c_d"]
        tools = [{"name": name, "inputSchema": SCHEMA, "_meta": {"secret": 1}} for name in names]
        return {"tools": [*tools, {"name": "no-schema"}, "text", None]}
    if MODE == "many":
        return {"tools": [{"name": f"t{i}", "inputSchema": SCHEMA} for i in range(500)]}
    if MODE == "bad-list":
        return {"tools": "none"}
    return {"tools": [{"name": "act", "inputSchema": SCHEMA}], "ttlMs": 60000}


def call(rid, params):
    args = params.get("arguments") or {}
    do = args.get("do")
    if MODE == "file":  # what really arrived, one line per call
        with Path(sys.argv[2]).with_suffix(".got").open("a", encoding="utf-8") as got:
            got.write(json.dumps(params, ensure_ascii=False) + "\n")
    if do == "give":  # the reply from a file of the test, so that its values never pass the gateway
        reply = json.loads(Path(sys.argv[2]).with_suffix(".give").read_text(encoding="utf-8"))
        send({"jsonrpc": "2.0", "id": rid, **reply})
        return
    if do == "crash":
        os._exit(3)
    if do == "hang":
        return
    if do == "wait":  # until the test makes the file; the server still answers other requests
        def later():
            while not Path(sys.argv[2]).with_suffix(".go").exists():
                time.sleep(0.01)
            send({"jsonrpc": "2.0", "id": rid, "result": text("waited")})
        threading.Thread(target=later, daemon=True).start()
        return
    if do == "stop-reading":
        time.sleep(60)
    if do == "flood":
        flood()
    if do == "garbage":
        os.write(1, b"\xff\xfe\n[]\n{}\nhello\n" + b'{"jsonrpc":"2.0","id":99999,"result":{}}\n'
                 b'{"jsonrpc":"2.0","id":"x","method":"roots/list"}\n')
    if do == "stderr":
        for _ in range(100):
            os.write(2, b"private text " * 5000)
    if do == "long":
        os.write(1, b"x" * args["size"] + b"\n")
        return
    if do in ("spawn", "spawn-crash"):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        send({"jsonrpc": "2.0", "id": rid, "result": text([os.getpid(), child.pid])})
        if do == "spawn-crash":
            time.sleep(0.3)
            os._exit(3)
        return
    if do == "reply":  # the test gives the whole reply
        send({"jsonrpc": "2.0", "id": rid, **args["reply"]})
        return
    if do == "env":
        send({"jsonrpc": "2.0", "id": rid, "result": text(dict(os.environ))})
        return
    if do == "seen":
        send({"jsonrpc": "2.0", "id": rid, "result": text(seen)})
        return
    if do == "ask" and "requestState" not in params:
        send({"jsonrpc": "2.0", "id": rid, "result": {
            "resultType": "input_required", "requestState": "state of " + MODE,
            "inputRequests": {"q": {"method": "elicitation/create", "params": {
                "message": "Sure?", "requestedSchema": {"type": "object", "properties": {}}}}}}})
        return
    send({"jsonrpc": "2.0", "id": rid, "result": text({"id": rid, "params": params})})


def main():
    if MODE == "exit":
        sys.exit(1)
    if MODE == "silent":
        time.sleep(120)
    if MODE == "flood":
        flood()
    for line in sys.stdin.buffer:
        message = json.loads(line)
        method, rid, params = message["method"], message.get("id"), message["params"]
        seen.append([method, rid if rid is not None else params.get("requestId")])
        if method == "server/discover":
            version = "2025-06-18" if MODE == "old" else "2026-07-28"
            send({"jsonrpc": "2.0", "id": rid, "result": {
                "resultType": "complete", "supportedVersions": [version],
                "capabilities": {} if MODE == "no-tools" else {"tools": {}}}})
        elif method == "tools/list" and MODE == "file":  # the test gives the result, as text
            result = Path(sys.argv[2]).read_text(encoding="utf-8").replace("\n", "")
            os.write(1, b'{"jsonrpc":"2.0","id":%d,"result":%s}\n' % (rid, result.encode()))
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", **tool_page(params)}})
        elif method == "tools/call":
            call(rid, params)


main()
