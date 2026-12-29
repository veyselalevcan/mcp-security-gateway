"""Stdio stub that records what an MCP client sends.

It answers just enough for a client to continue. It is not a server to build on.
Only MCP messages go to stdout; every line in both directions goes to the log.
"""

import argparse
import json
import sys
import time

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
META = "io.modelcontextprotocol/"
SERVER_INFO = {"name": "capture", "version": "0.1.0"}
TOOL = {
    "name": "echo",
    "description": "Return the given text unchanged.",
    "inputSchema": {
        "type": "object",
        "properties": {"text": {"type": "string"}},
        "required": ["text"],
    },
}
QUESTION = {
    "mode": "form",
    "message": "Capture test: allow this echo call?",
    "requestedSchema": {
        "type": "object",
        "properties": {"allow": {"type": "boolean"}},
        "required": ["allow"],
    },
}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _result(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _error(rid, code, message, data=None):
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": error}


class CaptureServer:
    def __init__(self, mode="both", ask=False):
        self.mode = mode
        self.ask = ask
        self.legacy_elicitation = False  # declared in initialize
        self.pending = {}  # server request id -> (call id, text)

    def handle(self, msg):
        """Return the messages to send for one incoming message."""
        if not isinstance(msg, dict):
            return [_error(None, -32600, "Invalid request")]
        method, rid = msg.get("method"), msg.get("id")
        params = _dict(msg.get("params"))
        if method is None:
            return self._client_response(msg)
        if rid is None:
            return []  # notification
        if method == "initialize":
            return [self._initialize(rid, params)]

        meta = _dict(params.get("_meta"))
        version = meta.get(META + "protocolVersion")
        if version is None:  # legacy request
            if self.mode == "modern":
                return [_error(rid, -32602, "Missing _meta protocolVersion")]
            return self._request(rid, method, params, modern=False)
        if self.mode == "legacy":
            if method == "server/discover":
                return [_error(rid, -32601, "Method not found")]
            return self._request(rid, method, params, modern=False)
        if version != MODERN:
            data = {"supported": [MODERN], "requested": version}
            return [_error(rid, -32022, "Unsupported protocol version", data)]
        return self._request(rid, method, params, modern=True)

    def _initialize(self, rid, params):
        requested = params.get("protocolVersion")
        if self.mode == "modern":
            data = {"supported": [MODERN], "requested": requested}
            return _error(rid, -32022, "Unsupported protocol version", data)
        self.legacy_elicitation = "elicitation" in _dict(params.get("capabilities"))
        return _result(rid, {
            "protocolVersion": requested if requested in LEGACY else LEGACY[0],
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        })

    def _request(self, rid, method, params, modern):
        def done(result, **extra):
            if modern:
                result = {"resultType": "complete", **result, **extra,
                          "_meta": {META + "serverInfo": SERVER_INFO}}
            return [_result(rid, result)]

        if method == "server/discover" and modern:
            return done({"supportedVersions": [MODERN], "capabilities": {"tools": {}}},
                        ttlMs=0, cacheScope="private")
        if method == "ping" and not modern:
            return done({})
        if method == "tools/list":
            return done({"tools": [TOOL]}, ttlMs=0, cacheScope="private")
        if method == "tools/call":
            return self._call(rid, params, modern, done)
        return [_error(rid, -32601, "Method not found")]

    def _call(self, rid, params, modern, done):
        if params.get("name") != TOOL["name"]:
            return [_error(rid, -32602, f"Unknown tool: {params.get('name')}")]
        text = str(_dict(params.get("arguments")).get("text", ""))
        if not self.ask:
            return done(_text(text))
        if modern:
            answers = params.get("inputResponses")
            if answers is not None:
                return done(_text(f"{text} (answer: {json.dumps(answers)})"))
            meta = _dict(params.get("_meta"))
            if "elicitation" not in _dict(meta.get(META + "clientCapabilities")):
                return done(_text(f"{text} (no elicitation capability)"))
            return [_result(rid, {
                "resultType": "input_required",
                "inputRequests": {"allow": {"method": "elicitation/create",
                                            "params": QUESTION}},
                "requestState": "capture-state-1",
            })]
        if not self.legacy_elicitation:
            return done(_text(f"{text} (no elicitation capability)"))
        ask_id = f"capture-ask-{len(self.pending) + 1}"
        self.pending[ask_id] = (rid, text)
        return [{"jsonrpc": "2.0", "id": ask_id, "method": "elicitation/create",
                 "params": QUESTION}]

    def _client_response(self, msg):
        rid = msg.get("id")
        if not isinstance(rid, str) or rid not in self.pending:
            return []
        call_id, text = self.pending.pop(rid)
        answer = msg.get("result", msg.get("error"))
        return [_result(call_id, _text(f"{text} (answer: {json.dumps(answer)})"))]


def _text(text):
    return {"content": [{"type": "text", "text": text}], "isError": False}


def run(server, stdin, stdout, log):
    def record(direction, line):
        entry = {"t": round(time.time(), 3), "mode": server.mode, "dir": direction,
                 "line": line}
        log.write(json.dumps(entry) + "\n")
        log.flush()

    record("event", "start")
    for raw in iter(stdin.readline, b""):
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        record("in", line)
        try:
            replies = server.handle(json.loads(line))
        except (json.JSONDecodeError, RecursionError):
            replies = [_error(None, -32700, "Parse error")]
        for reply in replies:
            out = json.dumps(reply, separators=(",", ":"))
            record("out", out)
            stdout.write(out.encode("utf-8") + b"\n")
            stdout.flush()
    record("event", "stdin closed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log", required=True, help="JSONL file, appended to")
    parser.add_argument("--mode", choices=("modern", "legacy", "both"), default="both")
    parser.add_argument("--ask", action="store_true",
                        help="ask the user a question on the first echo call")
    args = parser.parse_args(argv)
    with open(args.log, "a", encoding="utf-8") as log:
        run(CaptureServer(args.mode, args.ask), sys.stdin.buffer, sys.stdout.buffer, log)


if __name__ == "__main__":
    main()
