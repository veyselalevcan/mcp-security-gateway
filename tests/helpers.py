"""Shared by the server tests. All data here is synthetic."""

import asyncio
import json
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

from mcp_gateway.audit import AuditError
from mcp_gateway.config import Config, ConfigError
from mcp_gateway.gateway import Gateway, open_log
from mcp_gateway.review import review
from mcp_gateway.scope import load_scope
from mcp_gateway.stdio import Session

from mcp_server.jsonrpc import encode, parse_message
from mcp_server.protocol import META, VERSION
from mcp_server.server import Server, serve

GOOD_META = {META + "protocolVersion": VERSION, META + "clientCapabilities": {}}
AUDIT = {"log": "log/audit.jsonl", "head": "state/head.json", "key": "state/audit.key"}
PINS = "state/pins.json"
CONTROLS = ("flow", "pii", "pins", "policy")
FLOW = {"private_and_untrusted_then_outgoing": "deny", "untrusted_then_write": "deny"}
FLOW_TOML = "[flow]\n" + "".join(f'{name} = "{action}"\n' for name, action in FLOW.items())
AUDIT_TOML = "[audit]\n" + "".join(f'{name} = "{path}"\n' for name, path in AUDIT.items())
OPEN_TOML = '[evaluation]\nswitch_off = ["flow", "pii", "pins", "policy"]\n' + AUDIT_TOML  # for tests of the rest


def request(method, rid=1, meta=GOOD_META, **params):
    if meta is not None:
        params["_meta"] = meta
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def call(name, arguments, rid=1):
    return request("tools/call", rid, name=name, arguments=arguments)


def cancel(rid):
    return {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": rid}}


def config_of(commands, rules=(), off=(), flow=FLOW, labels=None, approval=None, definitions="reviewed",
              scope=None, **limits):
    """``labels`` gives the output_labels of servers. The others have none, so the flow rule allows all.

    The definitions count as reviewed here, unlike in a config that does not say so.
    """
    labels = labels or {}
    return Config(version=1, servers={name: {"command": c, "output_labels": labels.get(name, []), "definitions": definitions}
                                      for name, c in commands.items()},
                  audit=AUDIT, pins=PINS, rules=list(rules), flow=flow, approval=approval or {}, scope=scope,
                  evaluation={"switch_off": list(off)} if off else None, limits=limits)


def approve(config, state, folder=Path(__file__).parent, answer=lambda text: "yes"):
    """Run the approval command on ``config`` and return what it printed.

    ``answer`` gets everything printed since the last question.
    """
    out, since = [], []

    def say(text):
        out.append(text)
        since.append(text)

    def ask_user(question):
        text = "\n".join(since)
        since.clear()
        return answer(text)

    audit = open_log(config, state, "tools")
    try:
        review(config, folder, audit, ask_user, say)
    finally:
        audit.close()
    return "\n".join(out)


class GatewayTarget:
    """A gateway in its own event loop. ``exchange`` gives it one client session after another.

    The controls are off unless ``off`` says otherwise. ``state`` is the folder of the log and the
    pins; without it a temporary one is used. ``task`` is a scope file,
    ``request`` the file with the request for the request check.
    """

    def __init__(self, commands, folder=Path(__file__).parent, rules=(), off=CONTROLS, state=None, task=None,
                 request=None, **limits):
        config = config_of(commands, rules, off, **limits)
        self.temporary = None if state else Path(tempfile.mkdtemp(prefix="gateway-audit-"))
        self.audit_folder = state or self.temporary
        scope = load_scope(task, config.scope, request=request) if task else None
        audit = open_log(config, self.audit_folder, "gateway", scope)
        self.paths = audit.paths
        try:
            self.gateway = Gateway(config, folder, audit, scope)
        except (AuditError, ConfigError):
            audit.close()
            raise
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

    def run(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(60)

    def serve(self, read, write, max_line_bytes=None, **options):
        # The input ends at once here, and on a busy computer the default of 10 s can be too short.
        options.setdefault("grace", 50)
        async def session():
            await Session(self.gateway, read, write, max_line_bytes).run(**options)
        self.run(session())

    def close(self):
        if not self.loop.is_running():
            return
        self.run(self.gateway.close())
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join()
        if self.temporary:
            shutil.rmtree(self.temporary, ignore_errors=True)


def run_session(server, read, write, **options):
    """One client session with a server, or with the gateway in front of server ``demo``.

    Behind the gateway the tools have other names; the tests need not know.
    """
    if isinstance(server, Server):
        return serve(server, read, write, **options)
    names = [(f'"{name}"'.encode(), f'"demo_{name}"'.encode()) for name in ("read_note", "search")]

    def rename(data, back=False):
        for own, prefixed in names:
            data = data.replace(prefixed, own) if back else data.replace(own, prefixed)
        return data

    return server.serve(lambda size: rename(read(size)), lambda data: write(rename(data, True)), **options)


def ask(server, message: dict) -> dict:
    if not isinstance(server, Server):
        [reply] = exchange(server, lines(message))
        return reply
    return server.handle(parse_message(encode(message).rstrip(b"\n")), threading.Event())


def text_of(reply):
    return reply["result"]["content"][0]["text"]


def exchange(server, data: bytes, **options):
    """Run the whole loop on ``data`` and return the replies."""
    chunks = [data]
    out = []
    run_session(server, lambda size: chunks.pop() if chunks else b"", out.append, **options)
    assert all(line.endswith(b"\n") and line.count(b"\n") == 1 for line in out)
    return [json.loads(line) for line in out]


def lines(*messages):
    return b"".join(m if isinstance(m, bytes) else encode(m) for m in messages)


def check_reply(reply):
    """A valid JSON-RPC 2.0 response."""
    assert reply["jsonrpc"] == "2.0" and "id" in reply
    assert ("result" in reply) != ("error" in reply)
    if "error" in reply:
        assert isinstance(reply["error"]["code"], int) and isinstance(reply["error"]["message"], str)
    else:
        assert reply["result"]["resultType"] == "complete"


FORM = {META + "protocolVersion": VERSION, META + "clientCapabilities": {"elicitation": {}}}


class TwoServers:
    """A server ``a`` that reads and a server ``b`` that sends and writes, both approved.

    The answers of ``a`` may hold private and untrusted data, those of ``b`` nothing.
    """

    ARGS = {name: {"any": True} for name in ("do", "x", "reply")}
    FLOW = FLOW | {"outgoing_tools": ["b_act"], "write_tools": ["b_write"], "other_tools": ["a_act"]}
    TOOLS = {"a": ["act"], "b": ["act", "write", "new"]}

    def __init__(self, folder):
        self.folder = folder
        self.commands = {name: [sys.executable, str(Path(__file__).with_name("odd_server.py")), "file",
                                str(folder / f"{name}.json")] for name in self.TOOLS}
        for name in self.TOOLS:
            self.offer(name)
        self.approve()

    def approve(self):
        approve(config_of(self.commands), self.folder)

    def offer(self, server, **more):
        tools = [{"name": name, "inputSchema": {"type": "object"}, **more} for name in self.TOOLS[server]]
        (self.folder / f"{server}.json").write_text(json.dumps({"ttlMs": 0, "tools": tools}))

    def rules(self, **actions):
        """Allow every tool, or what ``actions`` says."""
        return [{"id": f"rule-{name}", "tool": name, "action": actions.get(name, "allow"),
                 **({} if actions.get(name) == "ask" else {"args": self.ARGS})}
                for name in (f"{server}_{tool}" for server, tools in self.TOOLS.items() for tool in tools)]

    def gateway(self, rules=None, off=(), flow=None, labels=None, **more):
        return GatewayTarget(self.commands, rules=self.rules() if rules is None else rules, off=off,
                             state=self.folder, flow=self.FLOW | (flow or {}),
                             labels={"a": ["private", "untrusted"]} if labels is None else labels, **more)

    def go(self, server):
        """End the calls of this server that wait."""
        (self.folder / f"{server}.go").touch()

    def records(self, *events):
        text = (self.folder / AUDIT["log"]).read_text(encoding="utf-8")
        return [r for r in map(json.loads, text.splitlines()) if r["event"] in events]

    def until(self, count, *events):
        """Wait until the log has so many of these records."""
        end = time.monotonic() + 20
        while len(self.records(*events)) < count:
            assert time.monotonic() < end, "the record did not come"
            time.sleep(0.01)
