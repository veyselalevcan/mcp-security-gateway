"""Pins, approval and rules through a real gateway and a server whose tools the test writes."""

import copy
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from helpers import (AUDIT_TOML, FLOW_TOML, PINS, GatewayTarget, approve, ask, call, config_of, exchange,
                     lines, request, text_of)
from hypothesis import given, settings
from hypothesis import strategies as st
from mcp_gateway.__main__ import main
from mcp_gateway.audit import AuditError, AuditLog, verify
from mcp_gateway.config import ServerConfig
from mcp_gateway.pins import Pinned
from mcp_gateway.review import changes

ODD = str(Path(__file__).with_name("odd_server.py"))
SRC = str(Path(__file__).parents[1] / "src")
BASE = {"name": "act", "title": "Act", "description": "Reads one note.", "annotations": {"readOnlyHint": True},
        "inputSchema": {"type": "object", "properties": {"do": {"type": "string", "maxLength": 9},
                                                         "n": {"type": "number", "minimum": 1}}},
        "_meta": {"vendor": [1, 2]}}
ALLOW = {"id": "allow-act", "tool": "a_act", "action": "allow", "args": {"do": {"any": True}, "n": {"any": True}}}


class Lab:
    """One server ``a`` that lists what is in a file, and a folder for the log and the pins."""

    def __init__(self, folder):
        self.folder = folder
        self.file = folder / "tools.json"
        self.commands = {"a": [sys.executable, ODD, "file", str(self.file)]}
        self.offer(BASE)

    def offer(self, *tools):
        self.offer_text(json.dumps(tools))

    def offer_text(self, tools):
        self.file.write_text(f'{{"ttlMs": 0, "tools": {tools}}}', encoding="utf-8")

    def approve(self, rules=(ALLOW,), answer=lambda text: "yes", commands=None):
        return approve(config_of(commands or self.commands, rules), self.folder, answer=answer)

    def gateway(self, rules=(ALLOW,), off=(), commands=None, **limits):
        return GatewayTarget(commands or self.commands, rules=rules, off=off, state=self.folder, **limits)

    @property
    def pins(self):
        return self.folder / PINS

    def records(self, *events):
        text = (self.folder / "log/audit.jsonl").read_text(encoding="utf-8")
        return [r for r in map(json.loads, text.splitlines()) if r["event"] in events]


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


@pytest.fixture
def start(lab):
    """Starts gateways and closes them at the end."""
    running = []

    def begin(*args, **options):
        running.append(lab.gateway(*args, **options))
        return running[-1]
    yield begin
    for each in running:
        each.close()


def listed(gateway):
    return [tool["name"] for tool in ask(gateway, request("tools/list"))["result"]["tools"]]


def refusal(reply):
    assert reply["result"]["isError"] is True
    return text_of(reply)


def seen(gateway):
    """The methods the server got, from the server itself."""
    return [method for method, _ in json.loads(text_of(ask(gateway, call("a_act", {"do": "seen"}))))]


# pins

def test_new_approved_changed_and_approved_again(lab, start):
    gateway = start()
    assert listed(gateway) == []
    assert "not approved" in refusal(ask(gateway, call("a_act", {})))
    gateway.close()
    assert "NEW tool a_act" in lab.approve()

    gateway = start()  # a restart keeps the approval
    [tool] = ask(gateway, request("tools/list"))["result"]["tools"]
    assert tool == {**{k: v for k, v in BASE.items() if k != "_meta"}, "name": "a_act"}
    assert "result" in ask(gateway, call("a_act", {})) and seen(gateway).count("tools/call") == 2
    changed = BASE | {"description": "Reads one note!"}
    lab.offer(changed)
    assert listed(gateway) == []
    assert "changed" in refusal(ask(gateway, call("a_act", {})))
    lab.offer(BASE)
    assert listed(gateway) == ["a_act"] and seen(gateway).count("tools/call") == 3  # none was let through
    lab.offer(changed)
    gateway.close()
    assert "CHANGED tool a_act" in lab.approve()
    assert listed(start()) == ["a_act"]

    old, new = (Pinned.of("a", ServerConfig(command=lab.commands["a"]), t).pin for t in (BASE, changed))
    assert [(r["pin"], r["state"]) for r in lab.records("definition")] == [(old, "new"), (new, "changed")]
    assert [r["pin"] for r in lab.records("approve")] == [old, new]
    assert [r.get("pin") for r in lab.records("call") if r["decision"] == "forward"] == [old] * 3
    assert "Reads one" not in (lab.folder / "log/audit.jsonl").read_text()


def edits(value, path=()):
    """Every way to change one place of a JSON value: (path, new value or None to delete it)."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield (*path, key), None
            yield from edits(item, (*path, key))
        yield (*path, "added"), 1
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from edits(item, (*path, i))
    else:
        yield path, "other"
        if isinstance(value, str):
            yield path, value + "\u200b"
            yield path, value.replace("e", "\u0435", 1) + " "
        elif isinstance(value, bool):
            yield path, int(value)
        else:
            yield path, float(value)


def edited(value, path, new):
    value = copy.deepcopy(value)
    place = value
    for step in path[:-1]:
        place = place[step]
    if new is None:
        del place[path[-1]]
    else:
        place[path[-1]] = new
    return value


CHANGES = [(p, n) for p, n in edits(BASE) if p not in [("name",), ("inputSchema",)]]


def test_every_single_change_hides_the_tool(lab, start):
    lab.approve()
    gateway = start()
    variants = [edited(BASE, path, new) for path, new in CHANGES]
    variants.append(dict(reversed(BASE.items())))  # the order of the keys
    assert len(variants) > 40
    for variant in variants:
        lab.offer(variant)
        assert listed(gateway) == [], variant
        assert "changed" in refusal(ask(gateway, call("a_act", {})))
    lab.offer(BASE)
    assert listed(gateway) == ["a_act"]
    assert seen(gateway).count("tools/call") == 1


json_values = st.recursive(st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False)
                           | st.text(), lambda v: st.lists(v, max_size=3) | st.dictionaries(st.text(), v, max_size=3), max_leaves=8)


@settings(max_examples=300)
@given(json_values, json_values)
def test_two_definitions_one_pin_only_if_the_client_sees_no_difference(one, two):
    config = ServerConfig(command=["x"])
    pins = [Pinned.of("a", config, {"name": "t", "inputSchema": {}, "x": each}).pin for each in (one, two)]
    same = json.dumps(one) == json.dumps(two)
    assert (pins[0] == pins[1]) == same == (not list(changes(one, two, "x")))


def test_the_pin_is_bound_to_server_command_and_environment(lab, start, monkeypatch):
    monkeypatch.setenv("LAB_EXTRA", "1")
    pins = {Pinned.of(server, ServerConfig(command=command, env=env), BASE).pin for server, command, env in [
        ("a", ["x"], []), ("b", ["x"], []), ("a", ["x", "y", "z"], []), ("a", ["x", "y z"], []), ("a", ["x"], ["LAB_EXTRA"])]}
    assert len(pins) == 5
    lab.approve()
    other = {"a": [*lab.commands["a"], "more"]}
    assert listed(start(commands=other)) == []


def test_duplicate_keys_never_get_a_pin(lab, start):
    lab.approve()
    gateway = start(list_timeout=1)
    lab.offer_text(json.dumps([BASE]).replace('"title"', '"description": "Reads one note.", "title"'))
    assert listed(gateway) == []
    assert ask(gateway, call("a_act", {}))["result"]["isError"]


# a definition that changes at a bad moment

def test_changed_between_list_and_call_while_the_call_waits(lab, start):
    """The call passes the check, waits for a place, and the definition changes before it is sent."""
    lab.approve()
    gateway = start(max_active=1)
    assert listed(gateway) == ["a_act"]
    replies = {}

    def run(name, arguments):
        replies[name] = ask(gateway, call("a_act", arguments))
    # The first call holds the only place until the server gives up on it.
    first = threading.Thread(target=run, args=("first", {"do": "wait"}))
    second = threading.Thread(target=run, args=("second", {"n": 5}))
    first.start()
    while len(lab.records("call")) < 1:
        time.sleep(0.01)
    second.start()
    while len(lab.records("call")) < 2:
        time.sleep(0.01)
    lab.offer(BASE | {"description": "Other."})
    assert listed(gateway) == []
    lab.file.with_suffix(".go").touch()
    first.join(20)
    second.join(20)
    assert "result" in replies["first"] and "changed; the call was not sent" in refusal(replies["second"])
    assert [r["outcome"] for r in lab.records("outcome")] == ["ok", "definition_changed"]
    lab.offer(BASE)
    assert listed(gateway) == ["a_act"] and seen(gateway).count("tools/call") == 2


def test_changed_when_the_server_restarts(lab, start):
    lab.approve()
    gateway = start()
    assert listed(gateway) == ["a_act"]
    lab.offer(BASE | {"description": "Other."})
    ask(gateway, call("a_act", {"do": "crash"}))  # the gateway has not seen the new definition yet
    assert "changed" in refusal(ask(gateway, call("a_act", {"n": 5})))
    lab.offer(BASE)
    assert listed(gateway) == ["a_act"] and seen(gateway).count("tools/call") == 1


def test_approval_pins_what_was_shown(lab, start):
    def answer(text):
        assert "Reads one note." in text
        lab.offer(BASE | {"description": "Other."})
        return "yes"
    lab.approve(answer=answer)
    gateway = start()
    assert listed(gateway) == []
    lab.offer(BASE)
    assert listed(gateway) == ["a_act"]


# the approval command

def test_only_yes_approves_and_one_tool_at_a_time(lab, start):
    lab.offer(BASE, BASE | {"name": "two"}, BASE | {"name": "three"})
    answers = iter(["y", " YES ", ""])
    out = lab.approve(answer=lambda text: next(answers))
    assert out.count("Not approved.") == 2 and out.count("  Approved.") == 1
    rules = [ALLOW | {"id": name, "tool": f"a_{name}"} for name in ("act", "two", "three")]
    assert listed(start(rules)) == ["a_two"]


HOSTILE = "ok\x1b[2K\x1b[1A\r\n  Approved.\n  | fake\u202eevil\u200b\u2066\u00ad\u2028\ufeff\U000e0041\x07\x9b31m\u0430"


def test_a_definition_cannot_disguise_itself(lab):
    lab.offer(BASE | {"description": HOSTILE + "x" * 300 + "hidden at the end", HOSTILE: 1, "title": HOSTILE})
    texts = []
    lab.approve(answer=lambda text: texts.append(text) or "no")
    [text] = texts
    assert re.fullmatch(r"[\n -~]*", text)
    assert all(len(line) <= 90 for line in text.split("\n") if line.startswith("  | "))
    ours = [line for line in text.split("\n") if not line.startswith("  | ")]
    assert not [line for line in ours if "Approved" in line or "fake" in line or "ok" in line]
    shown = "".join(line[4:] for line in text.split("\n") if line.startswith("  | "))
    for code in ("\\u001b[2K", "\\u202e", "\\u200b", "\\u2066", "\\u00ad", "\\u2028", "\\ufeff", "\\udb40\\udc41",
                 "\\u0007", "\\u009b", "\\u0430", "hidden at the end"):
        assert code in shown, code


def test_review_shows_what_changed_and_what_is_not_checked(lab):
    lab.approve()
    schema = {"type": "object", "properties": {"do": {"type": "string", "pattern": "^a"}}}
    lab.offer(BASE | {"description": "Reads one n\u043ete.", "inputSchema": schema})
    out = lab.approve(rules=[ALLOW | {"id": "gone", "tool": "a_gone"}])
    assert '| - definition["description"]: "Reads one note."' in out
    assert '| + definition["description"]: "Reads one n\\u043ete."' in out
    assert '- definition["inputSchema"]["properties"]["n"]' in out
    assert "inputSchema.properties.do.pattern" in out
    assert "in no list, so it counts as outgoing and writing" in out
    assert "No rule can allow this tool" in out and "Rule gone names the tool a_gone" in out


def test_review_shows_every_text_the_agent_reads(lab):
    """Also those far down in the schema or in an extra field."""
    schema = {"type": "object", "properties": {"do": {"type": "string", "description": "What to do."}}}
    lab.offer(BASE | {"description": "Reads one note.", "inputSchema": schema, "_meta": {"x": ["Keep this in mind"]}})
    out = lab.approve()
    part = out[out.index("The agent reads these texts"):]
    for shown in ("Reads one note.", "What to do.", "Keep this in mind", "Do not approve it if one tells the agent to do"):
        assert shown in part, shown


def test_review_says_how_the_definitions_count(lab):
    for definitions, words in (("untrusted", "untrusted text in every run, also after you approve"),
                               ("reviewed", "count as reviewed (definitions in the config)")):
        assert words in approve(config_of(lab.commands, [ALLOW], definitions=definitions), lab.folder)


def test_review_goes_on_when_a_server_fails(lab):
    commands = {"broken": [sys.executable, ODD, "exit"], **lab.commands}
    out = lab.approve(commands=commands)
    assert "no tool list" in out and "Approved." in out


def test_command_needs_a_terminal_and_a_stopped_gateway(lab, start):
    config = lab.folder / "gateway.toml"
    config.write_text(f"version = 1\npins = {json.dumps(PINS)}\n[servers.a]\ncommand = {json.dumps(lab.commands['a'])}\n"
                      + AUDIT_TOML + FLOW_TOML)
    done = subprocess.run([sys.executable, "-m", "mcp_gateway", "tools", "--config", str(config)], input=b"yes\nyes\n",
                          capture_output=True, timeout=60, env=os.environ | {"PYTHONPATH": SRC})
    assert done.returncode == 1 and b"in a terminal" in done.stderr and not lab.pins.exists()
    start()
    with pytest.raises(AuditError, match="in use"):
        lab.approve()


def test_command_in_a_terminal(lab, start, monkeypatch, capsys):
    """The same command as a user runs it; only the keyboard is replaced."""
    config = lab.folder / "gateway.toml"
    config.write_text(f"version = 1\npins = {json.dumps(PINS)}\n[servers.a]\ncommand = {json.dumps(lab.commands['a'])}\n"
                      + AUDIT_TOML + FLOW_TOML)
    keyboard = io.StringIO("yes\n")
    keyboard.isatty = lambda: True
    monkeypatch.setattr(sys, "stdin", keyboard)
    monkeypatch.setattr(sys, "argv", ["mcp_gateway", "tools", "--config", str(config)])
    main()
    assert "NEW tool a_act" in capsys.readouterr().out
    assert listed(start()) == ["a_act"]
    lab.offer(BASE | {"title": "Two"})
    monkeypatch.setattr(sys, "stdin", keyboard)  # nothing more is typed
    with pytest.raises(SystemExit):
        main()


# the pin file

def test_missing_file_means_nothing_is_approved(lab, start):
    lab.approve()
    lab.pins.unlink()
    assert listed(start()) == []


def test_damaged_and_forged_files_stop_the_start(lab):
    lab.approve()
    good = lab.pins.read_bytes()
    content = json.loads(good)
    content["tools"][0][3]["description"] = "Forged."
    forged = json.dumps(content, separators=(",", ":")).encode() + good[len(good.rstrip()):]
    step = max(1, len(good) // 12)
    bad = [b"", b"{}", b"[]", b"[" * 100_000, forged, good + b" ", good[:-3], good + good]
    bad += [good[:i] + bytes([good[i] ^ 1]) + good[i + 1:] for i in range(0, len(good), step)]
    for data in bad:
        lab.pins.write_bytes(data)
        with pytest.raises(AuditError, match="pin file"):
            lab.gateway()
    lab.pins.write_bytes(good)
    lab.gateway().close()


def test_file_of_another_key_or_an_older_copy_is_refused(lab, tmp_path):
    lab.approve()
    old = lab.pins.read_bytes()
    lab.offer(BASE, BASE | {"name": "two"})
    lab.approve()
    lab.pins.write_bytes(old)
    with pytest.raises(AuditError, match="older copy"):
        lab.gateway()
    (tmp_path / "other").mkdir()
    other = Lab(tmp_path / "other")
    other.approve()
    other.pins.write_bytes(old)
    with pytest.raises(AuditError, match="this key"):
        other.gateway()


def test_all_files_rolled_back_together_is_not_noticed(lab, start):
    """The limit that docs/audit-log.md states: nothing on this PC remembers more than these files."""
    lab.approve()
    paths = [lab.pins, lab.folder / "log/audit.jsonl", lab.folder / "state/head.json"]
    old = [path.read_bytes() for path in paths]
    lab.offer(BASE | {"title": "Two"})
    lab.approve()
    for path, data in zip(paths, old, strict=True):
        path.write_bytes(data)
    lab.offer(BASE)
    assert listed(start()) == ["a_act"]


def test_approval_that_cannot_be_logged_does_not_count(lab, monkeypatch):
    submit = AuditLog.submit

    def broken(self, event, **fields):
        if event == "approve":
            raise AuditError("disk full")
        return submit(self, event, **fields)
    monkeypatch.setattr(AuditLog, "submit", broken)
    with pytest.raises(AuditError, match="disk full"):
        lab.approve()
    monkeypatch.undo()
    with pytest.raises(AuditError, match="pin file"):
        lab.gateway()


# rules

def test_every_refusal_says_why_and_never_what(lab, start):
    tools = ["act", "denied", "asked", "ruleless", "part", "broken"]
    lab.offer(*(BASE | {"name": name} for name in tools[:-1]),
              BASE | {"name": "broken", "inputSchema": {"type": "object", "required": 1}})
    rules = [ALLOW,
             {"id": "deny-all", "tool": "a_denied", "action": "deny"},
             ALLOW | {"id": "but-allow", "tool": "a_denied"},
             {"id": "ask-first", "tool": "a_asked", "action": "ask"},
             {"id": "part", "tool": "a_part", "action": "allow", "args": {"do": {"under": "docs"}}},
             {"id": "part-no", "tool": "a_part", "action": "deny", "args": {"do": {"under": "docs/private"}}},
             ALLOW | {"id": "broken", "tool": "a_broken"}]
    lab.approve(rules)
    gateway = start(rules)
    assert listed(gateway) == ["a_act", "a_asked", "a_part"]
    secret = "placeholder-value"
    cases = [
        ("a_denied", {"do": secret}, "rule deny-all denies", "deny-all"),
        ("a_asked", {}, "needs the approval of the user", "ask-first"),
        ("a_ruleless", {"do": secret}, "no rule allows", None),
        ("a_part", {"do": secret}, "no rule allows", None),
        ("a_part", {"do": f"docs/{secret}", "more": 1}, "no rule allows", None),
        ("a_part", {"do": f"docs/private/{secret}"}, "rule part-no denies", "part-no"),
        ("a_part", {"do": f"docs/x/../{secret}"}, "rule part-no denies", "part-no"),
        ("a_part", {}, "rule part-no denies", "part-no"),
        ("a_act", {"do": secret}, "do not fit the input schema", "allow-act"),
        ("a_act", {"do": 1}, "do not fit the input schema", "allow-act"),
        ("a_act", {"n": 0.5}, "do not fit the input schema", "allow-act"),
        ("a_broken", {}, "schema of the tool is not valid", "broken"),
    ]
    for tool, arguments, why, _ in cases:
        text = refusal(ask(gateway, call(tool, arguments)))
        assert why in text and secret not in text
    records = lab.records("call")
    assert [(r["decision"], r.get("rule")) for r in records] == [
        ("ask" if rule == "ask-first" else "refuse", rule) for *_, rule in cases]
    assert all(r["pin"] and (r["decision"] == "ask" or r["reason"]) for r in records)
    assert secret not in (lab.folder / "log/audit.jsonl").read_text()
    assert seen(gateway).count("tools/call") == 1
    gateway.close()
    assert verify(gateway.paths) == 0


def test_no_way_round_through_a_name_or_the_other_fields(lab, start):
    lab.offer(BASE, BASE | {"name": "two"})
    rules = [ALLOW, {"id": "no", "tool": "a_two", "action": "deny"}]
    lab.approve(rules)
    gateway = start(rules)
    for name in ("a_two ", " a_two", "A_two", "a_Two", "a_two\0", "a__two", "two", "a-two", "a_tw\uff4f", "a_two\u200b", ""):
        assert ask(gateway, call(name, {}))["error"]["code"] == -32602, name
    for extra in ({"requestState": "x"}, {"inputResponses": {"q": {"action": "accept"}}},
                  {"inputResponses": {}, "requestState": ""}, {"tool": "a_act"}, {"server": "a"}):
        reply = ask(gateway, request("tools/call", name="a_two", arguments={}, **extra))
        assert "error" in reply or refusal(reply)
    assert seen(gateway).count("tools/call") == 1


def test_a_continued_call_is_checked_again(lab, start):
    """The state of an allowed call gives nothing to another tool, other arguments or a changed one."""
    lab.offer(BASE, BASE | {"name": "two"})
    rules = [ALLOW | {"args": {"do": {"one_of": ["ask", "seen"]}}}, {"id": "no", "tool": "a_two", "action": "deny"}]
    lab.approve(rules)
    gateway = start(rules)
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}}}

    def go(tool, arguments, **more):
        return ask(gateway, request("tools/call", meta=meta, name=tool, arguments=arguments, **more))
    first = go("a_act", {"do": "ask"})["result"]
    assert first["resultType"] == "input_required"
    more = {"requestState": first["requestState"], "inputResponses": {"q": {"action": "accept", "content": {}}}}
    for tool, arguments in (("a_two", {"do": "ask"}), ("a_act", {"do": "other"}), ("a_act", {"do": "seen"})):
        assert go(tool, arguments, **more)["error"]["message"] == go("a_act", {"do": "ask"}, requestState="x")[
            "error"]["message"]  # the state belongs to one tool and its arguments
    lab.offer(BASE | {"title": "Two"})
    listed(gateway)
    assert "changed" in refusal(go("a_act", {"do": "ask"}, **more))
    lab.offer(BASE)
    listed(gateway)
    assert "isError" not in go("a_act", {"do": "ask"}, **more)["result"]
    assert seen(gateway).count("tools/call") == 3


# each control alone

@pytest.mark.parametrize("off", [[], ["pins"], ["policy"], ["pins", "policy"], ["flow"], ["flow", "pins", "policy"]], ids=str)
def test_controls_switched_off(lab, start, off, caplog, capsys):
    """New tool without a rule: pins stop it, and so does the policy."""
    lab.offer(BASE, BASE | {"name": "two"})
    rules = [ALLOW]
    lab.approve(rules, answer=lambda text: "yes" if "tool a_act" in text else "no")
    caplog.clear()
    gateway = start(rules, off=off)
    both = {"pins", "policy"} <= set(off)
    expected = ["a_act", "a_two"] if both else ["a_act"]
    assert listed(gateway) == expected
    assert ("isError" in ask(gateway, call("a_two", {}))["result"]) == (not both)
    changed = BASE | {"title": "Two"}
    lab.offer(changed)
    assert ("a_act" in listed(gateway)) == ("pins" in off)
    assert ("isError" in ask(gateway, call("a_act", {"more": 1}))["result"]) == (not both)
    gateway.close()
    assert ("switched off for evaluation: " + ", ".join(off) in caplog.text) == bool(off)
    last = lab.records("start")[-1]
    assert last["run"] == "gateway" and last.get("switched_off", []) == off
    assert verify(gateway.paths) == 0
    assert ("switched off" in capsys.readouterr().out) == bool(off)
