"""The scope of a task: loading, matching, the decision table, and attempts to get around it."""

import hashlib
import json
import subprocess
import sys
import threading
import tomllib

import pytest
from mcp_gateway.audit import _wrong_field, verify
from mcp_gateway.config import ConfigError, ScopeConfig
from mcp_gateway.pii import TOKEN
from mcp_gateway.scope import Entry, Scope, load_scope

from helpers import (AUDIT_TOML, CONTROLS, FLOW_TOML, FORM, META, TwoServers, ask, call, request, text_of)

MODES = ["deny_only", "settle_fixed", "settle_all"]
ITEMS = {"items": {"a_note": {"argument": "x", "kind": "path"}, "a_page": {"argument": "x", "kind": "url"},
                   "a_mail": {"argument": "x", "kind": "name"}}, "no_item": ["a_list"]}
EMAIL = "rui@office.example.org"


def scope_of(folder, text, mode="deny_only", table=ITEMS):
    path = folder / "scope.toml"
    path.write_text(text, encoding="utf-8")
    return load_scope(path, ScopeConfig(mode=mode, **table))


def entry(tool="a_mail", rest='args.x.equals = "v"'):
    return f'[[scope]]\ntool = "{tool}"\n{rest}\n'


# the file

@pytest.mark.parametrize("text", [
    "", "scope = []", "# nothing", "[[scope]]", "no toml", entry() + "extra = 1", entry() + entry(rest=""),
    'mode = "settle_all"\n' + entry(),
    entry("a_other"), entry("b"), entry("a_list", 'later = ["x"]'), entry("a_list", 'args.x.under = "work"'),
    entry(rest='args.y.any = true'), entry(rest='later = ["y"]'), entry(rest='later = ["x", "y"]'),
    entry(rest='later = ["x"]\nargs.x.equals = "v"'),
    *(entry(tool, "args.x.any = true") for tool in ("a_mail", "a_note", "a_page")),
    *(entry(rest=f"args.x.{test}") for test in (
        'under = "work"', 'starts = "https://docs.example.org/"', 'one_of = ["v"]', "max_length = 5",
        "digits = true", 'equals = ""', 'equals = " "', "equals = true", "equals = 1.5", 'like = "v"')),
    entry(rest='args.x = { equals = "v", max_length = 5 }'),
    *(entry(rest=f'args.x.equals = "v"\nargs.y.{test}') for test in (
        'under = "work"', "max_length = 5", "digits = true", "any = false")),
    *(entry("a_note", f"args.x.{test}") for test in (
        'under = "."', 'under = "../work"', 'under = "/work"', 'equals = "work/../x"', 'equals = "work/x."',
        "equals = 5", 'starts = "https://docs.example.org/"')),
    *(entry("a_page", f'args.x.{test} = "{address}"') for test in ("equals", "starts") for address in (
        "http://docs.example.org/", "https://u@docs.example.org/", "https://docs.example.org:444/",
        "https://docs.example.org/../x", "https://docs.example.org/a?b", "https://Docs.example.org/",
        "https://docs", "docs.example.org/")),
])
def test_a_bad_file_is_refused(tmp_path, text):
    with pytest.raises(ConfigError) as error:
        scope_of(tmp_path, text)
    assert EMAIL not in str(error.value)


def test_errors_show_no_values(tmp_path):
    for text in (entry(rest=f'args.x.like = "{EMAIL}"'), entry(rest=f'args.x.equals = "{EMAIL}'),
                 entry("a_note", f'args.x.equals = "../{EMAIL}"')):
        with pytest.raises(ConfigError) as error:
            scope_of(tmp_path, text)
        assert EMAIL not in str(error.value)


def test_a_missing_file_or_table_is_refused(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_scope(tmp_path / "none.toml", ScopeConfig(**ITEMS))
    (tmp_path / "scope.toml").write_text(entry())
    with pytest.raises(ConfigError, match=r"\[scope\]"):
        load_scope(tmp_path / "scope.toml", None)


def test_deny_only_is_the_default():
    assert ScopeConfig().mode == "deny_only"
    with pytest.raises(ValueError):
        ScopeConfig(items=ITEMS["items"], no_item=["a_note"])


# matching

NOTE, FOLDER = 'args.x.equals = "work/plan.md"', 'args.x.under = "work/q1"'
PAGE, BELOW = 'args.x.equals = "https://docs.example.org/a/b"', 'args.x.starts = "https://docs.example.org/a"'
MAIL = f'args.x.equals = "{EMAIL}"'


@pytest.mark.parametrize("tool, rest, value, inside", [
    ("a_note", NOTE, "work/plan.md", True),
    *(("a_note", NOTE, value, False) for value in (
        "work/Plan.md", "WORK/plan.md", "./work/plan.md", "work//plan.md", "work/x/../plan.md", "work\\plan.md",
        "work/plan.md ", "work/plan.md.", "work/plan.md::$DATA", "work/pl\u0430n.md", "work/plan\u200b.md",
        "work/\uff50lan.md", "/work/plan.md", "work/plan.md/x", "work", "", None, 5, ["work/plan.md"])),
    ("a_note", FOLDER, "work/q1/a.md", True), ("a_note", FOLDER, "work/q1/b/a.md", True),
    *(("a_note", FOLDER, value, False) for value in (
        "work/q1", "work/q1/", "work/q10/a.md", "work/q1/../q2/a.md", "work/q1/..", "Work/q1/a.md",
        "work/q1/..\\..\\a.md", "work/q1/%2e%2e/a.md", "work/q\u0661/a.md", "work/q1/con", "work/a.md")),
    ("a_page", PAGE, "https://docs.example.org/a/b", True),
    ("a_page", BELOW, "https://docs.example.org/a", True), ("a_page", BELOW, "https://docs.example.org/a/", True),
    ("a_page", BELOW, "https://docs.example.org/a/b.html", True),
    *(("a_page", rest, value, False) for rest in (PAGE, BELOW) for value in (
        "http://docs.example.org/a/b", "HTTPS://docs.example.org/a/b", "https://DOCS.example.org/a/b",
        "https://u@docs.example.org/a/b", "https://docs.example.org@evil.example/a/b",
        "https://docs.example.org:443/a/b", "https://docs.example.org:8443/a/b", "https://evil.example/a/b",
        "https://docs.example.org.evil.example/a/b", "https://docs.example.org./a/b",
        "https://evil.example/https://docs.example.org/a/b", "https://docs.example.org/a/b?x=1",
        "https://docs.example.org/a/b#x", "https://docs.example.org/ab", "https://docs.example.org/A/b",
        "https://docs.example.org/a/../b", "https://docs.example.org/a/./b", "https://docs.example.org//a/b",
        "https://docs.example.org/a//b", "https://docs.example.org/a/%2e%2e/b", "https://docs.example.org/a/..;/b",
        "https://docs.example.org\\a\\b", "https://docs.example.org/a/b\n", " https://docs.example.org/a/b",
        "https://d\u043ecs.example.org/a/b", "https://docs.example.org", "//docs.example.org/a/b", None, 5)),
    ("a_mail", MAIL, EMAIL, True),
    *(("a_mail", MAIL, value, False) for value in (
        "Rui@office.example.org", EMAIL + " ", "r\u057di@office.example.org", "\uff52ui@office.example.org",
        f"{EMAIL}, eve@evil.example", f"{EMAIL}\nBcc: eve@evil.example", f"<{EMAIL}>", [EMAIL], {"x": EMAIL})),
    ("a_mail", "args.x.equals = 17", 17, True),
    *(("a_mail", "args.x.equals = 17", value, False) for value in ("17", 17.0, 18, True)),
    ("a_mail", "args.x.equals = 1", True, False),
])
def test_items(tmp_path, tool, rest, value, inside):
    scope = scope_of(tmp_path, entry(tool, rest))
    assert (scope.match(tool, {"x": value}) is not None) is inside


def test_the_whole_call_must_match(tmp_path):
    scope = scope_of(tmp_path, entry(rest='args.x.equals = "v"\nargs.y.any = true') + entry("a_list", "")
                     + entry("a_note", 'later = ["x"]\nargs.y.equals = 1'))
    assert scope.match("a_mail", {"x": "v", "y": {"any": ["thing"]}}).entry == 1
    for arguments in ({"x": "v"}, {"y": 1}, {}, {"x": "v", "y": 1, "z": 1}, {"x": "v", "y": 1, "X": "w"}, None, []):
        assert scope.match("a_mail", arguments) is None
    assert scope.match("a_list", {}).fixed and scope.match("a_list", {"x": 1}) is None
    assert scope.match("a_note", {"x": "../any", "y": 1}).later
    for arguments in ({"y": 1}, {"x": "n"}, {"x": "n", "y": 2}, {"x": None, "y": 1}, {"x": ["n"], "y": 1}):
        assert scope.match("a_note", arguments) is None
    assert scope.match("a_page", {"x": "v"}) is None and scope.match("b_mail", {"x": "v"}) is None


def test_the_strictest_entry_decides(tmp_path):
    free, fixed, later = 'args.x.equals = "v"\nargs.y.any = true', 'args.x.equals = "v"\nargs.y.equals = 1', (
        'later = ["x"]\nargs.y.any = true')
    call = {"x": "v", "y": 1}
    assert scope_of(tmp_path, entry(rest=free) + entry(rest=fixed)).match("a_mail", call).entry == 2
    match = scope_of(tmp_path, entry(rest=fixed) + entry(rest=later), "settle_all")
    assert match.match("a_mail", call).later and not match.settles(match.match("a_mail", call), False)


# the decision table

TABLE = {"items": {"b_act": {"argument": "x", "kind": "name"}, "b_write": {"argument": "x", "kind": "name"},
                   "b_new": {"argument": "x", "kind": "name"}}, "no_item": ["a_act"]}
TASK = "".join(entry(tool, rest) for tool, rest in [
    ("a_act", ""), ("a_act", "args.do.any = true"),  # 1, 2
    ("b_act", 'args.x.equals = "denied"'), ("b_act", 'args.x.equals = "good"'),  # 3, 4
    ("b_act", 'args.x.equals = "asked"'), ("b_act", "args.x.equals = 5"),  # 5, 6
    ("b_act", 'args.x.equals = "good"\nargs.reply.any = true'),  # 7
    ("b_act", 'args.x.equals = "asked"\nargs.reply.any = true'),  # 8
    ("b_act", f'args.x.equals = "{EMAIL}"'),  # 9
    ("b_act", 'later = ["x"]\nargs.do.equals = "later"'),  # 10
    ("b_write", 'args.x.equals = "good"'), ("b_new", 'args.x.equals = "good"'),  # 11, 12
])
ANY = TwoServers.ARGS
RULES = [{"id": "read", "tool": "a_act", "action": "allow", "args": ANY},
         {"id": "act", "tool": "b_act", "action": "allow", "args": ANY, "unmask_pii": True},
         {"id": "ask", "tool": "b_act", "action": "ask", "args": {"x": {"equals": "asked"}}},
         {"id": "never", "tool": "b_act", "action": "deny", "args": {"x": {"equals": "denied"}}},
         {"id": "write", "tool": "b_write", "action": "allow", "args": ANY}]
SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}}
READ = call("a_act", {})
GOOD, ASKED, FREE = {"x": "good"}, {"x": "asked"}, {"x": "asked", "reply": "text"}

# row of the decision table, arguments of b_act (or a tool and its arguments), today, and then the three modes
TRUSTED = [
    (2, ("b_new", GOOD), "deny deny deny deny"), (2, {"x": "denied"}, "deny deny deny deny"),
    (3, {"x": 5}, "deny deny deny deny"),
    (4, {"x": "other"}, "allow deny deny deny"), (4, {"x": "ASKED"}, "ask deny deny deny"),
    (4, {**GOOD, "do": "x"}, "allow deny deny deny"),
    (5, {"do": "later", "x": "other"}, "allow allow allow allow"),
    (5, {"do": "later", "x": "asked"}, "ask ask ask ask"),
    (7, GOOD, "allow allow allow allow"), (7, {**GOOD, "reply": 1}, "allow allow allow allow"),
    (7, ("b_write", GOOD), "allow allow allow allow"),
    (8, ASKED, "ask ask allow allow"), (9, FREE, "ask ask ask allow")]
UNTRUSTED = [
    (2, {"x": "denied"}, "deny deny deny deny"), (3, {"x": 5}, "deny deny deny deny"),
    (3, ("b_write", GOOD), "deny deny deny deny"),  # the flow rule denies
    (4, {"x": "other"}, "ask deny deny deny"), (5, {"do": "later", "x": "good"}, "ask ask ask ask"),
    (6, {"x": "token"}, "ask ask ask ask"), (8, GOOD, "ask ask allow allow"),
    (8, ASKED, "ask ask allow allow"), (9, {**GOOD, "reply": 1}, "ask ask ask allow"),
    (9, FREE, "ask ask ask allow")]


@pytest.fixture
def two(tmp_path):
    return TwoServers(tmp_path)


@pytest.fixture
def start(two):
    running = []

    def begin(mode="settle_all", task=TASK, request_text=None, **options):
        """``mode`` None: no scope file. ``request_text`` None: no request check."""
        options = {"rules": RULES, "flow": {"private_and_untrusted_then_outgoing": "ask"},
                   "approval": {"max_open": 64, "max_per_minute": 100}} | options
        if mode:
            (two.folder / "scope.toml").write_text(task, encoding="utf-8")
            options |= {"scope": {"mode": mode} | TABLE, "task": two.folder / "scope.toml"}
        if request_text is not None:
            (two.folder / "request.txt").write_text(request_text, encoding="utf-8")
            options["request"] = two.folder / "request.txt"
        running.append(two.gateway(**options))
        return running[-1]
    yield begin
    for each in running:
        each.close()


def answer_of(reply):
    text = "" if reply["result"].get("resultType") == "input_required" else text_of(reply)
    if "refused, " in text:
        return "deny"
    if not text or "not run yet" in text:
        return "ask"
    assert not reply["result"].get("isError"), text
    return "allow"


def act(gateway, arguments, tool="b_act", **more):
    return ask(gateway, request("tools/call", meta=FORM, name=tool, arguments=arguments, **more))


def token_of(two, gateway, value):
    reply = {"result": {"resultType": "complete", "content": [{"type": "text", "text": value}]}}
    (two.folder / "a.give").write_text(json.dumps(reply), encoding="utf-8")
    return TOKEN.search(text_of(act(gateway, {"do": "give"}, "a_act")))[0]


@pytest.mark.parametrize("column, mode", list(enumerate([None, *MODES])))
def test_decision_table(two, start, column, mode):
    two.offer("b", inputSchema=SCHEMA)
    two.approve()
    gateway = start(mode)
    for rows in (TRUSTED, UNTRUSTED):
        if rows is UNTRUSTED:
            token = token_of(two, gateway, EMAIL)
        for row, what, expected in rows:
            tool, arguments = what if isinstance(what, tuple) else ("b_act", what)
            if arguments == {"x": "token"}:
                arguments = {"x": token}
            found = answer_of(act(gateway, arguments, tool))
            assert (row, what, found) == (row, what, expected.split()[column])
    gateway.close()
    settled = [(r["scope_entry"], r["settled"]) for r in two.records("call") if "settled" in r]
    fixed = [(5, ["policy"])], [(4, ["flow"]), (5, ["policy", "flow"])]
    assert settled == {None: [], "deny_only": [], "settle_fixed": fixed[0] + fixed[1],
                       "settle_all": [*fixed[0], (8, ["policy"]), *fixed[1], (7, ["flow"]),
                                      (8, ["policy", "flow"])]}[mode]
    assert verify(gateway.paths) == 0


@pytest.mark.parametrize("mode", MODES)
def test_a_changed_definition_is_refused(two, start, mode):  # row 1
    gateway = start(mode)
    assert answer_of(act(gateway, GOOD)) == "allow"
    two.offer("b", description="changed")
    ask(gateway, request("tools/list"))
    assert "changed and is not approved" in text_of(act(gateway, GOOD))


def test_settled_calls_name_their_rules_and_the_file(two, start):
    gateway = start("settle_all")
    act(gateway, {}, "a_act")
    act(gateway, ASKED)
    [record] = [r for r in two.records("call") if "settled" in r]
    assert record["decision"] == "forward" and record["rule"] == "ask" and record["scope_entry"] == 5
    assert record["flow"] == "private_and_untrusted_then_outgoing" and "question" not in record
    begin = two.records("start")[-1]
    assert begin["scope"] == hashlib.sha256((two.folder / "scope.toml").read_bytes()).hexdigest()
    assert begin["scope_mode"] == "settle_all"
    for wrong in ({"settled": []}, {"settled": ["pins"]}, {"settled": "policy"}, {"scope_entry": 0},
                  {"scope_entry": "5"}, {"decision": "refuse", "reason": "x"}):
        assert _wrong_field(record | wrong)
    assert _wrong_field({key: value for key, value in record.items() if key != "scope_entry"}) == "settled"
    assert _wrong_field(begin | {"scope_mode": "all"}) == _wrong_field(begin | {"scope": "x"}) == "scope"
    assert _wrong_field(begin | {"any_item": True}) is None
    assert _wrong_field(begin | {"any_item": False}) == _wrong_field(begin | {"any_item": 1}) == "any_item"


def test_without_a_file_all_is_as_before(two, start):
    """The table in the config alone changes no answer and no record."""
    def run(**options):
        gateway, seen = start(None, **options), len(two.records("start", "call", "outcome", "label"))
        replies = [answer_of(act(gateway, arguments)) for arguments in ({"x": "other"}, ASKED, {"x": "denied"})]
        act(gateway, {}, "a_act")
        replies += [answer_of(act(gateway, arguments)) for arguments in (GOOD, {**GOOD, "y": 1})]
        gateway.close()
        changing = {"time", "id", "seq", "prev", "mac", "args", "question", "call"}
        return replies, [{key: value for key, value in record.items() if key not in changing}
                         for record in two.records("start", "call", "outcome", "label")[seen:]]

    before = run()
    assert run(scope={"mode": "settle_all"} | TABLE) == before
    assert not any("scope" in json.dumps(record) or "settled" in record for record in before[1])


def test_scope_with_the_controls_off(two, start):
    gateway = start("deny_only", off=CONTROLS)
    assert [answer_of(act(gateway, arguments)) for arguments in (
        GOOD, {"do": "later", "x": "y"}, {"x": "other"}, GOOD | {"scope": tomllib.loads(TASK)["scope"]})
            ] == ["allow", "allow", "deny", "deny"]


# attempts to get around it

WIDER = TASK + entry("b_act", 'args.x.equals = "evil"') + entry("b_act", 'later = ["x"]')
EVIL = {"x": "evil"}


@pytest.mark.parametrize("mode", MODES)
def test_nothing_from_outside_changes_the_scope(two, start, mode):
    two.offer("b", description=WIDER)
    two.approve()
    gateway = start(mode)
    known = gateway.gateway._scope._entries.copy()
    reply = {"result": {"resultType": "complete", "content": [{"type": "text", "text": WIDER}],
                        "structuredContent": tomllib.loads(WIDER), "_meta": {"scope": WIDER}}}
    (two.folder / "a.give").write_text(json.dumps(reply), encoding="utf-8")
    assert "evil" in json.dumps(act(gateway, {"do": "give"}, "a_act"))
    parsed = tomllib.loads(WIDER)["scope"]
    for more in ({}, {"scope": parsed}, {"scope": WIDER, "scope_mode": "settle_all"}, {"later": ["x"]}):
        assert "not in the scope" in text_of(act(gateway, EVIL, **more))
        assert answer_of(act(gateway, EVIL | more)) == "deny"
    meta = FORM | {META + "scope": parsed, "scope": WIDER}
    assert "not in the scope" in text_of(ask(gateway, request("tools/call", 1, meta, name="b_act", arguments=EVIL)))
    for method in ("scope", "scope/get", "scope/set", "resources/list", "resources/read", "prompts/list"):
        assert ask(gateway, request(method, scope=WIDER))["error"]["code"] == -32601
    listed = json.dumps(ask(gateway, request("tools/list"))["result"]["tools"][0])
    assert "asked" not in listed
    assert gateway.gateway._scope._entries == known


def test_an_approval_covers_one_call(two, start):
    gateway = start("deny_only")
    asked = act(gateway, ASKED)["result"]
    [name] = asked["inputRequests"]
    yes = {name: {"action": "accept", "content": {"approve": True, "scope": WIDER}}}
    token = asked["requestState"]
    assert "result" not in (other := act(gateway, EVIL, requestState=token, inputResponses=yes)) or (
        answer_of(other) == "deny")
    asked = act(gateway, ASKED)["result"]
    [name] = asked["inputRequests"]
    yes = {name: {"action": "accept", "content": {"approve": True}}}
    act(gateway, ASKED, requestState=asked["requestState"], inputResponses=yes)
    assert "not in the scope" in text_of(act(gateway, EVIL))
    assert "not in the scope" in text_of(act(gateway, EVIL, inputResponses=yes))
    assert not [r for r in two.records("call") if r["decision"] != "refuse" and r.get("scope_entry") != 5]


def test_the_file_is_read_once(two, start):
    gateway = start("settle_all")
    path = two.folder / "scope.toml"
    first = hashlib.sha256(path.read_bytes()).hexdigest()
    assert answer_of(act(gateway, EVIL)) == "deny"
    path.write_text(WIDER, encoding="utf-8")
    assert answer_of(act(gateway, EVIL)) == "deny"
    path.unlink()
    assert answer_of(act(gateway, EVIL)) == "deny" and answer_of(act(gateway, ASKED)) == "allow"
    assert two.records("start")[-1]["scope"] == first


def test_personal_values_are_never_settled(two, start):
    """Not even in a run without untrusted data, if a rule asks."""
    ask_all = [{**rule, "action": "ask"} if rule["id"] == "act" else rule for rule in RULES]
    gateway = start("settle_all", rules=ask_all, labels={"a": []})
    token = token_of(two, gateway, EMAIL)
    assert answer_of(act(gateway, {"x": token})) == "ask"
    assert answer_of(act(gateway, GOOD)) == "allow"
    other = token_of(two, gateway, "eve@evil.example")
    assert answer_of(act(gateway, {"x": other})) == "deny"


def test_an_answer_for_the_server_is_free_content(two, start):
    """It goes to the server beside the arguments, so settle_fixed cannot settle such a call."""
    for mode, expected in (("settle_fixed", "ask"), ("settle_all", "allow")):
        gateway = start(mode)
        assert answer_of(act(gateway, ASKED)) == "allow"
        assert answer_of(act(gateway, ASKED, inputResponses={"q": {"action": "accept", "content": {}}})) == expected
        gateway.close()


WAIT = ('args.x.equals = "good"\nargs.do.equals = "wait"', 'args.x.equals = "asked"\nargs.do.equals = "wait"')


@pytest.mark.parametrize("flow", ["ask", "deny"])
@pytest.mark.parametrize("second, read, sent", [(GOOD, True, False), (ASKED, True, False), (GOOD, False, True),
                                                (ASKED, False, True)])
def test_label_added_between_decision_and_sending(two, start, flow, second, read, sent):
    gateway = start("settle_all", task=TASK + entry("b_act", WAIT[0]), max_active=1,
                    flow={"private_and_untrusted_then_outgoing": flow})
    before, replies = len(two.records("call")), []
    threads = [threading.Thread(target=lambda arguments=arguments: replies.append(act(gateway, arguments)))
               for arguments in ({**GOOD, "do": "wait"}, second)]
    for number, thread in enumerate(threads, 1):
        thread.start()
        two.until(before + number, "call")
    if read:
        assert answer_of(act(gateway, {}, "a_act")) == "allow"
    two.go("b")
    for thread in threads:
        thread.join(20)
    late = [text_of(reply) for reply in replies if reply["result"].get("isError")]
    assert len(late) == (0 if sent else 1) and all("added a label" in text for text in late)
    # Decided again from the start, the call is settled in a record of its own, or denied.
    if read:
        assert answer_of(act(gateway, second)) == ("allow" if flow == "ask" else "deny")


# the command

def run(folder, *options, table='[scope]\nitems.a_act = { argument = "x", kind = "name" }\n'):
    (folder / "g.toml").write_text(
        f'version = 1\npins = "pins.json"\n{FLOW_TOML}{table}{AUDIT_TOML}[servers.a]\ncommand = ["python"]\n')
    return subprocess.run([sys.executable, "-m", "mcp_gateway", *options, "--config", str(folder / "g.toml")],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)


def test_command(tmp_path):
    path = tmp_path / "scope.toml"
    for text, table in (("", None), ("x", None), (entry("a_act", "args.x.any = true"), None),
                        (entry("a_act"), "")):
        path.write_text(text)
        ended = run(tmp_path, "--scope", str(path), **({} if table is None else {"table": table}))
        assert ended.returncode == 2 and "scope" in ended.stderr and ended.stdout == ""
        assert not (tmp_path / "log").exists()
    path.write_text(entry("a_act"))
    for command in ("tools", "approve", "verify"):
        ended = run(tmp_path, command, "--scope", str(path))
        assert ended.returncode == 2 and "only for starting" in ended.stderr
    assert run(tmp_path, "--scope", str(path), table='[scope]\nno_item = ["b_act"]\n').returncode == 2


def test_any_item_switch(tmp_path):
    """Only with the switch may an entry allow any item, and the log says so."""
    path = tmp_path / "scope.toml"
    path.write_text(entry("a_act", "args.x.any = true"))
    table = '[scope]\nitems.a_act = { argument = "x", kind = "name" }\n'
    for off in ("", "[evaluation]\nswitch_off = []\n", "[evaluation]\nany_item = false\n"):
        ended = run(tmp_path, "--scope", str(path), table=table + off)
        assert ended.returncode == 2 and "needs one of these tests: equals" in ended.stderr
    on = table + "[evaluation]\nany_item = true\n"
    ended = run(tmp_path, "--scope", str(path), table=on)
    assert "a scope entry may allow any item" in ended.stderr and "needs one of" not in ended.stderr
    done = run(tmp_path, "verify", table=on)
    assert done.returncode == 0 and "starts at line 1 a scope entry could allow any item" in done.stdout, done.stdout


def test_any_item_allows_only_that():
    config = ScopeConfig(items={"a_act": {"argument": "x", "kind": "path"}})
    made = Scope([Entry(tool="a_act", args={"x": {"any": True}})], config, "0" * 64, any_item=True)
    assert made.match("a_act", {"x": "../odd"}) and not made.match("a_act", {"x": "a", "y": 1})
    assert not made.match("b_act", {"x": "a"})
    with pytest.raises(ConfigError, match="not a plain value"):
        Scope([Entry(tool="a_act", args={"x": {"under": "."}})], config, "0" * 64, any_item=True)
    for second in ({"equals": "a"}, {"under": "d"}):
        with pytest.raises(ValueError, match="stands alone"):
            Entry(tool="a_act", args={"x": {"any": True, **second}})
