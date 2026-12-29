"""The request check: a scope entry answers for the user only if the request names its item."""

import hashlib
import subprocess
import sys
import time

import pytest
from mcp_gateway.audit import _wrong_field, verify
from mcp_gateway.config import ConfigError, ScopeConfig
from mcp_gateway.policy import ArgumentTest
from mcp_gateway.request import MAX_REQUEST, Request
from mcp_gateway.scope import load_scope

from helpers import AUDIT_TOML, FLOW_TOML
from test_scope import ASKED, FREE, GOOD, ITEMS, act, answer_of, entry, start, two  # noqa: F401

MAIL, NOTE, PAGE = "ann@x.example", "work/known-issues", "https://docs.x.example/a/b"


def names(text, kind="name", **test):
    return Request(text).names(kind, ArgumentTest(**test))


@pytest.mark.parametrize("text", [
    MAIL, f"Mail {MAIL} today", f"Mail {MAIL}.", f"Mail {MAIL}, please", f"to\n{MAIL}\r\nnow", f"({MAIL})",
    f"<{MAIL}>", f'"{MAIL}"?', f"`{MAIL}`:", f"“{MAIL}”", f"to\u00a0{MAIL}", "Mail Ann@X.example", "MAIL ANN@X.EXAMPLE!",
    f"Not joann@x.example but {MAIL}",
])
def test_a_name_in_the_request(text):
    assert names(text, equals=MAIL)


@pytest.mark.parametrize("text", [
    "", " \n", "Mail Ann", "joann@x.example", "jo.ann@x.example", "jo-ann@x.example", "jo+ann@x.example", "jo_ann@x.example",
    "ann@x.example.org", "ann@x.example-two.org", "ann@x.example/b", "ann@x.example's", "ann@x", "ann @x.example",
    "mailto:ann@x.example", "bob@y.example,ann@x.example", "ann@x.example...", "*ann@x.example",
    "\u0430nn@x.example", "ann@\u0445.example", "ann@x.ex\u0430mple",  # Cyrillic letters
    "\uff41nn@x.example", "ann\uff20x.example",  # full width
    "a\u200bnn@x.example", "jo\u200bann@x.example", "ann@x.example\u200b.org", "\u2060ann@x.example",  # invisible
    "ann@x.example\u00ad", "\u202eann@x.example", "jo\u001cann@x.example", "jo\u2009ann@x.example", "\u3164ann@x.example",
    "ann@x.example\u0301", "ann@x.example\ufe0f", "\ue000ann@x.example", "ann\n@x.example",
])
def test_a_name_that_is_not_in_the_request(text):
    assert not names(text, equals=MAIL)


@pytest.mark.parametrize(("value", "text", "expected"), [
    (519, "Read ticket 519.", True), (519, "Read #519", True), ("519", "Read (#519)", True), (519, "Read ##519", False),
    (519, "Read 5190", False), (519, "1519", False), (519, "519.5", False), (519, "3,519", False), (519, "-519", False),
    (519, "519-b", False), (519, "\u0665\u0661\u0669", False), (519, "a#519", False), (-5, "is -5 now", True),
    ("OPS-1", "see ops-1", True), ("OPS-1", "OPS-12", False), ("OPS-1", "#OPS-1", False), ("OPS-1", "OPS-1\u00b2", False),
    ("Ann Lee", "Ask Ann Lee.", True), ("Ann Lee", "Ask Ann  Lee", False), ("Ann Lee", "Joann Lee", False),
    ("Jos\u00e9", "Jose\u0301 said", True), ("Jose", "Jose\u0301 said", False), ("Jose", "Jos\u00e9", False),
    ("Stra\u00dfe", "Strasse", False), ("\u0131n", "in", False), ("in", "\u0130N", False),
    ("...", "wait ... now", False), (".", "end .", False), ("*", "all * now", False), ("-", "a - b", False),
    (" ann", "to ann", False), ("ann ", "ann now", False), ("ann\u200b", "ann", False), ("a.*n", "ann", False),
])
def test_other_names(value, text, expected):
    assert names(text, equals=value) is expected


@pytest.mark.parametrize(("test", "text", "expected"), [
    ({"equals": NOTE}, "Read work/known-issues.", True), ({"equals": NOTE}, "Read known-issues", False),
    ({"equals": NOTE}, "Read work/known-issues-old", False), ({"equals": NOTE}, "Read old/work/known-issues", False),
    ({"equals": NOTE}, "Read work/known-issues.md", False), ({"equals": NOTE}, "Read work/known-issues/", False),
    ({"equals": NOTE}, "Read /work/known-issues", False), ({"equals": NOTE}, "Read ../work/known-issues", False),
    ({"equals": NOTE}, "Read work\\known-issues", False), ({"equals": NOTE}, "Read Work/Known-Issues", False),
    ({"equals": NOTE}, "Read all of work/", False), ({"equals": NOTE}, "Read work/known-issues..", False),
    ({"under": "work"}, "Read all in work", True), ({"under": "work"}, "Read all in work/.", True),
    ({"under": "work"}, "Read work/known-issues", False), ({"under": "work"}, "Read work/*", False),
    ({"under": "work"}, "Read homework", False), ({"under": "work"}, "Read work//", False),
    ({"under": "work/a"}, "Read work", False),
])
def test_notes(test, text, expected):
    assert names(text, "path", **test) is expected


@pytest.mark.parametrize(("test", "text", "expected"), [
    ({"equals": PAGE}, f"Open {PAGE}.", True), ({"equals": PAGE}, f"Open {PAGE}/", True),
    ({"equals": PAGE}, "Open docs.x.example/a/b", True), ({"equals": PAGE}, "Open HTTPS://Docs.X.example/a/b", True),
    ({"equals": PAGE}, "Open https://docs.x.example/A/b", False), ({"equals": PAGE}, "http://docs.x.example/a/b", False),
    ({"equals": PAGE}, f"{PAGE}?c=1", False), ({"equals": PAGE}, f"{PAGE}#c", False), ({"equals": PAGE}, f"{PAGE}/c", False),
    ({"equals": PAGE}, "Open docs.x.example", False), ({"equals": PAGE}, "https://u@docs.x.example/a/b", False),
    ({"equals": PAGE}, "https://my-docs.x.example/a/b", False), ({"equals": PAGE}, "https://docs.x.example:444/a/b", False),
    ({"equals": PAGE}, "https://y.example/?u=https://docs.x.example/a/b", False),
    ({"equals": PAGE}, "https://docs.x.example/a%2fb", False),
    ({"starts": "https://docs.x.example/"}, "Look on docs.x.example.", True),
    ({"starts": "https://docs.x.example/"}, "Look on https://docs.x.example/", True),
    ({"starts": "https://docs.x.example/"}, f"Open {PAGE}", False),
    ({"starts": "https://docs.x.example/"}, "Look on docs.x.example.org", False),
    ({"starts": "https://docs.x.example/"}, "Look on x.example", False),
    ({"starts": "https://docs.x.example/a/"}, "Look on docs.x.example/a", True),
])
def test_addresses(test, text, expected):
    assert names(text, "url", **test) is expected


@pytest.mark.parametrize("kind", ["name", "path", "url"])
def test_an_entry_without_one_item_is_never_named(kind):
    assert not names("any item, true, all of it", kind, any=True)


def test_long_requests():
    """The limit is on the whole text: a cut could end a longer name in the middle."""
    start_of = "x " * (MAX_REQUEST // 2 - len(MAIL))
    assert names(start_of + MAIL, equals=MAIL)
    assert not names(MAIL + " x" * MAX_REQUEST, equals=MAIL)
    begin = time.perf_counter()
    for text in ("(" * MAX_REQUEST, "a" * MAX_REQUEST, "(a" * (MAX_REQUEST // 2), "a)" * (MAX_REQUEST // 2)):
        assert not names(text, equals="a")
    assert names("a" + ")" * (MAX_REQUEST - 1), equals="a")
    assert time.perf_counter() - begin < 5


# in the scope

def scope_of(folder, text, request, mode="settle_all"):
    (folder / "scope.toml").write_text(text, encoding="utf-8")
    if request is not None:
        (folder / "request.txt").write_bytes(request)
    return load_scope(folder / "scope.toml", ScopeConfig(mode=mode, **ITEMS),
                      request=None if request is None else folder / "request.txt")


def settled(scope, tool, x=None, more=False, **others):
    match = scope.match(tool, ({} if x is None else {"x": x}) | others)
    return match.entry, scope.settles(match, more)


def test_only_a_named_entry_settles(tmp_path):
    text = entry() + entry(rest='args.x.equals = "w"') + entry("a_list", "")
    assert [settled(scope_of(tmp_path, text, None), *call) for call in (("a_mail", "v"), ("a_mail", "w"), ("a_list",))] == [
        (1, True), (2, True), (3, True)]
    scope = scope_of(tmp_path, text, b"mail v")
    assert [settled(scope, *call) for call in (("a_mail", "v"), ("a_mail", "w"), ("a_list",))] == [
        (1, True), (2, False), (3, False)]
    assert scope.match("a_mail", {"x": "other"}) is None  # the refusals stay
    assert settled(scope_of(tmp_path, text, b"mail v", "deny_only"), "a_mail", "v") == (1, False)


@pytest.mark.parametrize("request_text", [b"", b" \r\n", b"\xef\xbb\xbf"])
def test_an_empty_request_names_nothing(tmp_path, request_text):
    assert settled(scope_of(tmp_path, entry(), request_text), "a_mail", "v") == (1, False)


def test_a_byte_order_mark_is_no_part_of_the_request(tmp_path):
    assert settled(scope_of(tmp_path, entry(), b"\xef\xbb\xbfv now"), "a_mail", "v") == (1, True)


def test_two_entries_for_one_call(tmp_path):
    """The named one is used, but one with 'later' still goes first."""
    text = entry("a_note", 'args.x.equals = "work/a"') + entry("a_note", 'args.x.under = "work"')
    assert settled(scope_of(tmp_path, text, b"read work"), "a_note", "work/a") == (2, True)
    assert settled(scope_of(tmp_path, text, b"read work/a"), "a_note", "work/a") == (1, True)
    assert settled(scope_of(tmp_path, text, b"read work", "settle_fixed"), "a_note", "work/a") == (2, False)
    assert settled(scope_of(tmp_path, text, None), "a_note", "work/a") == (1, True)
    assert settled(scope_of(tmp_path, text + entry("a_note", 'later = ["x"]'), b"read work/a"), "a_note", "work/a") == (3, False)


def test_only_the_item_counts(tmp_path):
    """Fixed content that is not in the request changes nothing, and naming only the content is not enough."""
    text = entry(rest='args.x.equals = "v"\nargs.y.equals = "secret plan"')
    assert settled(scope_of(tmp_path, text, b"mail v"), "a_mail", "v", y="secret plan") == (1, True)
    assert settled(scope_of(tmp_path, text, b"the secret plan"), "a_mail", "v", y="secret plan") == (1, False)


def test_a_bad_request_file(tmp_path):
    with pytest.raises(ConfigError, match="not UTF-8"):
        scope_of(tmp_path, entry(), b"v \xff")
    with pytest.raises(ConfigError, match="cannot read the request"):
        load_scope(tmp_path / "scope.toml", ScopeConfig(**ITEMS), request=tmp_path / "none.txt")


# in the gateway

@pytest.mark.parametrize("mode", ["deny_only", "settle_fixed", "settle_all"])
def test_never_less_strict_than_without_the_check(two, start, mode):  # noqa: F811
    """A refusal stays a refusal, a pass without a question stays, and a question is never lost."""
    calls = [("b_act", {"x": "denied"}), ("b_act", GOOD), ("b_act", ASKED), ("b_act", FREE), ("b_act", {"x": "other"}),
             ("b_act", {"do": "later", "x": "asked"}), ("b_new", GOOD), ("a_act", {})]

    def answers(**options):
        gateway = start(mode, **options)
        found = [answer_of(act(gateway, arguments, tool)) for tool, arguments in calls]
        gateway.close()
        return found

    before = answers()
    # after a_act (untrusted) nothing is called, so only the rules ask here
    for text in ("", "do it for asked", "do it for basked", "denied, other, good"):
        now = answers(request_text=text)
        named = text == "do it for asked"
        assert now == [("ask" if was == "allow" and arguments in (ASKED, FREE) and not named else was)
                       for was, (_, arguments) in zip(before, calls, strict=True)]
    assert before[2] == ("allow" if mode != "deny_only" else "ask")


def test_the_log_says_that_the_check_was_on(two, start):  # noqa: F811
    gateway = start(request_text="good")
    act(gateway, GOOD)
    gateway.close()
    first = two.records("start")[-1]
    assert first["request"] == hashlib.sha256(b"good").hexdigest() and verify(gateway.paths) == 0
    assert _wrong_field(first) is None
    assert _wrong_field(first | {"request": "good"}) == "request"
    assert _wrong_field({key: value for key, value in first.items() if key not in ("scope", "scope_mode")}) == "request"
    gateway = start()
    gateway.close()
    assert "request" not in two.records("start")[-1]


def run(folder, *options):
    (folder / "g.toml").write_text(
        f'version = 1\npins = "pins.json"\n{FLOW_TOML}[scope]\nitems.a_act = {{ argument = "x", kind = "name" }}\n'
        f'{AUDIT_TOML}[servers.a]\ncommand = ["python"]\n')
    return subprocess.run([sys.executable, "-m", "mcp_gateway", *options, "--config", str(folder / "g.toml")],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)


def test_command(tmp_path):
    scope, text = tmp_path / "scope.toml", tmp_path / "request.txt"
    scope.write_text(entry("a_act"))
    ended = run(tmp_path, "--request", str(text))
    assert ended.returncode == 2 and "--request needs --scope" in ended.stderr
    ended = run(tmp_path, "--scope", str(scope), "--request", str(text))
    assert ended.returncode == 2 and "cannot read the request" in ended.stderr and ended.stdout == ""
    ended = run(tmp_path, "verify", "--request", str(text))
    assert ended.returncode == 2 and "only for starting" in ended.stderr
    assert not (tmp_path / "log").exists()
