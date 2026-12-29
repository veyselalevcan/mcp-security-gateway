"""The audit log: what is written, what the verifier notices, and what happens when writing fails."""

from __future__ import annotations

import asyncio
import errno
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from helpers import AUDIT, OPEN_TOML, GOOD_META, GatewayTarget, call, lines, request
from mcp_gateway import audit as audit_module
from mcp_gateway.audit import MAX_RECORD_BYTES, AuditError, AuditLog, Paths, check, encode, read_key, verify
from mcp_gateway.config import ConfigError, load_config
from mcp_server.jsonrpc import RpcError

ODD = [sys.executable, str(Path(__file__).with_name("odd_server.py"))]
SRC = str(Path(__file__).parent.parent / "src")


# helpers

def paths_in(folder):
    return Paths.resolve(Path(folder), **AUDIT)


def write_log(folder, names=("one", "two", "three")):
    """A closed log: start, one record per name, stop."""
    paths = paths_in(folder)
    audit = AuditLog(paths)
    for name in names:
        audit.submit("call", decision="refuse", reason="unknown tool", name=name)[1].result()
    audit.close()
    return paths


def report(paths):
    return check(paths, read_key(paths.key))


def records(paths):
    return [json.loads(line) for line in paths.log.read_bytes().splitlines()]


def log_lines(paths):
    return paths.log.read_bytes().splitlines(keepends=True)


def rechain(paths, items):
    """What someone with the log, but not the key, can do: rebuild a consistent chain."""
    prev, out = "0" * 64, []
    for number, item in enumerate(items, 1):
        line = encode(item | {"seq": number, "prev": prev})
        prev = sha256(line).hexdigest()
        out.append(line + b"\n")
    paths.log.write_bytes(b"".join(out))


def assert_refused(paths, text):
    """The gateway does not continue a bad log, and does not repair it."""
    before = paths.log.read_bytes() if paths.log.exists() else None
    with pytest.raises(AuditError, match=text):
        AuditLog(paths)
    assert (paths.log.read_bytes() if paths.log.exists() else None) == before


# form

def test_records_and_byte_form(tmp_path):
    paths = write_log(tmp_path, names=("ağ\n\"x\"\u2028\ud800",))
    data = paths.log.read_bytes()
    assert data.isascii() and data.count(b"\n") == 3
    first, second, third = records(paths)
    assert [r["event"] for r in (first, second, third)] == ["start", "call", "stop"]
    assert [r["seq"] for r in (first, second, third)] == [1, 2, 3]
    assert first["prev"] == "0" * 64
    assert second["prev"] == sha256(data.split(b"\n")[0]).hexdigest()
    assert second["name"] == "ağ\n\"x\"\u2028\ud800"
    assert report(paths).problem is None and not report(paths).uncovered


@pytest.mark.parametrize("counts", [{}, {"email": "ana@example.org"}, {"ana@example.org": 1},
                                    {"email": 0}, {"email": True}, ["email"]])
@pytest.mark.parametrize("field", ["restored", "masked"])
def test_counts_of_personal_values_hold_only_types_and_numbers(tmp_path, field, counts):
    audit = AuditLog(paths_in(tmp_path))
    audit.submit("outcome", call=1, outcome="ok", **{field: counts})[1].result()
    audit.close()
    assert report(paths_in(tmp_path)).problem == f"line 2: bad field '{field}'"


def test_a_new_start_continues_the_chain(tmp_path):
    paths = write_log(tmp_path)
    AuditLog(paths).close()
    assert [r["seq"] for r in records(paths)] == list(range(1, 8))
    assert report(paths).records == 7 and report(paths).problem is None


def test_argument_hash_is_keyed(tmp_path):
    one, two = AuditLog(paths_in(tmp_path / "1")), AuditLog(paths_in(tmp_path / "2"))
    try:
        assert one.digest({"a": 1, "b": 2}) == one.digest({"b": 2, "a": 1})
        assert one.digest({"a": 1}) != one.digest({"a": 2})
        assert one.digest({"a": 1}) != two.digest({"a": 1})  # another key
        assert one.digest({"a": 1}) != sha256(b'{"a":1}').hexdigest()
    finally:
        one.close()
        two.close()


# tampering

def edit(paths):
    paths.log.write_bytes(paths.log.read_bytes().replace(b'"two"', b'"owt"'))


def edit_last(paths):
    lines_ = log_lines(paths)
    lines_[-1] = lines_[-1].replace(b'"stop"', b'"start"')
    paths.log.write_bytes(b"".join(lines_))


def change_lines(change):
    def tamper(paths):
        lines_ = log_lines(paths)
        change(lines_)
        paths.log.write_bytes(b"".join(lines_))
    return tamper


def whole_new_log(paths):
    """Replaced by a log made with another key, of the same length."""
    other = write_log(paths.log.parent.parent / "other")
    shutil.copy(other.log, paths.log)


def rechained(paths):
    items = records(paths)
    items[2]["name"] = "changed"
    rechain(paths, items)


def old_head(paths):
    """The head is put back to an earlier state while the log goes on."""
    saved = paths.head.read_bytes()
    AuditLog(paths).close()
    paths.head.write_bytes(saved)


def old_log(paths):
    saved = paths.log.read_bytes()
    AuditLog(paths).close()
    paths.log.write_bytes(saved)


def forged_head(paths):
    data = json.loads(paths.head.read_bytes())
    paths.head.write_bytes(encode(data | {"seq": 2}))


def with_field(text):
    """Put ``text`` into the second line, as a person editing the file would."""
    return change_lines(lambda all_: all_.__setitem__(1, all_[1].replace(b'{"seq":2,', b'{"seq":2,' + text)))


def wrong_types(name, value):
    def tamper(paths):
        items = records(paths)
        items[1][name] = value
        rechain(paths, items)
    return tamper


TAMPERING = {
    "edit": (edit, "line 4: does not follow line 3"),
    "edit the last line": (edit_last, "line 5: differs from the head"),
    "delete": (change_lines(lambda x: x.pop(2)), "line 3: wrong sequence number"),
    "delete the first": (change_lines(lambda x: x.pop(0)), "line 1: wrong sequence number"),
    "insert": (change_lines(lambda x: x.insert(2, x[1])), "line 3: wrong sequence number"),
    "reorder": (change_lines(lambda x: x.insert(1, x.pop(2))), "line 2: wrong sequence number"),
    "cut off the end": (change_lines(lambda x: x.pop()), "line 5: missing"),
    "cut off two": (change_lines(lambda x: x.__delitem__(slice(3, None))), "line 4: missing"),
    "cut inside a line": (lambda p: p.log.write_bytes(p.log.read_bytes()[:-9]), "line 5: incomplete"),
    "half line added": (lambda p: p.log.open("ab").write(b'{"seq":6'), "line 6: incomplete"),
    "empty the log": (lambda p: p.log.write_bytes(b""), "line 1: missing"),
    "delete the log": (lambda p: p.log.unlink(), "the log is missing"),
    "replace the whole file": (whole_new_log, "differs from the head"),
    "rebuild the chain": (rechained, "line 5: differs from the head"),
    "roll back the head": (old_head, "the head stops at line 5"),
    "roll back the log": (old_log, "line 6: missing"),
    "delete the head": (lambda p: p.head.unlink(), "the head file is missing"),
    "damage the head": (lambda p: p.head.write_bytes(b"{}"), "damaged"),
    "forge the head": (forged_head, "damaged"),
    "duplicate key": (with_field(b'"seq":2,'), "line 2: not in the form"),
    "extra space": (with_field(b" "), "line 2: not in the form"),
    "not json": (change_lines(lambda x: x.__setitem__(1, b"nothing\n")), "line 2: not a JSON record"),
    "not an object": (change_lines(lambda x: x.__setitem__(1, b"[1]\n")), "line 2: not in the form"),
    "not utf-8": (change_lines(lambda x: x.__setitem__(1, b"\xff\xfe\n")), "line 2: not a JSON record"),
    "blank line": (change_lines(lambda x: x.insert(1, b"\n")), "line 2: not a JSON record"),
    "very long line": (change_lines(lambda x: x.__setitem__(1, b"[" * 100_000 + b"\n")),
                       "line 2: longer than any record"),
    "deep nesting": (change_lines(lambda x: x.__setitem__(1, b"[" * 4000 + b"\n")), "line 2: not a JSON"),
    "seq is text": (change_lines(lambda x: x.__setitem__(1, x[1].replace(b'"seq":2', b'"seq":"2"'))),
                    "line 2: wrong sequence number"),
    "seq is a float": (change_lines(lambda x: x.__setitem__(1, x[1].replace(b'"seq":2', b'"seq":2.0'))),
                       "line 2: wrong sequence number"),
    "bad time": (wrong_types("time", 5), "bad field 'time'"),
    "bad event": (wrong_types("event", ["call"]), "bad field 'event'"),
    "bad decision": (wrong_types("decision", "allow"), "bad field 'decision'"),
    "bad reason": (wrong_types("reason", None), "bad field 'reason'"),
    "bad name": (wrong_types("name", {"a": 1}), "bad field 'name'"),
}


@pytest.mark.parametrize("name", TAMPERING)
def test_tampering_is_reported(tmp_path, name, capsys):
    tamper, expected = TAMPERING[name]
    paths = write_log(tmp_path / "log-under-test")
    tamper(paths)
    assert expected in (report(paths).problem or ""), report(paths)
    assert verify(paths) == 1
    assert capsys.readouterr().out.startswith("PROBLEM: ")
    assert_refused(paths, "failed its check")


def test_one_line_after_the_head_is_uncertain(tmp_path, capsys):
    """A crash between the two writes, and a single added line, look the same."""
    paths = write_log(tmp_path)
    items = records(paths)
    rechain(paths, items + [items[-1]])
    assert report(paths).problem is None and report(paths).uncovered
    assert verify(paths) == 3
    assert "cannot be told apart" in capsys.readouterr().out
    AuditLog(paths).close()  # it goes on, and the doubt stays in the log
    assert records(paths)[6]["unconfirmed"] == 6
    assert verify(paths) == 0
    assert "note: line 6 was not covered" in capsys.readouterr().out


def test_old_log_and_old_head_together_are_not_noticed(tmp_path):
    """The limit of this design, kept as a test so that nobody claims more."""
    paths = write_log(tmp_path)
    saved = paths.log.read_bytes(), paths.head.read_bytes()
    AuditLog(paths).close()
    paths.log.write_bytes(saved[0])
    paths.head.write_bytes(saved[1])
    assert report(paths).problem is None


def test_crash_at_the_first_record(tmp_path):
    paths = write_log(tmp_path, names=())
    paths.log.write_bytes(log_lines(paths)[0])
    paths.head.write_bytes(b"")
    assert report(paths).problem is None and report(paths).uncovered


def test_missing_or_wrong_key(tmp_path, capsys):
    paths = write_log(tmp_path)
    key = paths.key.read_bytes()
    paths.key.write_bytes(bytes(32))
    assert "not made with this key" in report(paths).problem
    paths.key.write_bytes(key[:5])
    assert verify(paths) == 2
    paths.key.unlink()
    assert verify(paths) == 2
    assert_refused(paths, "key is missing")
    assert not paths.key.exists()


def test_large_log_is_read_line_by_line(tmp_path):
    paths = write_log(tmp_path, names=())
    first = records(paths)[0]
    rechain(paths, [first] * 20_000)
    paths.head.unlink()  # so that no line stops the reading early
    largest = []

    class Counting:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.file.close()

        def readline(self, limit):
            largest.append(limit)
            return self.file.readline(limit)

    real = open
    audit_module.open = lambda path, mode: (Counting(real(path, mode)) if path == paths.log
                                            else real(path, mode))
    try:
        assert report(paths).problem == "the head file is missing"
    finally:
        del audit_module.open
    assert len(largest) == 20_001 and set(largest) == {MAX_RECORD_BYTES}


# random sequences and random damage

TEXT = st.text(st.characters(codec=None), max_size=40)


@contextmanager
def temporary():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        yield Path(folder)


@settings(max_examples=60, deadline=None)
@given(st.lists(TEXT, max_size=8), st.data())
def test_any_change_of_a_byte_is_noticed(names, data):
    with temporary() as folder:
        paths = write_log(folder, names)
        assert report(paths).problem is None and report(paths).records == len(names) + 2
        good = paths.log.read_bytes()
        at = data.draw(st.integers(0, len(good) - 1))
        kind = data.draw(st.sampled_from(["change", "insert", "remove", "cut", "swap lines"]))
        byte = bytes([data.draw(st.integers(0, 255))])
        all_ = good.splitlines(keepends=True)
        i, j = (data.draw(st.integers(0, len(all_) - 1)) for _ in range(2))
        all_[i], all_[j] = all_[j], all_[i]
        bad = {"change": good[:at] + byte + good[at + 1:], "insert": good[:at] + byte + good[at:],
               "remove": good[:at] + good[at + 1:], "cut": good[:at],
               "swap lines": b"".join(all_)}[kind]
        paths.log.write_bytes(bad)
        assert (report(paths).problem is None) == (bad == good)


# writing fails

class Broken:
    """Make the n-th write to the log or the head fail, after writing ``partial`` bytes of it."""

    def __init__(self, monkeypatch, audit, *, which=0, error=errno.ENOSPC, partial=0, after=0):
        self.writes, self.left, real = 0, after, os.write
        fd = audit._files[which]

        def write(target, data):
            if target != fd:
                return real(target, data)
            self.writes += 1
            if self.left:
                self.left -= 1
                return real(target, data)
            if partial and self.writes == after + 1:
                return real(target, data[:partial])
            raise OSError(error, os.strerror(error))

        monkeypatch.setattr(audit_module.os, "write", write)


@pytest.mark.parametrize("error", [errno.ENOSPC, errno.EACCES])  # a full disk, a locked file
@pytest.mark.parametrize("partial", [0, 7])
def test_nothing_is_written_after_a_failed_write(tmp_path, monkeypatch, error, partial, caplog):
    paths = paths_in(tmp_path)
    audit = AuditLog(paths)
    Broken(monkeypatch, audit, error=error, partial=partial)
    with pytest.raises(AuditError):
        audit.submit("stop")[1].result()
    monkeypatch.undo()  # the disk has room again
    size = paths.log.stat().st_size
    with pytest.raises(AuditError):
        audit.submit("stop")[1].result()
    audit.close()
    assert paths.log.stat().st_size == size
    assert str(tmp_path) not in caplog.text
    if partial:
        assert "line 2: incomplete" in report(paths).problem
        assert_refused(paths, "line 2: incomplete")
    else:
        assert report(paths).problem is None


@pytest.fixture
def target(tmp_path):
    target = GatewayTarget({"a": [*ODD]}, tmp_path)
    target.run(target.gateway.handle(request_object("tools/list")))
    yield target
    target.close()


def request_object(method, **params):
    from mcp_server.jsonrpc import Request
    return Request(1, method, {"_meta": GOOD_META, **params})


def act(target, **arguments):
    return target.run(target.gateway.handle(request_object("tools/call", name="a_act", arguments=arguments)))


def server_calls(target):
    """How many requests the server has had: its answers carry its request id."""
    return json.loads(act(target)["content"][0]["text"])["id"]


@pytest.mark.parametrize("which", [0, 1], ids=["log", "head"])
def test_failed_record_stops_the_call(target, monkeypatch, which):
    before = server_calls(target)
    Broken(monkeypatch, target.gateway._audit, which=which)
    for _ in range(2):
        result = act(target)
        assert result["isError"] and "was not run" in result["content"][0]["text"]
    monkeypatch.undo()
    assert act(target)["isError"]  # still refused: only a restart goes on
    upstream = target.gateway.upstreams["a"]
    response = target.run(upstream.call({"name": "act", "arguments": {}, "_meta": {}}))
    assert json.loads(response.result["content"][0]["text"])["id"] == before + 1


def test_failed_outcome_record_keeps_the_answer(target, monkeypatch, caplog):
    """The call has run, so the client gets the real answer and no reason to try again."""
    Broken(monkeypatch, target.gateway._audit, after=1)
    result = act(target, n=1)
    assert not result.get("isError") and json.loads(result["content"][0]["text"])
    monkeypatch.undo()
    assert act(target)["isError"]
    assert "write failed" in caplog.text
    assert records(target.paths)[-1]["event"] == "call"


def test_only_start_and_stop_are_forced_to_disk(tmp_path, monkeypatch):
    synced = []
    monkeypatch.setattr(audit_module.os, "fsync", synced.append)
    audit = AuditLog(paths_in(tmp_path))
    at_start = len(synced)
    audit.submit("call", decision="refuse", reason="unknown tool")[1].result()
    assert len(synced) == at_start
    audit.close()
    assert len(synced) == at_start + 2


# what the gateway records

SECRETS = ("sekret-argument", "sekret-result", "sekret-state", "sekret-meta", "sekret-name-end")


def test_events_and_no_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("SEKRET", "sekret-env")
    target = GatewayTarget({"a": [*ODD], "b": [*ODD]}, tmp_path, call_timeout=1.0)
    meta = GOOD_META | {"vendor/secret": "sekret-meta"}

    def ask(name, arguments, **params):
        message = request_object("tools/call", name=name, arguments=arguments, **params)
        message.params["_meta"] = meta
        try:
            return target.run(target.gateway.handle(message))
        except RpcError:
            return None

    try:
        ask("a_act", {"x": "sekret-argument"})
        ask("a_act", {"do": "reply", "reply": {"result": {"content": [{"type": "text",
                                                                      "text": "sekret-result"}]}}})
        ask("a_act", {"do": "reply", "reply": {"result": {"isError": True, "content": []}}})
        ask("a_act", {"do": "reply", "reply": {"error": {"code": -32602, "message": "sekret-result"}}})
        ask("a_act", {"do": "reply", "reply": {"result": {"resultType": "input_required",
                                                          "requestState": "sekret-state"}}})
        ask("a_act", {"do": "crash"})
        ask("b_act", {"do": "hang"})
        ask("nothing_" + "n" * 200 + "sekret-name-end", {"x": "sekret-argument"})
        ask("a_act", {}, requestState="sekret-state")
        ask(["sekret-argument"], {})
        ask("a_act", "sekret-argument")
    finally:
        paths = target.paths
        target.run(target.gateway.close())
        data = paths.log.read_bytes()
        items = records(paths)
        problem = report(paths).problem
        target.close()
    assert problem is None
    for secret in (*SECRETS, str(tmp_path), "sekret-env", "odd_server"):
        assert secret.encode() not in data, secret
        assert json.dumps(secret).strip('"').encode() not in data, secret
    calls = {r["seq"]: r for r in items if r["event"] == "call" and r["decision"] == "forward"}
    outcomes = [r for r in items if r["event"] == "outcome"]
    assert [r["outcome"] for r in outcomes] == ["ok", "ok", "tool_error", "protocol_error",
                                               "input_required", "server_failure", "timed_out"]
    assert [r["call"] for r in outcomes] == list(calls)
    assert {r["tool"] for r in calls.values()} == {"act"} and calls[outcomes[-1]["call"]]["server"] == "b"
    refused = [r for r in items if r.get("decision") == "refuse"]
    assert [r["reason"] for r in refused] == ["unknown tool", "invalid requestState", "invalid params",
                                              "invalid params"]
    assert refused[0]["name"] == "nothing_" + "n" * 120
    assert refused[1]["name"] == "a_act" and "name" not in refused[2]
    assert items[0]["event"] == "start" and items[-1]["event"] == "stop"


def test_cancelled_and_many_calls_at_once(tmp_path):
    target = GatewayTarget({"a": [*ODD]}, tmp_path, max_active=16, max_queued=200)

    async def many():
        await target.gateway.handle(request_object("tools/list"))
        cancelled = asyncio.create_task(target.gateway.handle(
            request_object("tools/call", name="a_act", arguments={"do": "hang"})))
        await asyncio.sleep(0.3)
        cancelled.cancel()
        await asyncio.gather(cancelled, return_exceptions=True)
        early = asyncio.create_task(target.gateway.handle(
            request_object("tools/call", name="a_act", arguments={})))
        await asyncio.sleep(0)  # waits for its record to be written
        early.cancel()
        await asyncio.gather(early, return_exceptions=True)
        await asyncio.gather(*(target.gateway.handle(request_object(
            "tools/call", name="a_act", arguments={"n": n})) for n in range(100)))
        await target.gateway.close()

    try:
        target.run(many())
        items = records(target.paths)
        assert report(target.paths).problem is None
    finally:
        target.close()
    calls = [r["seq"] for r in items if r["event"] == "call"]
    outcomes = {r["call"]: r["outcome"] for r in items if r["event"] == "outcome"}
    assert len(calls) == 102 and sorted(outcomes) == calls
    assert list(outcomes.values()).count("cancelled") == 2
    assert list(outcomes.values()).count("ok") == 100


# as a process

def write_config(folder, audit=OPEN_TOML):
    path = folder / "gateway.toml"
    path.write_text(f"version = 1\n[servers.odd]\ncommand = {json.dumps(ODD)}\n{audit}", encoding="utf-8")
    return path


def command(*args):
    return [sys.executable, "-m", "mcp_gateway", *args]


def run(*args, **options):
    return subprocess.run(command(*args), capture_output=True, timeout=60,
                          env=os.environ | {"PYTHONPATH": SRC}, **options)


def start(path):
    return subprocess.Popen(command("--config", str(path)), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=os.environ | {"PYTHONPATH": SRC})


@pytest.mark.parametrize(("audit", "problem"), [
    ("", "audit"),
    ('[audit]\nlog = "log/a"\nhead = "h"\n', "audit.key"),
    (OPEN_TOML + "fsync = false\n", "audit.fsync"),
    ('[audit]\nlog = ""\nhead = "h"\nkey = "k"\n', "audit.log"),
])
def test_bad_audit_table(tmp_path, audit, problem):
    with pytest.raises(ConfigError, match=problem):
        load_config(write_config(tmp_path, audit))


@pytest.mark.parametrize("audit", [
    '[audit]\nlog = "log/a.jsonl"\nhead = "log/head"\nkey = "key"\n',
    '[audit]\nlog = "log/a.jsonl"\nhead = "head"\nkey = "log/deeper/key"\n',
    '[audit]\nlog = "log/a.jsonl"\nhead = "same"\nkey = "same"\n',
])
def test_head_and_key_must_be_elsewhere(tmp_path, audit):
    done = run("--config", str(write_config(tmp_path, '[evaluation]\nswitch_off = ["flow", "pins"]\n' + audit)), input=b"")
    assert done.returncode == 2 and b"audit." in done.stderr and done.stdout == b""


def test_start_and_verify_commands(tmp_path):
    path = write_config(tmp_path)
    assert run("verify", "--config", str(path)).returncode == 2  # no log yet
    done = run("--config", str(path), input=lines(request("tools/list")))
    assert done.returncode == 0, done.stderr
    done = run("verify", "--config", str(path))
    assert done.returncode == 0 and b"OK: 2 records" in done.stdout, done.stdout
    assert b"line 1 had these controls switched off: flow, pii, pins, policy" in done.stdout
    paths = paths_in(tmp_path)
    paths.log.write_bytes(paths.log.read_bytes() + b"half")
    done = run("verify", "--config", str(path))
    assert done.returncode == 1 and b"line 3: incomplete" in done.stdout
    done = run("--config", str(path), input=lines(request("tools/list")))
    assert done.returncode == 2 and b"line 3: incomplete" in done.stderr
    assert done.stdout == b"" and str(tmp_path).encode() not in done.stderr


def test_second_gateway_and_crash(tmp_path):
    """One log, one gateway. A killed gateway leaves a log that the next one can continue."""
    path = write_config(tmp_path)
    paths = paths_in(tmp_path)
    first = start(path)
    try:
        first.stdin.write(lines(request("tools/list")))
        first.stdin.flush()
        assert first.stdout.readline()
        second = run("--config", str(path), input=b"")
        assert second.returncode == 2 and b"in use" in second.stderr
        assert run("verify", "--config", str(path)).returncode == 2
        for n in range(40):
            first.stdin.write(lines(call("odd_act", {"do": "hang"} if n % 2 else {}, rid=n + 10)))
        first.stdin.flush()
        deadline = time.monotonic() + 20
        while paths.log.read_bytes().count(b"\n") < 15 and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        first.kill()  # our own process, while calls run
        first.communicate(timeout=20)
    found = report(paths)
    assert found.problem is None or "incomplete" in found.problem, found
    if found.problem is None:  # the usual case: whole lines, at most one past the head
        assert run("--config", str(path), input=b"").returncode == 0
        assert report(paths).problem is None
    else:
        assert run("--config", str(path), input=b"").returncode == 2
