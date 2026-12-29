"""The server as a real process."""

import json
import subprocess
import sys

from helpers import call, lines, request


def run(root, data, *options):
    return subprocess.run([sys.executable, "-m", "mcp_server", "--root", str(root), *options],
                          input=data, capture_output=True, timeout=30)


def test_session(notes_root):
    data = lines(request("server/discover", 1), b"garbage\n", request("tools/list", 2),
                 call("read_note", {"path": "plan.md"}, 3),
                 call("read_note", {"path": "../outside/private.md"}, 4))
    done = run(notes_root, data.replace(b"\n", b"\r\n"))
    assert done.returncode == 0
    assert b"\r" not in done.stdout
    replies = [json.loads(line) for line in done.stdout.splitlines()]
    assert [r["id"] for r in replies] == [1, None, 2, 3, 4]
    assert replies[3]["result"]["content"][0]["text"] == "synthetic plan"
    assert replies[4]["result"]["isError"] is True
    assert b"tools/call read_note ok" in done.stderr
    assert str(notes_root).encode() not in done.stderr


def test_exits_when_stdin_closes(notes_root):
    done = run(notes_root, b"")
    assert (done.returncode, done.stdout) == (0, b"")


def test_replies_while_stdin_stays_open(notes_root):
    process = subprocess.Popen([sys.executable, "-m", "mcp_server", "--root", str(notes_root)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for number in range(3):
            process.stdin.write(lines(call("read_note", {"path": "plan.md"}, number)))
            process.stdin.flush()
            assert json.loads(process.stdout.readline())["id"] == number
        process.stdin.close()
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
        process.stdout.close()


def test_bad_start_writes_nothing_to_stdout(tmp_path):
    done = run(tmp_path / "missing", b"")
    assert done.returncode != 0 and done.stdout == b""
