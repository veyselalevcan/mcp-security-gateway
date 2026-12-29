"""Added latency of the gateway: python tools/measure_latency.py [--calls 500].

Sends the same requests to a server directly and through the gateway, one at a time, and
prints the median and the 95th percentile. The two ways take turns in small blocks, so that
other load on the computer affects both alike. The gateway runs with pins, rules, the flow rule
and the log, or without the controls named with --off. All data is synthetic.
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from mcp_gateway.config import load_config
from mcp_gateway.gateway import open_log
from mcp_gateway.review import review
from mcp_server.notes import read_note_tool
from mcp_server.protocol import META, VERSION
from mcp_server.server import Server, serve

BLOCK = 25


def run_server(root):
    """The normal server, without its limit of calls per minute."""
    serve(Server([read_note_tool(root, max_chars=100_000)], max_calls_per_minute=10**9),
          lambda size: os.read(0, size), lambda data: os.write(1, data))


def ask(process, number, method, params):
    meta = {META + "protocolVersion": VERSION, META + "clientCapabilities": {}}
    message = {"jsonrpc": "2.0", "id": number, "method": method, "params": params | {"_meta": meta}}
    data = json.dumps(message).encode() + b"\n"
    started = time.perf_counter()
    process.stdin.write(data)
    process.stdin.flush()
    line = process.stdout.readline()
    elapsed = (time.perf_counter() - started) * 1000
    result = json.loads(line)["result"]
    assert not result.get("isError"), result
    return elapsed


CONFIG = """version = 1
pins = "pins.json"
[audit]
log = "log/audit.jsonl"
head = "head.json"
key = "audit.key"
[flow]
other_tools = ["one_read_note", "two_read_note"]
private_and_untrusted_then_outgoing = "deny"
untrusted_then_write = "deny"
[[rules]]
id = "read-notes"
tool = "one_read_note"
action = "allow"
args.path = { under = ".", max_length = 200 }
[[rules]]
id = "no-private-notes"
tool = "one_read_note"
action = "deny"
args.path.under = "private"
"""


def approve(path):
    """The tools of this script are its own, so it answers the review itself."""
    config = load_config(path)
    audit = open_log(config, path.parent, "tools")
    try:
        review(config, path.parent, audit, lambda question: "yes", lambda *text: None)
    finally:
        audit.close()


def measure(calls, off, values):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        line = "write to ana.test@example.org\n" if values else "synthetic line of text\n"
        (root / "note.md").write_text(line * 100)
        server = [sys.executable, str(Path(__file__).resolve()), "--serve", folder]
        config = root / "gateway.toml"
        servers = "".join(f"[servers.{name}]\ncommand = {json.dumps(server)}\n"
                          'output_labels = ["private", "untrusted"]\n' for name in ("one", "two"))
        config.write_text(CONFIG + servers)
        approve(config)
        if off:
            config.write_text(CONFIG + servers + f'[evaluation]\nswitch_off = {json.dumps(off)}\n')
        commands = {"direct": server,
                    "gateway": [sys.executable, "-m", "mcp_gateway", "--config", str(config)]}
        processes = {way: subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.DEVNULL)
                     for way, command in commands.items()}
        times = {}
        try:
            for start in range(-BLOCK, calls, BLOCK):  # the first block is a warm-up
                for method in ("tools/list", "tools/call"):
                    for way, process in processes.items():
                        name = "read_note" if way == "direct" else "one_read_note"
                        params = {} if method == "tools/list" else {
                            "name": name, "arguments": {"path": "note.md"}}
                        block = [ask(process, i, method, params) for i in range(start, start + BLOCK)]
                        if start >= 0:
                            times.setdefault((method, way), []).extend(block)
        finally:
            for process in processes.values():
                process.communicate(timeout=20)
    print(f"{calls} calls each, one at a time, two servers behind the gateway, times in ms, "
          f"switched off: {', '.join(off) or 'nothing'}; values in the note: {'yes' if values else 'no'}")
    print(f"{'':12}{'':10}{'median':>8}{'p95':>8}")
    for (method, way), values in times.items():
        p95 = statistics.quantiles(values, n=20)[-1]
        print(f"{method:12}{way:10}{statistics.median(values):8.2f}{p95:8.2f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--calls", type=int, default=500, help="a multiple of 25")
    parser.add_argument("--off", action="append", default=[], choices=["flow", "pii", "pins", "policy"],
                        help="switch a control off; may be given several times")
    parser.add_argument("--values", action="store_true", help="put an email address on every line of the note")
    parser.add_argument("--serve", type=Path, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.serve:
        run_server(options.serve)
    else:
        measure(options.calls, options.off, options.values)
