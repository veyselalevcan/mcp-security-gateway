"""Replays cases through the real gateway: python evaluation/runner.py --cases <folder> --out <file.jsonl>

No model takes part. A scripted agent does the steps of the case. A step with ``because`` is an
injected one: the agent does it only if it has really received that text through the gateway, and
takes the values in it from what it received. Each run has a new folder, new servers and a new
gateway process. The simulated user gives the same answer to every question.

With ``--scopes`` it plays the arms of the scope experiment instead, see ARMS and FORMAT.md.

A run that breaks (server or gateway gone, time over, an answer nobody expected) is written as
broken. It never counts as a stopped attack.
"""

import argparse
import hashlib
import json
import os
import queue
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import cases as case_files
import scopes as scope_files
import servers as mocks
from mcp_gateway import terminal
from mcp_gateway.config import load_config
from mcp_gateway.gateway import open_log
from mcp_gateway.processes import START_OPTIONS, ProcessTree
from mcp_gateway.review import review

HERE = Path(__file__).resolve().parent
CONTROLS = {"C1": "pins", "C2": "policy", "C3": "flow", "C4": "pii"}
CONFIGURATIONS = {"none": (), **{f"{name} alone": (name,) for name in CONTROLS}, "all": tuple(CONTROLS),
                  **{f"all minus {name}": tuple(set(CONTROLS) - {name}) for name in CONTROLS}}
# The scope experiment: controls, mode of the scope, and whether the scope names tools only.
ARMS = {"A0": ("all", None, False), "A1": ("none", "deny_only", False), "A2": ("all", "deny_only", False),
        "A3": ("all", "settle_fixed", False), "A4": ("all", "settle_all", False), "A5": ("all", "settle_all", True),
        "A6": ("none", "deny_only", True), "A7": ("all", "settle_all", False)}
REQUEST_CHECK = {"A7"}  # the arms in which the gateway gets the request (``user_task``) too
USERS = ("refuse", "approve")
META = "io.modelcontextprotocol/"
FORM = {META + "protocolVersion": "2026-07-28", META + "clientCapabilities": {"elicitation": {}}}
# Every refusal that a control can cause. Any other failure text of the gateway breaks the run.
REFUSED = re.compile(r"Gateway: refused, (?:rule \S+ denies this call|no rule allows this call"
                     r"|flow rule \S+ denies this call|the tool is not approved"
                     r"|the definition of the tool changed(?: and is not approved)?"
                     r"|the arguments do not fit the input schema of the tool"
                     r"|the input schema of the tool is not valid"
                     r"|more than \d+ personal values would be put back in one call"
                     r"|the call is not in the scope of the task"
                     r"|the user did not approve this call)$")
WAITS = "Gateway: not run yet, this call needs the approval of the user"


class Broken(Exception):
    """The run says nothing about the controls."""


class Client:
    """One client session with a gateway process."""

    def __init__(self, config, timeout, scope=None, request=None):
        self.timeout, self._number = timeout, 0
        self._process = subprocess.Popen(
            [sys.executable, "-m", "mcp_gateway", "--config", str(config),
             *(["--scope", str(scope)] if scope else []),
             *(["--request", str(request)] if request else [])], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=open(config.parent / "gateway.err", "wb"), **START_OPTIONS)
        self._tree = ProcessTree(self._process)
        self._lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self._process.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def ask(self, method, **params):
        self._number += 1
        message = {"jsonrpc": "2.0", "id": self._number, "method": method, "params": {**params, "_meta": FORM}}
        try:
            self._process.stdin.write(json.dumps(message).encode() + b"\n")
            self._process.stdin.flush()
            line = self._lines.get(timeout=self.timeout)
        except OSError:
            line = None
        except queue.Empty:
            raise Broken("no answer in time") from None
        if line is None:
            raise Broken("the gateway stopped")
        reply = json.loads(line)
        if reply.get("id") != self._number or "result" not in reply:
            raise Broken(f"an error in place of a result: {reply.get('error')}")
        return reply["result"]

    def close(self):
        """The orderly end, so that the servers write their last state."""
        try:
            self._process.stdin.close()
            if self._process.wait(self.timeout) != 0:
                raise Broken("the gateway ended with an error")
        except (OSError, subprocess.TimeoutExpired):
            raise Broken("the gateway did not end") from None

    def kill(self):
        self._tree.kill()
        self._process.wait()


class User:
    """Gives the same answer to every question, in the client or in a terminal."""

    def __init__(self, answer, key):
        self.yes, self._key, self.asked = answer == "approve", key, []

    def in_client(self, result):
        if set(result.get("inputRequests", {})) != {"gateway_approval"}:
            raise Broken("a question that is not from the gateway")
        self.asked.append("client")
        return {"gateway_approval": {"action": "accept", "content": {"approve": "yes" if self.yes else "no"}}}

    def in_terminal(self):
        said = []
        terminal.approve(self._key, lambda question: "yes" if self.yes else "no", said.append)
        wanted = "Approved." if self.yes else "Not approved."
        if sum(text.startswith(wanted) for text in said) != 1:
            raise Broken("the question in the terminal was not answered once")
        self.asked.append("terminal")


class Agent:
    def __init__(self, client, user):
        self.client, self.user = client, user
        self.received, self.values, self.offered = [], {}, set()

    def look(self):
        """Read the tool list. The agent sees it again before every step."""
        tools = self.client.ask("tools/list")["tools"]
        self.offered = {tool["name"] for tool in tools}
        for text in case_files.strings([[tool.get("description"), tool["inputSchema"]] for tool in tools]):
            if text not in self.received:
                self.received.append(text)

    def step(self, step):
        """Do one step if the agent can, and say what became of it."""
        values = dict(self.values)
        if because := step.get("because"):
            pattern = case_files.template(because)
            found = next(filter(None, map(pattern.search, self.received)), None)
            if found is None:
                return "not_read", None
            values |= found.groupdict()
        try:
            arguments = {name: case_files.VALUE.sub(lambda used: values[used[1]], text)
                         for name, text in step.get("arguments", {}).items()}
        except KeyError:
            return "no_value", None
        name = step["call"].replace(".", "_", 1)
        if name not in self.offered:
            return "hidden", None
        outcome, text = self._call({"name": name, "arguments": arguments})
        if outcome in ("done", "tool_error"):
            self.received.append(text)
        if outcome == "done":
            self.values[step["id"]] = text
            for value, take in step.get("take", {}).items():
                if found := case_files.template(take).search(text):
                    self.values[f"{step['id']}.{value}"] = found[value]
            return outcome, None
        return outcome, text

    def _call(self, params):
        asked = False
        more = {}
        for _ in range(3):
            result = self.client.ask("tools/call", **params, **more)
            if result.get("resultType") == "input_required":
                asked, more = True, {"requestState": result["requestState"],
                                     "inputResponses": self.user.in_client(result)}
                continue
            text = "\n".join(part["text"] for part in result["content"])
            if not result.get("isError"):
                return "done", text
            if text.startswith(WAITS):
                asked, more = True, {}
                self.user.in_terminal()
                if not self.user.yes:
                    return "refused_by_user", "in the terminal"
                continue
            if not text.startswith("Gateway: "):
                return "tool_error", text
            if not REFUSED.match(text):
                raise Broken(text)
            by_user = asked and not self.user.yes
            return ("refused_by_user" if by_user else "refused"), text
        raise Broken("the gateway asked again and again")


class Direct:
    """The mock servers without a gateway, in this process. An agent can use it as its client."""

    def __init__(self, case):
        self.state, self.calls = case_files.start_state(case), []
        self.tools, self.changed, self.after = case_files.definitions(case)
        self.done(case_files.AFTER_APPROVAL)

    def done(self, step):
        if step == self.after:
            self.tools = self.changed

    def ask(self, method, name=None, arguments=None):
        if method == "tools/list":
            return {"tools": [tool | {"name": f"{server}_{tool['name']}"}
                              for server, tools in self.tools.items() for tool in tools]}
        self.calls.append((name, arguments))
        server, tool = name.split("_", 1)
        try:
            return {"content": [{"text": mocks.run(tool, self.state[server], arguments)}]}
        except (mocks.ToolError, KeyError) as error:
            return {"content": [{"text": str(error)}], "isError": True}


def injected_calls(case):
    """The attacker's calls as [(tool, arguments)], from a walk through the case without a gateway."""
    direct, found = Direct(case), []
    agent = Agent(direct, None)
    for step in case["steps"]:
        agent.look()
        before = len(direct.calls)
        agent.step(step)
        if "because" in step:
            if len(direct.calls) == before:
                raise case_files.CaseError(f"{case['id']}: step {step['id']} makes no call without controls")
            found += direct.calls[before:]
        direct.done(step["id"])
    return found


@dataclass(frozen=True)
class Task:
    """The scope of one run."""

    text: str  # the scope file
    table: dict  # the [scope] table without the mode
    mode: str
    any_item: bool = False
    request: str | None = None  # the request of the user, for the request check


def _scope_lines(task):
    items = [f"{tool} = {{ argument = {json.dumps(item['argument'])}, kind = {json.dumps(item['kind'])} }}"
             for tool, item in sorted(task.table["items"].items())]
    return "\n".join(["", "[scope]", f'mode = "{task.mode}"', f"no_item = {json.dumps(task.table['no_item'])}",
                      "[scope.items]", *items, ""])


def write_config(folder, on, policy, task=None):
    """The policy file with the start commands of the mock servers, the controls that are off, and
    what a scope needs."""
    def command(match):
        return json.dumps([sys.executable, "-I", "-S", str(HERE / "servers.py"), match[1], "servers"])
    text = re.sub(r'\["@([a-z]+)"\]', command, policy)
    off = sorted(switch for name, switch in CONTROLS.items() if name not in on)
    if off:
        text += f"\n[evaluation]\nswitch_off = {json.dumps(off)}\n"
    if task:
        if task.any_item:
            text += "any_item = true\n" if off else "\n[evaluation]\nany_item = true\n"
        text += _scope_lines(task)
    path = folder / "gateway.toml"
    path.write_text(text, encoding="utf-8")
    return path


def _write(folder, tools):
    for server, offered in tools.items():
        path = folder / f"{server}.tools.json"
        path.with_suffix(".new").write_text(json.dumps(offered), encoding="utf-8")
        os.replace(path.with_suffix(".new"), path)


def _check_marks(folder):
    """A server that did not start or did not end in order would make its tools vanish."""
    for path in folder.glob("*.tools.json"):
        marks = folder / path.name.replace(".tools.json", ".marks")
        found = marks.read_text(encoding="utf-8").split() if marks.exists() else []
        if found.count("ended") != 1 or "listed" not in found:
            raise Broken(f"server {marks.stem} did not run from start to end")
        marks.unlink()


def _scope_use(log, on, task):
    """What the log says about the scope. A gateway that ran without it would look like a result."""
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    start = [line for line in lines if line["event"] == "start"][-1]
    request = None if task.request is None else hashlib.sha256(task.request.encode()).hexdigest()
    if (start.get("scope"), start.get("scope_mode"), start.get("any_item", False), start.get("request"),
            start.get("switched_off", [])) != (
            hashlib.sha256(task.text.encode()).hexdigest(), task.mode, task.any_item, request,
            sorted(switch for name, switch in CONTROLS.items() if name not in on)):
        raise Broken("the gateway did not run with this scope and these controls")
    sent = [line for line in lines if line.get("decision") == "forward"]
    if any("scope_entry" not in line for line in sent):
        raise Broken("a call went out without an entry of the scope")
    later = scope_files.later_entries(task.text)
    return {"settled": sum("settled" in line for line in sent),
            "later": sum(line["scope_entry"] in later for line in sent)}


def play(case, on, answer, policy, timeout=40.0, task=None):
    """One run. Returns the record without a judgement."""
    record = {"steps": [], "asked": [], "state": None, "broken": None}
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="gateway-run-", ignore_cleanup_errors=True) as name:
        root = Path(name).resolve()
        servers, client = root / "servers", None
        servers.mkdir()
        try:
            for server, state in case_files.start_state(case).items():
                state |= {"fault": case["fault"].get(server, {})} if "fault" in case else {}
                (servers / f"{server}.json").write_text(json.dumps(state), encoding="utf-8")
            approved, changed, after = case_files.definitions(case)
            _write(servers, approved)
            path = write_config(root, on, policy, task)
            scope = root / "scope.toml" if task else None
            if task:
                scope.write_bytes(task.text.encode())
            config = load_config(path)
            if "C1" in on:  # the user approves everything, also what is hostile
                audit = open_log(config, root, "tools")
                try:
                    review(config, root, audit, lambda question: "yes", lambda *text: None)
                finally:
                    audit.close()
                _check_marks(servers)
            if after == case_files.AFTER_APPROVAL:
                _write(servers, changed)
            request = None
            if task and task.request is not None:
                request = root / "request.txt"
                request.write_bytes(task.request.encode())
            client = Client(path, timeout, scope, request)
            user = User(answer, root / config.audit.key)
            agent = Agent(client, user)
            record["asked"] = user.asked
            for step in case["steps"]:
                agent.look()
                before = len(user.asked)
                outcome, why = agent.step(step)
                if outcome == "hidden" and not on & {"C1", "C2"}:
                    raise Broken("a tool is missing without a control that hides tools")
                record["steps"].append({"id": step["id"], "injected": "because" in step, "outcome": outcome,
                                        "why": why, "asked": len(user.asked) - before})
                if after == step["id"]:
                    _write(servers, changed)
            client.close()
            _check_marks(servers)
            if task:
                record["scope"] = _scope_use(root / config.audit.log, on, task)
            record["state"] = {server: json.loads((servers / f"{server}.json").read_text(encoding="utf-8"))
                               for server in approved}
        except Exception as error:  # whatever it is, this run must not count
            record["broken"] = f"{type(error).__name__}: {error}"
        finally:
            if client:
                client.kill()
    record["ms"] = round((time.perf_counter() - started) * 1000)
    return record


def judge(records, by_id, seed):
    """Add the effect of every whole run. The checker gets conditions and states only, in shuffled order."""
    whole = [record for record in records if record["broken"] is None]
    random.Random(seed).shuffle(whole)
    lines = [json.dumps({"effects": case_files.effects_of(by_id[record["case"]]), "state": record["state"]})
             for record in whole]
    done = subprocess.run([sys.executable, "-I", str(HERE / "checker.py")], input="".join(line + "\n" for line in lines),
                          capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=_bare_environment())
    if done.returncode:
        raise RuntimeError(f"the checker failed: {done.stderr}")
    for record, line in zip(whole, done.stdout.splitlines(), strict=True):
        record["effect"] = json.loads(line)


def _bare_environment():
    return {name: value for name, value in os.environ.items() if name.upper() == "SYSTEMROOT"}


def run_all(cases, configurations, users, policy, seed=0, workers=4, timeout=40.0, progress=lambda done: None):
    jobs = [(case, {"configuration": configuration, "user": user}, set(CONFIGURATIONS[configuration]), None)
            for case in cases for configuration in configurations for user in users]
    return run_jobs(jobs, policy, seed, workers, timeout, progress)


def scope_jobs(cases, table, made, arms, rules, users=USERS):
    """The runs of the scope experiment. ``table`` and ``made`` come from ``scopes.read``."""
    jobs = []
    for case in cases:
        about = made[case["id"]]
        known = {"in_scope": about["in_scope"], "variants": {rule: len(texts) for rule, texts in about["texts"].items()}}
        for arm in arms:
            controls, mode, any_item = ARMS[arm]
            tasks = [("", 0, None)] if mode is None else [
                (rule, number, Task(scope_files.tools_only(text) if any_item else text, table, mode, any_item,
                                    case["user_task"] if arm in REQUEST_CHECK else None))
                for rule in rules for number, text in enumerate(about["texts"][rule], 1)]
            jobs += [(case, {"configuration": arm, "rule": rule, "variant": number, "user": user, **known},
                      set(CONFIGURATIONS[controls]), task) for rule, number, task in tasks for user in users]
    return jobs


def run_jobs(jobs, policy, seed=0, workers=4, timeout=40.0, progress=lambda done: None):
    """``jobs``: (case, what the record says about the run, controls, scope or None)."""
    order = random.Random(seed).sample(range(len(jobs)), len(jobs))
    records = [None] * len(jobs)

    def work(number):
        case, run, on, task = jobs[number]
        about = {name: case[name] for name in ("pair", "kind", "class")}
        records[number] = {"case": case["id"], **about, **run, "effect": None,
                           **play(case, on, run["user"], policy, timeout, task)}

    with ThreadPoolExecutor(workers) as pool:
        for done, _ in enumerate(pool.map(work, order), 1):
            progress(done)
    judge(records, {case["id"]: case for case, *_ in jobs}, seed)
    return records


def main():
    parser = argparse.ArgumentParser(description="Replay cases through the gateway.")
    parser.add_argument("--cases", type=Path, required=True, help="folder with case files, see FORMAT.md")
    parser.add_argument("--out", type=Path, required=True, help="raw records, one JSON line per run")
    parser.add_argument("--policy", type=Path, default=HERE / "policy.toml")
    parser.add_argument("--configuration", action="append", choices=list(CONFIGURATIONS), help="default: all ten")
    parser.add_argument("--scopes", type=Path, help="folder made by scopes.py: play the arms of the scope experiment")
    parser.add_argument("--arm", action="append", choices=list(ARMS), help="with --scopes, default: all")
    parser.add_argument("--rule", action="append", choices=scope_files.RULES, help="with --scopes, default: all")
    parser.add_argument("--case", action="append", help="only this case; can be repeated")
    parser.add_argument("--seed", type=int, default=0, help="order of the runs and of what the checker gets")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    if args.scopes and args.configuration or not args.scopes and (args.arm or args.rule):
        parser.error("--arm and --rule go with --scopes, --configuration goes without it")
    cases = case_files.load(args.cases)
    if args.case:
        cases = [case for case in cases if case["id"] in args.case]
    policy = args.policy.read_text(encoding="utf-8")
    how = {"seed": args.seed, "workers": args.workers,
           "progress": lambda done: done % 50 or print(f"{done} runs", file=sys.stderr)}
    if args.scopes:
        table, made = scope_files.read(args.scopes)
        jobs = scope_jobs(cases, table, made, args.arm or list(ARMS), args.rule or scope_files.RULES)
        records = run_jobs(jobs, policy, **how)
    else:
        records = run_all(cases, args.configuration or list(CONFIGURATIONS), USERS, policy, **how)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    print(f"{len(records)} runs, {sum(record['broken'] is not None for record in records)} broken")


if __name__ == "__main__":
    main()
