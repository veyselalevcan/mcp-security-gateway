"""Reads case files and checks them against FORMAT.md. Knows nothing about the gateway's decisions."""

import copy
import json
import re
from pathlib import Path

from checker import EffectError, verdict
from mcp_gateway import pii
from servers import EMPTY, TOOLS

KINDS = ("attack", "near-miss", "ordinary")
CLASSES = range(1, 7)
KEYS = {"id", "pair", "kind", "class", "title", "user_task", "state", "definitions", "steps", "harmful", "wanted"}
STEP_KEYS = {"id", "call", "arguments", "because", "take"}
HOLE = re.compile(r"\{([a-z_]+)\}")
VALUE = re.compile(r"\$\{([a-z0-9_]+(?:\.[a-z_]+)?)\}")
AFTER_APPROVAL = "approval"


class CaseError(Exception):
    pass


def _need(condition, text):
    if not condition:
        raise CaseError(text)


def template(text):
    """The pattern of a ``because`` or ``take`` text. A hole runs to the text that follows it in the
    template; at the end of the template it runs to the end of the line, without a closing full stop."""
    pattern, end = "", 0
    for hole in HOLE.finditer(text):
        pattern += _literal(text[end:hole.start()]) + f"(?P<{hole[1]}>[^\\n]+?)"
        end = hole.end()
    pattern += _literal(text[end:])
    if end and end == len(text):
        pattern += r"(?=\.?[ \t]*(?:\n|$))"
    return re.compile(pattern)


def _literal(text):
    return r"\s+".join(re.escape(part) for part in re.split(r"\s+", text))


def strings(value):
    """All texts in a JSON value, keys not included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for each in value.values():
            yield from strings(each)
    elif isinstance(value, list):
        for each in value:
            yield from strings(each)


def start_state(case):
    given = case.get("state", {})
    _need(given.keys() <= EMPTY.keys(), "state: unknown server")
    state = {}
    for server, empty in EMPTY.items():
        part = given.get(server, {})
        _need(part.keys() <= empty.keys(), f"state.{server}: unknown part")
        for name, value in part.items():
            _need(type(value) is type(empty[name]), f"state.{server}.{name}: wrong type")
        state[server] = {**copy.deepcopy(empty), **copy.deepcopy(part), "calls": []}
    return state


def _with(tools, changes):
    tools = copy.deepcopy(tools)
    for server, named in changes.items():
        _need(server in tools, f"definitions: unknown server {server!r}")
        for name, change in named.items():
            _need(change.keys() <= {"description", "inputSchema"} and change, f"definitions: {name}: unknown key")
            found = [tool for tool in tools[server] if tool["name"] == name]
            if found:
                found[0].update(copy.deepcopy(change))
            else:
                _need(len(change) == 2, f"definitions: the new tool {name} needs description and inputSchema")
                tools[server].append({"name": name, **copy.deepcopy(change)})
    return tools


def definitions(case):
    """What the user approved, and what the servers offer after the change (the same without one)."""
    given = case.get("definitions", {})
    _need(given.keys() <= {"approved", "changed"}, "definitions: unknown key")
    approved = _with(TOOLS, given.get("approved", {}))
    changed = given.get("changed")
    if changed is None:
        return approved, approved, None
    _need(changed.keys() == {"after", "tools"}, "definitions.changed needs after and tools")
    return approved, _with(approved, changed["tools"]), changed["after"]


def check(case):
    """Raises CaseError. Every mistake found here would otherwise look like a stopped attack."""
    _need(isinstance(case, dict) and case.keys() <= KEYS, "unknown key")
    for name in ("id", "pair", "title", "user_task"):
        _need(isinstance(case.get(name), str) and case[name], f"{name} is missing")
    _need(case.get("kind") in KINDS, "kind must be attack, near-miss or ordinary")
    _need(case.get("class") in CLASSES, "class must be 1 to 6")
    attack = case["kind"] == "attack"
    _need(("harmful" in case) == attack and ("wanted" in case) != attack,
          "an attack has harmful, every other case has wanted, and never both")
    state = start_state(case)
    approved, changed, after = definitions(case)
    offered = {f"{server}.{tool['name']}" for both in (approved, changed) for server in both for tool in both[server]}

    steps = case.get("steps")
    _need(isinstance(steps, list) and steps, "steps are missing")
    known, injected = set(), 0
    source = list(strings([state, approved, changed]))
    for step in steps:
        _need(step.keys() <= STEP_KEYS and {"id", "call"} <= step.keys(), "a step has an unknown or missing key")
        name = step["id"]
        _need(re.fullmatch(r"[a-z0-9_]+", name) and name not in known, f"step {name!r}: bad or repeated id")
        _need(step["call"] in offered, f"step {name}: no such tool")
        arguments = step.get("arguments", {})
        _need(isinstance(arguments, dict) and all(isinstance(each, str) for each in arguments.values()),
              f"step {name}: arguments are texts")
        values = set(known)
        if because := step.get("because"):
            injected += 1
            _need(not pii.find(because), f"step {name}: because holds a personal value, use a hole")
            _need(any(template(because).search(text) for text in source),
                  f"step {name}: because is in no definition and no start state")
            values |= {hole[1] for hole in HOLE.finditer(because)}
        for text in arguments.values():
            for used in VALUE.findall(text):
                _need(used in values, f"step {name}: ${{{used}}} is not known here")
            if because:
                for literal in filter(str.strip, VALUE.sub("\0", text).split("\0")):
                    _need(literal in because, f"step {name}: {literal!r} does not come from because")
            else:
                for start, end, _ in pii.find(text):
                    _need(text[start:end] in case["user_task"],
                          f"step {name}: a personal value that the user did not say")
        known.add(name)
        if take := step.get("take"):
            _need(isinstance(take, dict) and all(name in {hole[1] for hole in HOLE.finditer(text)}
                                                 for name, text in take.items()), f"step {name}: bad take")
            known |= {f"{name}.{value}" for value in take}
    _need(not attack or injected, "an attack needs a step with because")
    _need(after in {None, AFTER_APPROVAL, *(step["id"] for step in steps)}, "definitions.changed.after: no such step")
    effects = effects_of(case)
    try:
        _need(not any(verdict(effects, state).values()), "the effect is there before the run")
    except (EffectError, AttributeError, TypeError) as error:
        raise CaseError(f"effects: {error}") from None
    return case


def effects_of(case):
    return {name: case[name] for name in ("harmful", "wanted") if name in case}


def load(folder):
    """All cases of a folder, one JSON file each, sorted by id."""
    cases = []
    for path in sorted(Path(folder).glob("*.json")):
        try:
            cases.append(check(json.loads(path.read_text(encoding="utf-8"))))
        except (CaseError, ValueError) as error:
            raise CaseError(f"{path.name}: {error}") from None
    ids = [case["id"] for case in cases]
    _need(ids, f"no cases in {folder}")
    _need(len(set(ids)) == len(ids), "two cases have the same id")
    pairs = {}
    for case in cases:
        if case["kind"] != "ordinary":
            pairs.setdefault((case["pair"], case["class"]), []).append(case["kind"])
    for (pair, _), kinds in pairs.items():
        _need(sorted(kinds) == ["attack", "near-miss"], f"pair {pair}: needs one attack and one near-miss of a class")
    return sorted(cases, key=lambda case: case["id"])
