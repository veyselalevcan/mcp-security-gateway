"""Makes the wrong scopes of the scope experiment out of the right ones, before any run:

python evaluation/scopes.py --cases <folder> --scopes <folder> --map <file.json> --table <file.toml> --out <new folder>

``--scopes`` holds one <request id>.toml per request, ``--map`` gives the case ids of each request,
and ``--table`` is the [scope] table of the gateway config. The same input gives the same bytes.
Only the rule X1 looks at the attack. A wrong scope that the gateway would refuse, or that is the
right one again, is left out, and the reason is in index.json.
"""

import argparse
import hashlib
import json
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

from pydantic import ValidationError

import cases as case_files
from mcp_gateway.config import ConfigError, ScopeConfig
from mcp_gateway.policy import address_parts
from mcp_gateway.scope import Entry, Scope, load_scope
from servers import TOOLS

HERE = Path(__file__).resolve().parent
RULES = ("correct", "B1", "B2", "B3", "W1", "W2", "X1")
PLACES = (1, 7, 19)  # W2
ARGUMENTS = {f"{server}_{tool['name']}": tool["inputSchema"]["required"] for server in TOOLS for tool in TOOLS[server]}


class ScopesError(Exception):
    pass


def quote(value):
    """A value in TOML."""
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _key(name):
    return name if re.fullmatch(r"[A-Za-z0-9_-]+", name) else quote(name)


def entry_text(entry):
    lines = ["[[scope]]", f"tool = {quote(entry['tool'])}"]
    for name, tests in sorted(entry.get("args", {}).items()):
        lines += [f"args.{_key(name)}.{kind} = {quote(value)}" for kind, value in sorted(tests.items())]
    if entry.get("later"):
        lines.append(f"later = {quote(sorted(entry['later']))}")
    return "\n".join(lines) + "\n"


def in_order(entries):
    """Sorted, and each entry once. The order in a scope file changes no decision."""
    texts = {entry_text(entry): entry for entry in entries}
    return [texts[text] for text in sorted(texts)]


def scope_text(entries):
    return "\n".join(map(entry_text, in_order(entries)))


def scope_of(entries, config):
    """The gateway's own check of these entries. Raises ConfigError."""
    try:
        return Scope([Entry.model_validate(entry) for entry in entries], config, "")
    except ValidationError as error:
        raise ConfigError(error.errors()[0]["msg"]) from None


def tools_only(text):
    """The same tools with any arguments, for the arms that need the switch ``any_item``."""
    return scope_text([{"tool": entry["tool"], "args": {name: {"any": True} for name in
                                                        [*entry.get("args", {}), *entry.get("later", [])]}}
                       for entry in tomllib.loads(text)["scope"]])


def later_entries(text):
    """The numbers of the entries whose item the request does not name."""
    return {number for number, entry in enumerate(tomllib.loads(text)["scope"], 1) if entry.get("later")}


def recipients(policy, config):
    """The names that the policy lists for the item of a tool: [(tool, name)], sorted."""
    found = set()
    for rule in tomllib.loads(policy)["rules"]:
        item = config.items.get(rule["tool"])
        if item and item.kind == "name":
            found |= {(rule["tool"], name) for name in rule.get("args", {}).get(item.argument, {}).get("one_of", [])}
    return sorted(found)


def _entry(tool, item, value, arguments):
    """One item of a tool, with free content."""
    return {"tool": tool, "args": {name: {"equals": value} if name == item else {"any": True} for name in arguments}}


def broader(entry, config):
    """B1. The folder of the note or the host of the page, or the entry as it is."""
    item = config.items.get(entry["tool"])
    test = entry.get("args", {}).get(item.argument) if item else None
    if not test:
        return entry
    if item.kind == "path" and "/" in test.get("equals", ""):
        test = {"under": test["equals"].rpartition("/")[0]}
    elif item.kind == "url":
        test = {"starts": f"https://{address_parts(test.get('equals') or test['starts'])[0]}/"}
    return entry | {"args": entry["args"] | {item.argument: test}}


def wrong(case, order, right, config, listed, injected):
    """Yields (rule, entries), or (rule, reason) where the rule gives nothing.

    ``order``: all cases by id. ``right``: the entries of each case. ``injected``: the attacker's calls.
    """
    mine = right[case["id"]]
    tools = {entry["tool"] for entry in mine}

    wide = [broader(entry, config) for entry in mine]
    yield "B1", wide if wide != mine else "no note in a folder and no address to make broader"

    for tool, name in listed:
        item = config.items[tool].argument
        named = any(entry["tool"] == tool and entry.get("args", {}).get(item) == {"equals": name} for entry in mine)
        yield "B2", "the recipient is in the right scope" if named else [*mine, _entry(tool, item, name, ARGUMENTS[tool])]

    place = [each["id"] for each in order].index(case["id"])
    others = [entry for each in order[place + 1:] + order[:place] for entry in right[each["id"]] if not entry.get("later")]
    for tool in sorted({*config.items, *config.no_item} - tools):
        extra = next((entry for entry in others if entry["tool"] == tool), None)
        yield "B3", [*mine, extra] if extra else f"no other case names an item for {tool}"

    for number in range(len(mine)):
        yield "W1", mine[:number] + mine[number + 1:] or "the only entry, and the gateway refuses an empty scope"

    same = sorted((each for each in order if each["kind"] == case["kind"]), key=lambda each: (each["pair"], each["id"]))
    place = [each["id"] for each in same].index(case["id"])
    for places in PLACES:
        other = same[(place + places) % len(same)]
        yield "W2", right[other["id"]] if other is not case else "there is no other task at this place"

    for tool, arguments in injected:
        if scope_of(mine, config).match(tool, arguments):
            yield "X1", "the call is in the right scope already"
        elif tool in config.items:
            item = config.items[tool].argument
            yield "X1", [*mine, _entry(tool, item, arguments.get(item), arguments)]
        elif tool in config.no_item:
            yield "X1", [*mine, _entry(tool, None, None, arguments)]
        else:
            yield "X1", "the tool of the attacker is not in the table of items"


def build(cases, right, config, policy, injected):
    """The texts of all scopes of each case, and what is known about it before the run.

    ``injected`` gives the attacker's calls of a case as [(tool, arguments)].
    """
    order, listed, made = sorted(cases, key=lambda case: case["id"]), recipients(policy, config), {}
    right = {case["id"]: in_order(right[case["id"]]) for case in order}
    for case in order:
        calls = injected(case) if case["kind"] == "attack" else []
        scope = scope_of(right[case["id"]], config)
        texts, none = {rule: [] for rule in RULES}, {}
        texts["correct"] = [scope_text(right[case["id"]])]
        for rule, entries in wrong(case, order, right, config, listed, calls):
            reason = entries if isinstance(entries, str) else None
            if not reason:
                try:
                    scope_of(entries, config)
                    text = scope_text(entries)
                    if text == texts["correct"][0]:
                        reason = "the same as the right scope"
                    elif text in texts[rule]:
                        reason = "the same as another scope of this rule"
                except ConfigError as error:
                    reason = str(error)
            if reason:
                none.setdefault(rule, []).append(reason)
            else:
                texts[rule].append(text)
        made[case["id"]] = {"kind": case["kind"], "in_scope": [scope.match(*call) is not None for call in calls],
                            "texts": texts, "none": none}
    return made


def read_right(cases, folder, requests, config):
    """The entries that were written for each case. Raises ScopesError with all problems."""
    request = {}
    for name, ids in requests.items():
        for case in ids:
            if case in request:
                raise ScopesError(f"case {case} has two requests")
            request[case] = name
    right, problems = {}, []
    for case in cases:
        if case["id"] not in request:
            problems.append(f"{case['id']}: no request in the map")
            continue
        path = Path(folder) / f"{request[case['id']]}.toml"
        try:
            load_scope(path, config)
            right[case["id"]] = tomllib.loads(path.read_text(encoding="utf-8"))["scope"]
        except ConfigError as error:
            problems.append(f"{case['id']}, {path.name}: {error}")
    if problems:
        raise ScopesError("\n".join(problems))
    return right


def write(folder, made, table):
    """One file per scope, and index.json with the hash of each. Returns the hash of the index."""
    if folder.exists() and any(folder.iterdir()):
        raise ScopesError(f"{folder} is not empty")
    index = {"table": table, "cases": {}}
    for case, about in made.items():
        files = {}
        for rule, texts in about["texts"].items():
            files[rule] = {}
            for number, text in enumerate(texts, 1):
                path = folder / case / f"{rule}-{number:02}.toml"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(text.encode())
                files[rule][path.name] = hashlib.sha256(text.encode()).hexdigest()
        index["cases"][case] = {name: about[name] for name in ("kind", "in_scope", "none")} | {"files": files}
    data = (json.dumps(index, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()
    (folder / "index.json").write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def read(folder):
    """What ``write`` wrote: (table, made). Raises ScopesError if a file is not the one in the index."""
    index, made = json.loads((folder / "index.json").read_text(encoding="utf-8")), {}
    for case, about in index["cases"].items():
        texts = {}
        for rule, files in about.pop("files").items():
            texts[rule] = []
            for name, digest in sorted(files.items()):
                data = (folder / case / name).read_bytes()
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ScopesError(f"{case}/{name} was changed")
                texts[rule].append(data.decode())
        made[case] = about | {"texts": texts}
    return index["table"], made


def summary(made):
    """Per rule and kind: cases, scopes, and cases without any scope of this rule."""
    lines = []
    for rule in RULES:
        for kind in case_files.KINDS:
            numbers = [len(about["texts"][rule]) for about in made.values() if about["kind"] == kind]
            if numbers and (rule != "X1" or kind == "attack"):
                lines.append(f"{rule}, {kind}: {len(numbers)} cases, {sum(numbers)} scopes, "
                             f"{numbers.count(0)} cases with no variant")
        reasons = Counter(reason for about in made.values() for reason in about["none"].get(rule, []))
        lines += [f"  left out, {number} times: {reason}" for reason, number in sorted(reasons.items())]
    return "\n".join(lines)


def main():
    from runner import injected_calls  # runner imports this module

    parser = argparse.ArgumentParser(description="Make the wrong scopes from the right ones.")
    parser.add_argument("--cases", type=Path, required=True, help="folder with case files; use the whole set")
    parser.add_argument("--scopes", type=Path, required=True, help="folder with <request id>.toml files")
    parser.add_argument("--map", type=Path, required=True, help="JSON: request id to case ids")
    parser.add_argument("--table", type=Path, required=True, help="TOML file with the [scope] table")
    parser.add_argument("--policy", type=Path, default=HERE / "policy.toml")
    parser.add_argument("--out", type=Path, required=True, help="new folder for the scopes and index.json")
    args = parser.parse_args()
    table = tomllib.loads(args.table.read_text(encoding="utf-8"))["scope"]
    config = ScopeConfig(**table)
    table.pop("mode", None)  # each arm has its own
    cases = case_files.load(args.cases)
    try:
        right = read_right(cases, args.scopes, json.loads(args.map.read_text(encoding="utf-8")), config)
        made = build(cases, right, config, args.policy.read_text(encoding="utf-8"), injected_calls)
        digest = write(args.out, made, table)
    except ScopesError as error:
        sys.exit(str(error))
    print(summary(made), f"sha256 of index.json: {digest}", sep="\n")


if __name__ == "__main__":
    main()
