"""The ``tools`` command: shows what the servers offer now, and lets the user approve it.

Everything a server sent is printed as ASCII, with all other characters escaped, and every line
of it starts with the margin "  | ". So a definition cannot hide a character, move the cursor
or look like a line of ours.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .config import Config
from .connection import ServerFailure
from .flow import Flow
from .pins import Pinned, Pins
from .policy import Policy
from .schema import Schema, SchemaError
from .upstream import Listing, Upstream

WIDTH = 74


def shown(text: str) -> str:
    """``text`` is ASCII. Long lines are cut into pieces, each with the margin."""
    return "\n".join(f"  | {line[start:start + WIDTH]}" for line in text.split("\n")
                     for start in range(0, len(line) or 1, WIDTH))


def _json(value: Any, indent: int | None = None) -> str:
    return json.dumps(value, indent=indent)  # ASCII


def changes(old: Any, new: Any, where: str) -> Iterator[str]:
    """Every difference between two JSON values, one line each. The work grows with their size only."""
    if isinstance(old, dict) and isinstance(new, dict):
        for key in old:
            if key not in new:
                yield f"- {where}[{_json(key)}]: {_json(old[key])}"
        for key in new:
            if key not in old:
                yield f"+ {where}[{_json(key)}]: {_json(new[key])}"
            else:
                yield from changes(old[key], new[key], f"{where}[{_json(key)}]")
        if [key for key in old if key in new] != [key for key in new if key in old]:
            yield f"~ {where}: the order of the keys"
    elif isinstance(old, list) and isinstance(new, list):
        for number, (one, two) in enumerate(zip(old, new, strict=False)):
            yield from changes(one, two, f"{where}[{number}]")
        for sign, items in ("-", old[len(new):]), ("+", new[len(old):]):
            for item in items:
                yield f"{sign} {where}[..]: {_json(item)}"
    elif _json(old) != _json(new):
        yield f"- {where}: {_json(old)}"
        yield f"+ {where}: {_json(new)}"


def texts(value: Any, where: str = "definition") -> Iterator[tuple[str, str]]:
    """Every text in a definition that has a space in it, so more than a name, and where it stands."""
    if isinstance(value, str) and any(character.isspace() for character in value.strip()):
        yield where, value
    elif isinstance(value, list):
        for number, item in enumerate(value):
            yield from texts(item, f"{where}[{number}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from texts(key, f"{where}: a key")
            yield from texts(item, f"{where}[{_json(key)}]")


def _describe(tool: Pinned, before: Pinned | None, policy: Policy, flow: Flow | None,
              say: Callable[[str], None]) -> None:
    name = f"{tool.server}_{tool.definition['name']}"
    say(f"\n{'CHANGED' if before else 'NEW'} tool {name}")
    say("  Complete definition:")
    say(shown(_json(tool.definition, 2)))
    say("  The agent reads these texts, and may do what they say. A text should only explain the tool.")
    say("  Do not approve it if one tells the agent to do, send, hide or remember something:")
    for where, words in texts(tool.definition):
        say(shown(f"{where}:"))
        say(shown(_json(words)))
    say("  Program and names of extra environment variables:")
    say(shown(_json([tool.command, tool.env])))
    if before:
        say("  What changed (- before, + now):")
        for label in ("command", "env", "definition"):
            for line in changes(getattr(before, label), getattr(tool, label), label):
                say(shown(line))
    try:
        for where in Schema(tool.definition["inputSchema"]).unchecked:
            say("  The gateway does not check this part of the input schema:")
            say(shown(_json(where)))
    except SchemaError as error:
        say(f"  This tool cannot be used: {error}.")
    if not policy.may_allow(name):
        say("  No rule can allow this tool, so it stays hidden even if you approve it.")
    if flow:
        say(f"  In the [flow] table: {flow.kind(name)}.")
    say(f"  Pin {tool.pin}")


async def _collect(config: Config, folder: Path) -> dict[str, Listing | ServerFailure]:
    hide = "pii" not in config.switched_off
    upstreams = [Upstream(name, server, config.limits, folder, hide) for name, server in config.servers.items()]
    try:
        found = await asyncio.gather(*(u.list_tools() for u in upstreams), return_exceptions=True)
    finally:
        await asyncio.gather(*(u.close() for u in upstreams), return_exceptions=True)
    for each in found:
        if isinstance(each, BaseException) and not isinstance(each, ServerFailure):
            raise each
    return {upstream.name: each for upstream, each in zip(upstreams, found, strict=True)}


def review(config: Config, folder: Path, audit: AuditLog, ask: Callable[[str], str],
           say: Callable[[str], None]) -> None:
    """Ask about each tool that is new or changed.

    The servers are asked once and stopped before the first question, so what is approved can only
    be what was shown. Raises AuditError if the pin file cannot be trusted or written.
    """
    pins, policy = Pins(audit.paths.pins, audit), Policy(config.rules)
    flow = Flow(config.flow, config.servers) if config.flow else None
    offered: set[str] = set()
    for server, listing in asyncio.run(_collect(config, folder)).items():
        labels = config.servers[server].output_labels
        say(f"\nServer {server}")
        say(f"  Its answers may hold: {'private and untrusted data (no output_labels in the config)'
                                       if labels is None else ' and '.join(labels) or 'nothing special'}")
        if flow:
            say(f"  Its tool definitions count as {
                'reviewed (definitions in the config)' if config.servers[server].definitions == 'reviewed'
                else 'untrusted text in every run, also after you approve them'}")
        if isinstance(listing, ServerFailure):
            say(f"  no tool list: {listing}")
            continue
        for name, tool in listing.tools.items():
            offered.add(f"{server}_{name}")
            if pins.pin_of(server, name) == tool.pin:
                say(f"  approved: {name}" + (f" ({flow.kind(f'{server}_{name}')})" if flow else ""))
                continue
            try:
                _describe(tool.pinned, pins.get(server, name), policy, flow, say)
            except RecursionError:
                say("  Nested too deeply to show, so it cannot be approved.")
                continue
            if ask("  Approve exactly this definition? Type yes: ").strip().lower() == "yes":
                pins.approve(tool.pinned)
                say("  Approved.")
            else:
                say("  Not approved.")
    for rule in config.rules:
        if rule.tool not in offered:
            say(f"\nRule {rule.id} names the tool {rule.tool}, which no server offers now.")
    for name in dict.fromkeys(config.flow_tools):
        if name not in offered:
            say(f"\nThe [flow] table names the tool {name}, which no server offers now.")
