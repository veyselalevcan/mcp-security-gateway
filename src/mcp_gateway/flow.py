"""The flow rule: what a run has seen decides what it may still send or write.

A run is one start of the gateway. It has two labels, "private_seen" and "untrusted_seen". A
label is added when a call is sent to a server whose answers may hold such data, before any
answer can come back, so errors, time-outs, crashes and questions of the server count as well.
The agent also reads the tool definitions, so a run starts untrusted if nobody reviewed those of
a server. Nothing takes a label away; only a new run starts without the labels of answers. Labels
never change the tool list, only decisions, and only to a stricter one.

The gateway sees calls, not the request of the user. It cannot tell an address or a value that the
user gave from one that a page gave, so in an untrusted run it takes all of them as untrusted.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .config import FlowConfig, ServerConfig
from .policy import Action

PRIVATE, UNTRUSTED = "private_seen", "untrusted_seen"
LABEL_OF = {"private": PRIVATE, "untrusted": UNTRUSTED}
STRICTNESS: dict[Action, int] = {"allow": 0, "ask": 1, "deny": 2}
# Only the plain form of an address, which every program reads in the same way: no user name, port,
# dot at the end, escape or other alphabet in the host. No query either: it can order something.
_ADDRESS = re.compile(r"[Hh][Tt][Tt][Pp][Ss]://([A-Za-z0-9.-]+)(?:/[!->@-\[\]-~]*)?")


def stricter(one: Action, two: Action) -> Action:
    return max(one, two, key=STRICTNESS.__getitem__)


def host_of(address: Any) -> str | None:
    """The host of a plain https address in small letters, or None for anything else."""
    match = _ADDRESS.fullmatch(address) if isinstance(address, str) else None
    return match[1].lower() if match else None


@dataclass(frozen=True)
class FlowDecision:
    action: Action = "allow"
    rule: str | None = None  # the key in the [flow] table


class Flow:
    def __init__(self, config: FlowConfig, servers: Mapping[str, ServerConfig]):
        self._config = config
        both = list(LABEL_OF)
        self._adds = {name: frozenset(LABEL_OF[label] for label in (
            both if server.output_labels is None else server.output_labels))
            for name, server in servers.items()}
        self._labels: frozenset[str] = frozenset()
        self._sources: dict[str, dict[str, None]] = {}  # label -> what set it, the first one first
        for name, server in servers.items():
            if server.definitions == "untrusted":
                self._labels = frozenset({UNTRUSTED})
                self._sources.setdefault(UNTRUSTED, {})[f"tool definitions of {name}"] = None

    @property
    def labels(self) -> frozenset[str]:
        return self._labels

    @property
    def sources(self) -> dict[str, tuple[str, ...]]:
        """For the user: what set each label."""
        return {label: tuple(sources) for label, sources in self._sources.items()}

    def add(self, server: str) -> list[str]:
        """Called when a call is sent. Returns the labels that are new in this run."""
        for label in self._adds[server]:
            self._sources.setdefault(label, {})[f"answers of {server}"] = None
        new = self._adds[server] - self._labels
        self._labels |= new
        return sorted(new)

    def decide(self, tool: str, arguments: Any = None, restores: bool = False) -> FlowDecision:
        """The decision with the labels of this moment.

        ``arguments`` are those the server would get. ``restores``: personal values are put back in
        them. In an untrusted run such a call counts as outgoing whatever the lists say, and is
        never just allowed.
        """
        config, unlisted = self._config, not self.is_listed(tool)
        if UNTRUSTED not in self._labels:
            return FlowDecision()
        outgoing = unlisted or restores or tool in config.outgoing_tools
        rules: list[str] = []  # of two equal answers the first is named
        if PRIVATE in self._labels and (outgoing or tool in config.lookup_tools):
            rules.append("private_and_untrusted_then_outgoing")
        if unlisted or tool in config.write_tools:
            rules.append("untrusted_then_write")
        if outgoing and (restores or not self._to_known_host(tool, arguments)):
            rules.append("untrusted_then_outgoing")
        found = FlowDecision()
        for rule in rules:
            action = getattr(config, rule)
            if restores:
                action = stricter(action, "ask")
            if STRICTNESS[action] > STRICTNESS[found.action]:
                found = FlowDecision(action, rule)
        return found

    def _to_known_host(self, tool: str, arguments: Any) -> bool:
        known = self._config.known_hosts.get(tool)
        return (known is not None and isinstance(arguments, dict) and arguments.keys() == {known.argument}
                and host_of(arguments[known.argument]) in known.hosts)

    def is_listed(self, tool: str) -> bool:
        config = self._config
        return any(tool in tools for tools in (config.outgoing_tools, config.lookup_tools,
                                               config.write_tools, config.other_tools))

    def kind(self, tool: str) -> str:
        """For the user: what the [flow] table says about this tool."""
        config = self._config
        kinds = [text for text, tools in (("outgoing", config.outgoing_tools),
                                          ("a lookup that outsiders can see", config.lookup_tools),
                                          ("writing", config.write_tools)) if tool in tools]
        if kinds:
            return " and ".join(kinds)
        if tool in config.other_tools:
            return "neither outgoing nor writing"
        return "in no list, so it counts as outgoing and writing"
