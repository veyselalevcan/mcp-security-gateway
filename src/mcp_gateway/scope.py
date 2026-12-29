"""The scope of a task: which tools the user's request needs, and on which items.

The user gives it as a file when the gateway starts. It is read once, and nothing that arrives later
can set, show or widen it. A call is in scope only if an entry for its tool says YES to every
argument, see ``policy``: a missing argument, one that the entry does not name, or a value that the
server may read in another way is out of scope, and such a call is refused.

The item is the argument that names the target of a call. The config says which argument that is.

With the text of the user's request as well, an entry settles a question only if the request names its
item, see ``request``. That text has to come from the same trusted side as the scope file.
"""

from __future__ import annotations

import hashlib
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .config import ConfigError, ScopeConfig
from .policy import ArgumentTest, Result, ToolName, address_parts, path_parts
from .request import Request, load_request

_ITEM_TESTS = {"path": {"equals", "under"}, "url": {"equals", "starts"}, "name": {"equals"}}
_CONTENT_TESTS = {"equals", "any"}


@dataclass(frozen=True)
class Match:
    entry: int  # its place in the file, from 1
    later: bool  # the request does not name the item
    fixed: bool  # the entry fixes the value of every argument
    named: bool = True  # the request names the item, or there is no request check


class Entry(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    tool: ToolName
    args: dict[str, ArgumentTest] = {}
    later: list[str] = []

    def problem(self, config: ScopeConfig, any_item: bool = False) -> str | None:
        """What is wrong with the entry. Names keys, never values. ``any_item`` is for experiments."""
        item = config.items.get(self.tool)
        if item is None and self.tool not in config.no_item:
            return "the config does not say which argument of the tool is the item"
        for name in self.later:
            if item is None or name != item.argument or name in self.args:
                return "'later' is only for the item, and the item then has no test"
        if item and item.argument not in self.args and not self.later:
            return "the item needs a test or 'later'"
        for name, test in self.args.items():
            is_item = item is not None and name == item.argument
            given = test.model_dump(exclude_none=True).keys()
            allowed = _ITEM_TESTS[item.kind] if is_item else _CONTENT_TESTS
            if any_item and test.any:
                continue
            if len(given) != 1 or not given <= allowed:
                return f"args.{name}: needs one of these tests: {', '.join(sorted(allowed))}"
            if is_item and not _plain(item.kind, test):
                return f"args.{name}: not a plain value for an item"
        return None

    def matches(self, arguments: Any) -> bool:
        if not isinstance(arguments, dict) or arguments.keys() != self.args.keys() | set(self.later):
            return False
        return (all(type(arguments[name]) in (str, int) for name in self.later)
                and all(test.check(arguments[name]) is Result.YES for name, test in self.args.items()))


def _plain(kind: str, test: ArgumentTest) -> bool:
    if kind == "name":
        return type(test.equals) is int or (isinstance(test.equals, str) and bool(test.equals.strip()))
    if test.equals is None:  # 'under' and 'starts' were checked by ArgumentTest
        return test.under != "."  # all notes: that is 'any' under another name
    parts = path_parts if kind == "path" else address_parts
    return isinstance(test.equals, str) and parts(test.equals) is not None


class _File(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    scope: list[Entry] = Field(min_length=1)


class Scope:
    def __init__(self, entries: list[Entry], config: ScopeConfig, digest: str, any_item: bool = False,
                 request: Request | None = None):
        """Raises ConfigError. ``digest`` is the hash of the file. ``request`` None: no request check."""
        self.mode, self.digest = config.mode, digest
        self.request_digest = request.digest if request else None
        self._entries: dict[str, list[tuple[int, Entry]]] = {}
        self._unnamed: set[int] = set()
        for number, entry in enumerate(entries, 1):
            if problem := entry.problem(config, any_item):
                raise ConfigError(f"scope entry {number}: {problem}")
            self._entries.setdefault(entry.tool, []).append((number, entry))
            item = config.items.get(entry.tool)
            test = entry.args.get(item.argument) if item else None
            if request and not (test and request.names(item.kind, test)):
                self._unnamed.add(number)

    def match(self, tool: str, arguments: Any) -> Match | None:
        """The entry that this call is in, or None. One with 'later' goes first, as it settles nothing,
        then one that the request names, then one that fixes all arguments."""
        found = [Match(number, bool(entry.later),
                       not entry.later and all(test.equals is not None for test in entry.args.values()),
                       number not in self._unnamed)
                 for number, entry in self._entries.get(tool, []) if entry.matches(arguments)]
        return max(found, key=lambda match: (match.later, match.named, match.fixed), default=None)

    def settles(self, match: Match, more_content: bool) -> bool:
        """Whether this call needs no question. ``more_content``: it brings more than its arguments."""
        if match.later or not match.named or self.mode == "deny_only":
            return False
        return self.mode == "settle_all" or (match.fixed and not more_content)


def load_scope(path: Path, config: ScopeConfig | None, any_item: bool = False,
               request: Path | None = None) -> Scope:
    """``request`` is a file with the text of the user's request. Raises ConfigError. Its text names
    keys, never values."""
    if config is None:
        raise ConfigError("scope: a scope file needs the [scope] table in the config")
    try:
        data = path.read_bytes()
        file = _File.model_validate(tomllib.loads(data.decode("utf-8")))
    except OSError as error:
        raise ConfigError(f"cannot read the scope file: {error.strerror}") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        raise ConfigError("the scope file is not valid TOML") from None
    except ValidationError as error:
        raise ConfigError("\n".join(f"scope file: {'.'.join(map(str, e['loc']))}: {e['msg']}"
                                    for e in error.errors())) from None
    return Scope(file.scope, config, hashlib.sha256(data).hexdigest(), any_item,
                 load_request(request) if request else None)
