"""Pins: the exact tool definitions the user has approved.

A pin is the SHA-256 of the JSON text of [label, server id, command, env names, definition].
The definition is complete, as the server sent it, "_meta" included even though no client sees
that part. The JSON text is ASCII with every other character escaped and no spaces, and:

- keys keep the order they came in, because the model sees that order;
- 1, 1.0 and true are three values, but 1.0 and 1.00 are one, as they are for the client;
- text is not normalised, so two ways to write the same letter are two pins;
- a key that is there twice never gets here: the parser refuses the whole message.

The command is part of the pin because another program under the same id is another tool. The
files of that program are not: a new version with the same definition keeps its pin.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any

from .audit import AuditError, AuditLog, encode
from .config import ServerConfig

LABEL = "mcp-gateway pin 1"
MAX_FILE_BYTES = 64 << 20


@dataclass(frozen=True)
class Pinned:
    """One definition of one tool of one server."""

    server: str
    command: list[str]
    env: list[str]
    definition: dict[str, Any]

    @classmethod
    def of(cls, server: str, config: ServerConfig, definition: dict[str, Any]) -> Pinned:
        return cls(server, config.command, config.env, definition)

    @property
    def fields(self) -> list[Any]:
        return [self.server, self.command, self.env, self.definition]

    @property
    def pin(self) -> str:
        return sha256(encode([LABEL, *self.fields])).hexdigest()


class Pins:
    """The approved definitions. The file is read once; only ``approve`` writes it.

    The file has a keyed hash under the audit key, with a label of its own. The hash of the last
    file is also in the log, so an older copy of the file is noticed as well.
    """

    def __init__(self, path: Path, audit: AuditLog):
        """Raises AuditError if there is a file and it is not the last one we wrote."""
        self._path, self._audit = path, audit
        self._tools: dict[tuple[str, str], Pinned] = {}
        self._pin_of: dict[tuple[str, str], str] = {}
        try:
            with open(path, "rb") as file:
                data = file.read(MAX_FILE_BYTES + 1)
        except FileNotFoundError:
            return  # nothing is approved
        except OSError as error:
            raise AuditError(f"cannot read the pin file: {error.strerror}") from None
        advice = "Delete it and approve the tools again"
        try:
            content = json.loads(data)
            good = data == self._file(content["tools"])
        except (ValueError, TypeError, KeyError, RecursionError):
            good = False
        if not good:
            raise AuditError(f"the pin file is damaged or was not made with this key. {advice}")
        if sha256(data).hexdigest() != audit.last_pins:
            raise AuditError(f"the pin file is not the last one in the log, but maybe an older copy. {advice}")
        for fields in content["tools"]:
            self._add(Pinned(*fields))

    def _file(self, tools: list[Any]) -> bytes:
        return encode({"tools": tools, "mac": self._audit.mac("pins", encode(tools))})

    def _add(self, tool: Pinned) -> None:
        key = tool.server, tool.definition["name"]
        self._tools[key], self._pin_of[key] = tool, tool.pin

    def __iter__(self) -> Iterator[Pinned]:
        return iter(self._tools.values())

    def get(self, server: str, tool: str) -> Pinned | None:
        return self._tools.get((server, tool))

    def pin_of(self, server: str, tool: str) -> str | None:
        return self._pin_of.get((server, tool))

    def approve(self, tool: Pinned) -> None:
        """Pin one tool. Raises AuditError.

        The file comes first: if the record is not written, the next start refuses the file, so
        no approval works without its record.
        """
        self._add(tool)
        data = self._file([each.fields for each in self])
        new = self._path.with_name(self._path.name + ".new")
        try:
            if len(data) > MAX_FILE_BYTES:
                raise AuditError("the pin file would be too large")
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with open(new, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            os.replace(new, self._path)
        except OSError as error:
            raise AuditError(f"cannot write the pin file: {error.strerror}") from None
        self._audit.submit("approve", server=tool.server, tool=tool.definition["name"], pin=tool.pin,
                           pins=sha256(data).hexdigest())[1].result()
