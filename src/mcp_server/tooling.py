"""What a tool is: a strict argument model and a function that returns text."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError


class ToolError(Exception):
    """A tool failed. The message goes to the client, so it must hold no local paths."""


class Cancelled(Exception):
    pass


class Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    arguments: type[Arguments]
    run: Callable[[Any, threading.Event], str]

    def definition(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.arguments.model_json_schema(),
            "annotations": {"readOnlyHint": True, "openWorldHint": False},
        }

    def call(self, arguments: dict[str, Any], cancel: threading.Event) -> str:
        try:
            checked = self.arguments.model_validate(arguments)
        except ValidationError as error:
            problems = [
                f"{'.'.join(str(part)[:40] for part in e['loc']) or 'arguments'}: {e['msg']}"
                for e in error.errors(include_url=False, include_input=False, include_context=False)[:5]
            ]
            raise ToolError("Invalid arguments. " + "; ".join(problems)) from None
        return self.run(checked, cancel)
