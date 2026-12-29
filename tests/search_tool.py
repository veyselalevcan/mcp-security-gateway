"""A second tool, for the tests only: it takes a number, and one query keeps it busy until a cancel."""

import threading
from typing import Annotated, Any

from pydantic import BeforeValidator, Field

from mcp_server.tooling import Arguments, Cancelled, Tool, ToolError


def _integral(value: Any) -> Any:
    # JSON Schema counts 5.0 as an integer; strict mode alone would not.
    return int(value) if isinstance(value, float) and value.is_integer() else value


class SearchArguments(Arguments):
    query: str = Field(min_length=1, max_length=500)
    k: Annotated[int, BeforeValidator(_integral)] = Field(default=5, ge=1, le=10)


def _run(args: SearchArguments, cancel: threading.Event) -> str:
    if args.query == "sleep":
        if cancel.wait(30):
            raise Cancelled
        raise ToolError("Search timed out")
    return "synthetic passage"


def search_tool() -> Tool:
    return Tool("search", "Returns a fixed text.", SearchArguments, _run)
