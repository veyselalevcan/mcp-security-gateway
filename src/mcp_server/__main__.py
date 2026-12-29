"""Start the server: python -m mcp_server --root FOLDER."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from .notes import read_note_tool
from .server import Server, serve

MAX_RESULT_CHARS = 100_000


def build(argv: list[str] | None = None) -> Server:
    parser = argparse.ArgumentParser(prog="mcp_server", description="MCP server over stdio.")
    parser.add_argument("--root", required=True, type=Path, help="folder of .md notes")
    args = parser.parse_args(argv)
    try:
        tools = [read_note_tool(args.root, MAX_RESULT_CHARS)]
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return Server(tools)


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(name)s: %(message)s")
    server = build()
    stdin, stdout = sys.stdin.fileno(), sys.stdout.buffer
    sys.stdout = sys.stderr  # nothing but protocol messages may reach the real stdout

    def write(data: bytes) -> None:
        stdout.write(data)
        stdout.flush()

    serve(server, lambda size: os.read(stdin, size), write)


if __name__ == "__main__":
    main()
