"""The server of the direct tests as a process: python demo_server.py NOTES."""

import os
import sys
from pathlib import Path

from mcp_server.notes import read_note_tool
from mcp_server.server import Server, serve
from search_tool import search_tool

if __name__ == "__main__":
    tools = [read_note_tool(Path(sys.argv[1]), 1000), search_tool()]
    serve(Server(tools, max_calls_per_minute=10**9), lambda size: os.read(0, size),
          lambda data: os.write(1, data))
