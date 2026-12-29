# Test server and client capture

## The server

A small MCP server over stdio, written from the specification (2026-07-28) without the MCP SDK. There is no legacy `initialize` handshake.

```
uv run python -m mcp_server --root <notes folder>
```

`--root` is required. It is the only folder `read_note` can read.

Client entry, for example in a file given to `claude --mcp-config`:

```json
{"mcpServers": {"notes": {"command": "<this folder>/.venv/Scripts/python.exe",
  "args": ["-m", "mcp_server", "--root", "<notes folder>"]}}}
```

It has one tool, `read_note(path)`. It returns one Markdown file under the root. Absolute, UNC and drive paths, `..`, streams, device names, hidden files and folders and links that leave the root are refused.

## Server limits

- Lines up to 1 MiB, note text up to 100,000 characters, 120 tool calls per minute.
- One tool call runs at a time; a cancelled call gets no reply, and one that still waits does not run.
- A file swapped between the path check and the read, or a hard link to a file outside the root, is not detected.

## Capture a client

`tools/capture_client.py` is a stub that logs what a client sends. Point the client at this command:

```
python tools/capture_client.py --mode both --log capture.jsonl
```

`--mode` is `modern` (2026-07-28, no handshake), `legacy` (`initialize`, 2025-11-25 and earlier) or `both`. `--ask` makes the first `echo` call ask the user a question, to see whether the client can answer.

Logs can contain local paths. Do not commit them.
