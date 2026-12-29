"""Dispatch and the stdio loop.

A reader thread takes lines from the client so that a cancellation is seen while a tool
runs. One worker handles requests in order, so only one tool runs at a time.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from typing import Any

from . import __version__, protocol
from .jsonrpc import (INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, MAX_LINE_BYTES,
                      METHOD_NOT_FOUND, Notification, Request, RpcError, encode, error_message,
                      is_request_id, parse_message, read_lines, result_message)
from .tooling import Cancelled, Tool, ToolError

log = logging.getLogger("mcp_server")

SERVER_INFO = {"name": "notes-server", "version": __version__}
METHODS = ("server/discover", "tools/list", "tools/call")
MAX_RESPONSE_BYTES = 2 << 20
MAX_CALLS_PER_MINUTE = 120
QUEUE_SIZE = 32
SHUTDOWN_GRACE_S = 10.0


class Server:
    def __init__(self, tools: Sequence[Tool], max_calls_per_minute: int = MAX_CALLS_PER_MINUTE):
        self.tools = {tool.name: tool for tool in tools}
        self.definitions = [tool.definition() for tool in tools]
        self.max_calls = max_calls_per_minute
        self._calls: deque[float] = deque()

    def handle(self, request: Request, cancel: threading.Event) -> dict | None:
        """The reply to one request, or None if it was cancelled."""
        try:
            result = self._dispatch(request, cancel)
        except RpcError as error:
            return error.to_message(request.id)
        except Cancelled:
            return None
        except Exception as error:  # the message could hold paths or values: log the type only
            log.error("internal error: %s", type(error).__name__)
            return error_message(request.id, INTERNAL_ERROR, "Internal error")
        return result_message(request.id, protocol.complete(result, SERVER_INFO))

    def _dispatch(self, request: Request, cancel: threading.Event) -> dict[str, Any]:
        if request.method == "initialize":
            raise protocol.reject_initialize()
        if request.method not in METHODS:
            raise RpcError(METHOD_NOT_FOUND, "Method not found")
        protocol.check_meta(request.params)
        if request.method == "server/discover":
            return {"supportedVersions": [protocol.VERSION], "capabilities": {"tools": {}},
                    "instructions": "Read-only access to local notes.",
                    "ttlMs": 3_600_000, "cacheScope": "private"}
        if request.method == "tools/list":
            if "cursor" in request.params:  # one page only, so we never issue a cursor
                raise RpcError(INVALID_PARAMS, "Invalid params: unknown cursor")
            return {"tools": self.definitions, "ttlMs": 300_000, "cacheScope": "private"}
        return self._call(request.params, cancel)

    def _call(self, params: dict[str, Any], cancel: threading.Event) -> dict[str, Any]:
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str):
            raise RpcError(INVALID_PARAMS, "Invalid params: name must be a string")
        if not isinstance(arguments, dict):
            raise RpcError(INVALID_PARAMS, "Invalid params: arguments must be an object")
        tool = self.tools.get(name)
        if tool is None:
            raise RpcError(INVALID_PARAMS, f"Unknown tool: {name[:128]}")
        started = time.monotonic()
        try:
            self._limit_rate(started)
            text, failed = tool.call(arguments, cancel), False
        except ToolError as error:
            text, failed = str(error), True
        log.info("tools/call %s %s %.2fs", tool.name, "error" if failed else "ok",
                 time.monotonic() - started)
        return {"content": [{"type": "text", "text": text}], "isError": failed}

    def _limit_rate(self, now: float) -> None:
        while self._calls and now - self._calls[0] > 60:
            self._calls.popleft()
        if len(self._calls) >= self.max_calls:
            raise ToolError("Too many calls. Wait a minute.")
        self._calls.append(now)


def serve(server: Server, read: Callable[[int], bytes], write: Callable[[bytes], object],
          max_line_bytes: int = MAX_LINE_BYTES, grace: float = SHUTDOWN_GRACE_S) -> None:
    """Run until the input closes and the queued requests are answered."""
    work: queue.Queue[tuple[Request, threading.Event] | dict | None] = queue.Queue(QUEUE_SIZE)
    pending: dict[str | int, threading.Event] = {}
    lock = threading.Lock()

    def cancel_all() -> None:
        with lock:
            for event in pending.values():
                event.set()

    def accept(line: bytes | None) -> None:
        if line is None:
            work.put(error_message(None, INVALID_REQUEST, "Invalid request: line too long"))
            return
        if not line.strip():
            return
        try:
            message = parse_message(line)
        except RpcError as error:
            work.put(error.to_message())
            return
        if isinstance(message, Request):
            event = threading.Event()
            with lock:
                duplicate = message.id in pending
                if not duplicate:
                    pending[message.id] = event
            work.put(error_message(None, INVALID_REQUEST, "Invalid request: id already in use")
                     if duplicate else (message, event))
        elif isinstance(message, Notification) and message.method == "notifications/cancelled":
            target = message.params.get("requestId")
            if is_request_id(target):
                with lock:
                    if target in pending:
                        pending[target].set()
        # other notifications and stray responses get no reply

    def reader() -> None:
        try:
            for line in read_lines(read, max_line_bytes):
                accept(line)
        except OSError:
            pass
        finally:
            timer = threading.Timer(grace, cancel_all)
            timer.daemon = True
            timer.start()
            work.put(None)

    threading.Thread(target=reader, daemon=True).start()
    while (item := work.get()) is not None:
        if isinstance(item, dict):
            reply, request = item, None
        else:
            request, cancel = item
            reply = None if cancel.is_set() else server.handle(request, cancel)
            if cancel.is_set():
                reply = None
        try:
            if reply is not None:
                data = encode(reply)
                if len(data) > MAX_RESPONSE_BYTES:
                    data = encode(error_message(reply["id"], INTERNAL_ERROR, "Result too large"))
                write(data)
        except OSError:  # the client is gone
            cancel_all()
            return
        finally:
            if request is not None:
                with lock:
                    pending.pop(request.id, None)
