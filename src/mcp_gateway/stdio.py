"""The stdio side towards the client.

Reading and writing block, so each has a thread; everything else runs in the event loop.
"""

from __future__ import annotations

import asyncio
import logging
import queue
import threading
from collections.abc import Callable

from mcp_server.jsonrpc import (INTERNAL_ERROR, INVALID_REQUEST, LineSplitter, Notification, Request,
                                RpcError, encode, error_message, is_request_id, parse_message,
                                result_message)

from .gateway import Gateway

log = logging.getLogger("mcp_gateway")

SHUTDOWN_GRACE_S = 10.0
FLUSH_S = 2.0
MAX_UNSENT_BYTES = 8 << 20


class Session:
    """One client. ``read(n)`` returns b"" at the end; ``write`` raises OSError if the client is gone."""

    def __init__(self, gateway: Gateway, read: Callable[[int], bytes], write: Callable[[bytes], object],
                 max_line_bytes: int | None = None):
        self._gateway, self._read, self._write = gateway, read, write
        self._splitter = LineSplitter(max_line_bytes or gateway.limits.max_line_bytes)
        self._tasks: dict[str | int, asyncio.Task[None]] = {}
        self._loop = asyncio.get_running_loop()
        self._input_ended = asyncio.Event()
        self._client_gone = False
        self._unsent = 0
        self._unsent_changed = threading.Condition()
        self._replies: queue.SimpleQueue[bytes | None] = queue.SimpleQueue()
        self._writer = threading.Thread(target=self._write_replies, daemon=True)

    async def run(self, grace: float = SHUTDOWN_GRACE_S) -> None:
        """Until the input ends and the open requests are answered, or ``grace`` has passed."""
        self._writer.start()
        threading.Thread(target=self._read_input, daemon=True).start()
        try:
            await self._input_ended.wait()
            if self._tasks and not self._client_gone:
                await asyncio.wait(self._tasks.values(), timeout=grace)
        finally:
            tasks = list(self._tasks.values())
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._replies.put(None)
            self._writer.join(FLUSH_S)

    # in the event loop

    def _feed(self, chunk: bytes, taken: threading.Event) -> None:
        try:
            for line in self._splitter.feed(chunk) if chunk else self._splitter.end():
                self._accept(line)
        finally:
            if not chunk:
                self._input_ended.set()
            taken.set()

    def _accept(self, line: bytes | None) -> None:
        if line is None:
            self._reply(error_message(None, INVALID_REQUEST, "Invalid request: line too long"))
            return
        if not line.strip():
            return
        try:
            message = parse_message(line)
        except RpcError as error:
            self._reply(error.to_message())
            return
        if isinstance(message, Request):
            if message.id in self._tasks:
                self._reply(error_message(None, INVALID_REQUEST, "Invalid request: id already in use"))
            elif len(self._tasks) >= self._gateway.limits.max_requests:
                self._reply(error_message(message.id, INTERNAL_ERROR, "Too many requests in progress"))
            else:
                task = self._tasks[message.id] = self._loop.create_task(self._handle(message))
                task.add_done_callback(lambda _: self._tasks.pop(message.id))
        elif isinstance(message, Notification) and message.method == "notifications/cancelled":
            target = message.params.get("requestId")
            if is_request_id(target) and target in self._tasks:
                self._tasks[target].cancel()
        # other notifications and stray responses get no reply

    async def _handle(self, request: Request) -> None:
        try:
            try:
                message = result_message(request.id, await self._gateway.handle(request))
            except RpcError as error:
                message = error.to_message(request.id)
            data = encode(message)
        except Exception as error:  # the message could hold paths or values: log the type only
            log.error("internal error: %s", type(error).__name__)
            data = encode(error_message(request.id, INTERNAL_ERROR, "Internal error"))
        self._send(data)

    def _reply(self, message: dict) -> None:
        self._send(encode(message))

    def _send(self, data: bytes) -> None:
        with self._unsent_changed:
            self._unsent += len(data)
        self._replies.put(data)

    def _lose_client(self) -> None:
        self._client_gone = True
        self._input_ended.set()
        for task in self._tasks.values():
            task.cancel()

    # in the two threads

    def _read_input(self) -> None:
        chunk = b"start"
        while chunk:
            with self._unsent_changed:  # a client that does not read gets no more service
                self._unsent_changed.wait_for(lambda: self._unsent < MAX_UNSENT_BYTES)
            try:
                chunk = self._read(65536)
            except OSError:
                chunk = b""
            taken = threading.Event()
            if not self._in_loop(self._feed, chunk, taken):
                return
            taken.wait()

    def _write_replies(self) -> None:
        while (data := self._replies.get()) is not None:
            try:
                self._write(data)
            except OSError:
                self._in_loop(self._lose_client)
                return
            with self._unsent_changed:
                self._unsent -= len(data)
                self._unsent_changed.notify()

    def _in_loop(self, function: Callable, *args: object) -> bool:
        try:
            self._loop.call_soon_threadsafe(function, *args)
        except RuntimeError:  # the loop is closed: we are shutting down
            return False
        return True
