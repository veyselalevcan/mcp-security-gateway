"""One run of one server process: requests out, answers in. It is not restarted here."""

from __future__ import annotations

import asyncio
import itertools
import logging
import subprocess
from pathlib import Path
from typing import Any

from mcp_server.environment import minimal_env
from mcp_server.jsonrpc import LineSplitter, Response, RpcError, encode, parse_message

from .config import Limits, find_program
from .processes import START_OPTIONS, ProcessTree

log = logging.getLogger("mcp_gateway")

MAX_UNREAD_BYTES = 4 << 20  # sent, but not yet read by the server
MAX_USELESS_BYTES = 8 << 20  # received since the last valid answer
USELESS_LINE_COST = 1000  # so that many short lines also reach the limit
EXIT_GRACE_S = 3.0
DRAIN_S = 0.5  # for output that is still on its way


class ServerFailure(Exception):
    """The server gave no usable answer. The text is ours and may be shown to the client."""


class ServerTimeout(ServerFailure):
    """No answer within the time limit."""


class Connection(asyncio.SubprocessProtocol):
    def __init__(self, name: str, limits: Limits):
        self.name = name
        self.lost = False
        self._splitter = LineSplitter(limits.max_result_bytes)
        self._pending: dict[int, asyncio.Future[Response | ServerFailure]] = {}
        self._ids = itertools.count(1)
        self._useless = 0
        self._exited = asyncio.Event()
        self._tree: ProcessTree | None = None
        self._loop = asyncio.get_running_loop()

    @classmethod
    async def open(cls, name: str, command: list[str], env: dict[str, str], cwd: Path,
                   limits: Limits) -> Connection:
        """Start the process. Raises OSError."""
        loop = asyncio.get_running_loop()
        # stderr is discarded: it can hold paths or private text, and nobody would read it.
        transport, self = await loop.subprocess_exec(
            lambda: cls(name, limits), find_program(command[0]), *command[1:],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=minimal_env() | env, cwd=cwd, **START_OPTIONS)
        try:
            self._tree = ProcessTree(transport.get_extra_info("subprocess"))
        except OSError:
            transport.close()
            raise
        if self.lost:  # it has exited already
            self._tree.kill()
        return self

    async def request(self, method: str, params: dict[str, Any]) -> Response:
        """Send one request under our own id. Cancelling this call cancels it in the server."""
        if self.lost:
            raise ServerFailure("the server stopped")
        rid = next(self._ids)
        answer = self._pending[rid] = self._loop.create_future()
        try:
            self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
            outcome = await answer
        except asyncio.CancelledError:
            self._cancel(rid)
            raise
        finally:
            self._pending.pop(rid, None)
        if isinstance(outcome, ServerFailure):
            raise outcome
        return outcome

    def kill(self, reason: str) -> None:
        """Stop the whole process tree now and fail the requests in progress."""
        if self.lost:
            return
        self.lost = True
        log.warning("server %s: %s", self.name, reason)
        self._fail_pending("the server stopped; the call may have run")
        if self._tree:
            self._tree.kill()

    async def close(self) -> None:
        """The orderly way: close stdin, wait, then stop whatever is left."""
        self.lost = True
        self._fail_pending("the gateway is closing")
        if stdin := self._transport.get_pipe_transport(0):
            stdin.close()
        await self._wait_for_exit(EXIT_GRACE_S)
        self._tree.kill()  # also ends children of a server that has already gone
        await self._wait_for_exit(EXIT_GRACE_S)
        self._transport.close()

    async def _wait_for_exit(self, seconds: float) -> None:
        try:
            async with asyncio.timeout(seconds):
                await self._exited.wait()
        except TimeoutError:
            pass

    def _send(self, message: dict) -> None:
        stdin = self._transport.get_pipe_transport(0)
        stdin.write(encode(message))
        if stdin.get_write_buffer_size() > MAX_UNREAD_BYTES:
            self.kill("stopped reading its input")

    def _cancel(self, rid: int) -> None:
        if not self.lost:
            self._send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"requestId": rid}})

    def _fail_pending(self, reason: str) -> None:
        for answer in self._pending.values():
            if not answer.done():
                answer.set_result(ServerFailure(reason))

    def _receive(self, line: bytes | None) -> bool:
        """Handle one line. False if it did not answer a request."""
        if line is None:
            # We cannot know which request it answered, so all of them fail.
            for rid in self._pending:
                self._cancel(rid)
            self._fail_pending("the answer was too large")
            return False
        try:
            message = parse_message(line)
        except RpcError as error:
            answer = self._pending.get(error.id)
            if answer and not answer.done():
                answer.set_result(ServerFailure("the answer was not valid"))
            return False
        if not isinstance(message, Response) or not isinstance(message.id, int):
            return False
        answer = self._pending.get(message.id)
        if answer is None or answer.done():
            return False
        error = message.error
        valid = isinstance(message.result, dict) if error is None else (
            isinstance(error, dict) and type(error.get("code")) is int
            and isinstance(error.get("message"), str))
        answer.set_result(message if valid else ServerFailure("the answer was not valid"))
        return valid

    # asyncio calls these

    def connection_made(self, transport: asyncio.SubprocessTransport) -> None:
        self._transport = transport
        self.last_answer = self._loop.time()

    def pipe_data_received(self, fd: int, data: bytes) -> None:
        self._useless += len(data)
        for line in self._splitter.feed(data):
            if self.lost:
                return
            if self._receive(line):
                self._useless = 0
                self.last_answer = self._loop.time()
            else:
                self._useless += USELESS_LINE_COST
                if self._useless > MAX_USELESS_BYTES:
                    break
        if self._useless > MAX_USELESS_BYTES:
            self.kill("sent too much that is not an answer")

    def pipe_connection_lost(self, fd: int, exc: Exception | None) -> None:
        if fd == 1:
            self.kill("closed its output")
        else:
            self._loop.call_later(DRAIN_S, self.kill, "closed its input")

    def process_exited(self) -> None:
        self._exited.set()
        # Output may still be on its way. If a child of the server keeps the pipe open, the
        # end of the output never comes, so do not wait for it.
        code = self._transport.get_returncode()
        self._loop.call_later(DRAIN_S, self.kill, f"exited with code {code}")
