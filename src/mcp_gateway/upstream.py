"""One configured server: starts it, restarts it after a crash, limits its calls, lists its tools."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_server.jsonrpc import Response, encode
from mcp_server.protocol import META, VERSION

from . import __version__, pii
from .config import Limits, ServerConfig
from .connection import Connection, ServerFailure, ServerTimeout
from .pins import Pinned

log = logging.getLogger("mcp_gateway")

CLIENT_INFO = {"name": "mcp-gateway", "version": __version__}
MAX_PAGES = 50
MAX_TTL_MS = 300_000
MAX_NAME = 128
FIRST_RETRY_S, LAST_RETRY_S = 1.0, 60.0
SILENT_CALLS = 3


def request_meta(capabilities: dict[str, Any]) -> dict[str, Any]:
    """All the ``_meta`` a server gets. Nothing else from the client's ``_meta`` is passed on."""
    return {META + "protocolVersion": VERSION, META + "clientInfo": CLIENT_INFO,
            META + "clientCapabilities": capabilities}


def _size(tool: Any) -> int:
    try:
        return len(encode({"tool": [{"tool": [tool]}]}))  # nested deeper than in our own answer
    except RecursionError:
        raise ServerFailure("the tool list was not valid") from None


class NotSent(ServerFailure):
    """Something changed since the call was checked, so it was not sent."""

    def __init__(self, outcome: str, text: str):
        super().__init__(f"{text}; the call was not sent")
        self.outcome = outcome  # for the log


@dataclass(frozen=True)
class Tool:
    pinned: Pinned  # complete, as the server sent it
    pin: str

    @property
    def shown(self) -> dict[str, Any]:
        """What a client may see. ``_meta`` is between the server and us."""
        return {key: value for key, value in self.pinned.definition.items() if key != "_meta"}


@dataclass(frozen=True)
class Listing:
    tools: dict[str, Tool]  # by the server's own name
    ttl_ms: int
    connection: Connection
    expires: float


class Upstream:
    def __init__(self, name: str, config: ServerConfig, limits: Limits, folder: Path,
                 hide_pii_names: bool = True):
        self.name, self.config, self.limits, self.folder = name, config, limits, folder
        self._hide_pii_names = hide_pii_names  # a name goes into the log and the pin file
        self._connection: Connection | None = None
        self._has_tools = False
        self._listing: Listing | None = None
        self._start_task: asyncio.Task[bool] | None = None
        self._list_task: asyncio.Task[Listing | ServerFailure] | None = None
        self._retry_at = 0.0
        self._retry_wait = FIRST_RETRY_S
        self._calls = 0
        self._slots = asyncio.Semaphore(limits.max_active)
        self._silent_calls = 0
        self._closed = False

    async def call(self, params: dict[str, Any], pin: str | None = None,
                   last_check: Callable[[], None] = lambda: None) -> Response:
        """Run one tools/call. Raises ServerFailure.

        With ``pin`` the call is sent only if the process that gets it has listed the tool with
        exactly that definition. The server may have restarted while the call waited.
        ``last_check`` runs in the same step as the sending. It may raise NotSent.
        """
        if self._calls >= self.limits.max_active + self.limits.max_queued:
            raise ServerFailure("the server has too many calls in progress")
        self._calls += 1
        connection = None
        try:
            async with asyncio.timeout(self.limits.call_timeout), self._slots:
                connection = await self._connect()
                # The only await from here until the request is written is the one in the next lines.
                if pin is not None:
                    if self._listing is None or self._listing.connection is not connection:
                        await self.list_tools()
                    listing = self._listing
                    if listing is None or listing.connection is not connection:
                        raise NotSent("definition_changed", "the server restarted")
                    tool = listing.tools.get(params["name"])
                    if tool is None or tool.pin != pin:
                        raise NotSent("definition_changed", "the definition of the tool changed")
                last_check()
                response = await connection.request("tools/call", params)
                self._silent_calls = 0
                return response
        except TimeoutError:
            if connection:
                self._note_silence(connection)
            raise ServerTimeout("no answer in time; the call may have run") from None
        finally:
            self._calls -= 1

    async def find_tool(self, tool: str) -> Tool | None:
        """The tool as the server last listed it. Asks the server only if the list may be old."""
        listing = self._listing
        if listing is None or listing.connection.lost or (
                tool not in listing.tools and asyncio.get_running_loop().time() >= listing.expires):
            listing = await self.list_tools()
        return listing.tools.get(tool)

    async def list_tools(self) -> Listing:
        """The current tools. Requests made at the same time share one answer. Raises ServerFailure."""
        if self._list_task is None:
            self._list_task = asyncio.create_task(self._list())
            self._list_task.add_done_callback(lambda _: setattr(self, "_list_task", None))
        outcome = await asyncio.shield(self._list_task)
        if isinstance(outcome, ServerFailure):
            raise outcome
        return outcome

    async def close(self) -> None:
        self._closed = True
        tasks = [task for task in (self._start_task, self._list_task) if task]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if self._connection:
            await self._connection.close()

    # starting

    async def _connect(self) -> Connection:
        if self._connection is None or self._connection.lost:
            if self._start_task is None:
                if self._closed or asyncio.get_running_loop().time() < self._retry_at:
                    raise ServerFailure("the server is not available")
                self._start_task = asyncio.create_task(self._start())
                self._start_task.add_done_callback(lambda _: setattr(self, "_start_task", None))
            if not await asyncio.shield(self._start_task):
                raise ServerFailure("the server is not available")
        return self._connection

    async def _start(self) -> bool:
        if self._connection:
            await self._connection.close()  # the process of the last run is gone for certain
            self._connection = None
        connection = None
        try:
            env = {name: os.environ[name] for name in self.config.env}
            async with asyncio.timeout(self.limits.start_timeout):
                connection = await Connection.open(self.name, self.config.command, env, self.folder,
                                                   self.limits)
                await self._discover(connection)
        except (OSError, TimeoutError, ServerFailure) as error:
            # An OSError text can hold a path, so only our own texts are logged.
            reason = str(error) if isinstance(error, ServerFailure) else type(error).__name__
            log.warning("server %s: start failed (%s), next try in %.0f s", self.name, reason,
                        self._retry_wait)
            self._retry_at = asyncio.get_running_loop().time() + self._retry_wait
            self._retry_wait = min(self._retry_wait * 2, LAST_RETRY_S)
            if connection:
                connection.kill("stopped, it did not start properly")
                await connection.close()
            return False
        except asyncio.CancelledError:
            if connection:
                await connection.close()
            raise
        log.info("server %s: ready", self.name)
        self._connection, self._silent_calls, self._retry_wait = connection, 0, FIRST_RETRY_S
        return True

    async def _discover(self, connection: Connection) -> None:
        response = await connection.request("server/discover", {"_meta": request_meta({})})
        result = response.result or {}
        versions, capabilities = result.get("supportedVersions"), result.get("capabilities")
        if not isinstance(versions, list) or VERSION not in versions:
            raise ServerFailure(f"it does not speak MCP {VERSION}")
        self._has_tools = isinstance(capabilities, dict) and "tools" in capabilities

    def _note_silence(self, connection: Connection) -> None:
        """Restart a server that has stopped answering. One slow tool is not enough for that."""
        self._silent_calls += 1
        silent_for = asyncio.get_running_loop().time() - connection.last_answer
        if self._silent_calls >= SILENT_CALLS and silent_for >= self.limits.call_timeout:
            connection.kill("stopped answering")

    # listing

    async def _list(self) -> Listing | ServerFailure:
        try:
            connection = await self._connect()
        except ServerFailure as error:
            return error
        try:
            async with asyncio.timeout(self.limits.list_timeout):
                self._listing = await self._fetch(connection)
        except (TimeoutError, ServerFailure) as error:
            old = self._listing
            if old and old.connection is connection and not connection.lost:
                log.warning("server %s: no new tool list, using the last one", self.name)
                return old  # a server that runs one request at a time may just be busy
            return error if isinstance(error, ServerFailure) else ServerFailure("no tool list in time")
        return self._listing

    async def _fetch(self, connection: Connection) -> Listing:
        found: list[dict[str, Any]] = []
        size, ttl, cursor = 0, MAX_TTL_MS, None
        for _ in range(MAX_PAGES if self._has_tools else 0):
            params = {"_meta": request_meta({})} | ({} if cursor is None else {"cursor": cursor})
            page = (await connection.request("tools/list", params)).result
            if page is None or not isinstance(page.get("tools"), list):
                raise ServerFailure("the tool list was not valid")
            page_ttl = page.get("ttlMs")
            ttl = min(ttl, page_ttl if type(page_ttl) is int and page_ttl > 0 else 0)
            for tool in page["tools"]:
                size += _size(tool)
                if len(found) >= self.limits.max_tools or size > self.limits.max_definition_bytes:
                    log.warning("server %s: too many or too large tools, the rest is hidden", self.name)
                    break
                found.append(tool)
            else:
                cursor = page.get("nextCursor")
                if isinstance(cursor, str):
                    continue
            break
        else:
            if self._has_tools:
                log.warning("server %s: too many pages of tools, the rest is hidden", self.name)
        now = asyncio.get_running_loop().time()
        return Listing(self._usable(found), ttl, connection, now + ttl / 1000)

    def _usable(self, found: list[Any]) -> dict[str, Tool]:
        """Leave out what cannot be named or called safely. A name used twice is left out twice."""
        tools: dict[str, Tool] = {}
        seen: set[str] = set()
        room = MAX_NAME - len(self.name) - 1
        for tool in found:
            name = tool.get("name") if isinstance(tool, dict) else None
            if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                    or len(name) > room or not isinstance(tool.get("inputSchema"), dict)):
                log.warning("server %s: hid a tool with a bad name or schema", self.name)
            elif self._hide_pii_names and pii.find(name):
                log.warning("server %s: hid a tool with personal data in its name", self.name)
            elif name in seen:
                if tools.pop(name, None):
                    log.warning("server %s: hid %s, it is listed twice", self.name, name)
            else:
                seen.add(name)
                pinned = Pinned.of(self.name, self.config, tool)
                tools[name] = Tool(pinned, pinned.pin)
        return tools
