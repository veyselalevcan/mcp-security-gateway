"""The ``approve`` command, and the side of the gateway it talks to.

The running gateway holds the questions in memory and listens on a named pipe (Windows) or a
Unix socket. Nothing about a question is written to a file, except its record in the audit log,
which has no argument text. Both sides must prove that they have the audit key. Each connection
carries one request and one reply, so a terminal that waits for the user blocks nothing:

    gateway:  {"nonce": N}
    command:  {"nonce": M, "body": TEXT, "mac": keyed hash of N, M and TEXT}
    gateway:  {"body": TEXT, "mac": keyed hash of N, M and TEXT, with another label}

Every program that can read the audit key can do the same. This is no protection against an
agent that runs programs as the user.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets
import sys
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from .approval import SHOWN_IN_TERMINAL, Question, Questions, text
from .audit import keyed, read_key

log = logging.getLogger("mcp_gateway")

COMMAND, GATEWAY = "approve command", "approve gateway"
EXCHANGE_S = 5.0
MAX_REQUEST_BYTES, MAX_REPLY_BYTES = 4096, 16 << 20
MAX_CONNECTIONS = 8

Mac = Callable[[str, bytes], str]


class ApprovalError(Exception):
    pass


def _address(mac: Mac) -> str:
    name = f"mcp-gateway-{mac('approve address', b'')[:32]}"
    if sys.platform == "win32":
        return rf"\\.\pipe\{name}"
    return str(Path(tempfile.gettempdir()) / f"{name}.sock")


def _signed(mac: Mac, label: str, nonces: list[str], body: str) -> str:
    return mac(label, json.dumps([*nonces, body]).encode())


def _line(message: dict[str, Any]) -> bytes:
    return json.dumps(message).encode() + b"\n"


def _parse(line: bytes, *names: str) -> list[str]:
    """The named texts of one message. Raises ApprovalError."""
    try:
        message = json.loads(line)
        values = [message[name] for name in names]
    except (ValueError, TypeError, KeyError, RecursionError):
        values = [None]
    if not all(isinstance(value, str) and value.isascii() for value in values):
        raise ApprovalError("the other side sent something that is not valid")
    return values


class Desk:
    """The gateway's side. ``answered`` logs an answer, and its failure means that it does not count."""

    def __init__(self, questions: Questions, mac: Mac, run: str,
                 answered: Callable[[Question, str], Awaitable[bool]]):
        self._questions, self._mac, self._run, self._answered = questions, mac, run, answered
        self._servers: list[Any] = []
        self._opening = asyncio.Lock()
        self._tasks: set[asyncio.Task[None]] = set()

    async def open(self) -> bool:
        """Start to listen, if that has not happened yet. False if it is not possible."""
        async with self._opening:
            if self._servers:
                return True
            try:
                if sys.platform == "win32":
                    self._servers = await asyncio.get_running_loop().start_serving_pipe(
                        self._protocol, _address(self._mac))
                else:
                    self._servers = [await asyncio.start_unix_server(
                        self._accept, _address(self._mac), limit=MAX_REQUEST_BYTES)]
                    os.chmod(_address(self._mac), 0o600)
            except (OSError, AttributeError, NotImplementedError) as error:
                log.warning("approval in a terminal is not possible (%s)", type(error).__name__)
                return False
            return True

    async def close(self) -> None:
        servers, self._servers = self._servers, []
        for server in servers:
            server.close()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    def _protocol(self) -> asyncio.StreamReaderProtocol:
        return asyncio.StreamReaderProtocol(asyncio.StreamReader(limit=MAX_REQUEST_BYTES), self._accept)

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if len(self._tasks) >= MAX_CONNECTIONS:
            writer.transport.abort()
            return
        task = asyncio.create_task(self._serve(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(EXCHANGE_S):
                nonce = secrets.token_hex(32)
                writer.write(_line({"nonce": nonce}))
                other, body, mac = _parse(await reader.readline(), "nonce", "body", "mac")
                if not hmac.compare_digest(mac, _signed(self._mac, COMMAND, [nonce, other], body)):
                    raise ApprovalError("a program without the audit key asked for the questions")
                reply = json.dumps(await self._reply(json.loads(body)))
                writer.write(_line({"body": reply,
                                    "mac": _signed(self._mac, GATEWAY, [nonce, other], reply)}))
                await writer.drain()
                await reader.read(1)  # until the other side has read it and closes
        except ApprovalError as error:
            log.warning("approval in a terminal: %s", error)
        except (OSError, TimeoutError, ValueError, KeyError, TypeError):
            pass  # a connection that broke off or a command of another version changes nothing
        finally:
            writer.transport.abort()

    async def _reply(self, asked: dict[str, Any]) -> dict[str, Any]:
        now = asyncio.get_running_loop().time()
        if asked["do"] == "list":
            return {"run": self._run, "questions": [
                {"id": question.id, "left": int(question.deadline - now),
                 "text": text(question.ask, SHOWN_IN_TERMINAL)} for question in self._questions.waiting()]}
        question = next((q for q in self._questions.waiting() if q.id == asked["id"]), None)
        if asked["do"] != "answer" or question is None:
            return {"said": "gone"}
        yes = asked["yes"] is True
        if not yes:
            self._questions.drop(question)
        # Without this record there is no approval, also if this connection ends before it is written.
        if not await self._answered(question, "yes" if yes else "no"):
            self._questions.drop(question)
            return {"said": "not logged"}
        if not yes:
            return {"said": "refused"}
        if not self._questions.is_open(question):
            return {"said": "gone"}
        question.approved = True
        return {"said": "approved"}


async def _exchange(mac: Mac, request: dict[str, Any]) -> dict[str, Any]:
    """The command's side of one connection. Raises ApprovalError."""
    reader = asyncio.StreamReader(limit=MAX_REPLY_BYTES)
    protocol = asyncio.StreamReaderProtocol(reader)
    loop = asyncio.get_running_loop()
    transport = None
    try:
        async with asyncio.timeout(EXCHANGE_S):
            if sys.platform == "win32":
                transport, _ = await loop.create_pipe_connection(lambda: protocol, _address(mac))
            else:
                transport, _ = await loop.create_unix_connection(lambda: protocol, _address(mac))
            [nonce] = _parse(await reader.readline(), "nonce")
            own, body = secrets.token_hex(32), json.dumps(request)
            transport.write(_line({"nonce": own, "body": body,
                                   "mac": _signed(mac, COMMAND, [nonce, own], body)}))
            reply, signature = _parse(await reader.readline(), "body", "mac")
    except FileNotFoundError:
        raise ApprovalError("no gateway with this config waits for an approval") from None
    except (OSError, TimeoutError, ValueError) as error:
        raise ApprovalError(f"the gateway did not answer ({type(error).__name__})") from None
    finally:
        if transport:
            transport.abort()
    if not hmac.compare_digest(signature, _signed(mac, GATEWAY, [nonce, own], reply)):
        raise ApprovalError("the other side does not have the audit key, so it is not the gateway")
    return json.loads(reply)


def approve(key_file: Path, ask: Callable[[str], str], say: Callable[[str], None]) -> None:
    """Show each open question once and send the answers. Raises ApprovalError, AuditError, OSError."""
    key = read_key(key_file)

    def mac(label: str, data: bytes) -> str:
        return keyed(key, label, data)

    found = asyncio.run(_exchange(mac, {"do": "list"}))
    if not found["questions"]:
        say("No call waits for an approval.")
    for number, question in enumerate(found["questions"], 1):
        say(f"\nQuestion {number} of {len(found['questions'])}, "
            f"open for {question['left']} seconds when this list was made\n")
        say(question["text"])
        yes = ask("\nRun exactly this call once? Type yes: ").strip().lower() == "yes"
        said = asyncio.run(_exchange(mac, {"do": "answer", "id": question["id"], "yes": yes}))["said"]
        say({"approved": "Approved. It runs when the agent sends the same call again in time.",
             "refused": "Not approved.",
             "gone": "The time of this question was over. Nothing was approved.",
             "not logged": "The answer could not be logged. Nothing was approved."}[said])
