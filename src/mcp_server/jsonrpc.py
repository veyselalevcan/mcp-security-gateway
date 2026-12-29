"""JSON-RPC 2.0 messages over newline-delimited lines. No MCP knowledge here."""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

MAX_LINE_BYTES = 1 << 20

RequestId = str | int


@dataclass(frozen=True)
class Request:
    id: RequestId
    method: str
    params: dict[str, Any]


@dataclass(frozen=True)
class Notification:
    method: str
    params: dict[str, Any]


@dataclass(frozen=True)
class Response:
    id: RequestId | None
    result: Any = None
    error: Any = None


Message = Request | Notification | Response


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None, id: RequestId | None = None):
        super().__init__(message)
        self.code, self.message, self.data, self.id = code, message, data, id

    def to_message(self, id: RequestId | None = None) -> dict:
        return error_message(self.id if id is None else id, self.code, self.message, self.data)


def is_request_id(value: Any) -> bool:
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


class _DuplicateKey(Exception):
    pass


def _object(pairs: list[tuple[str, Any]]) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):  # two parsers could read two different values
        raise _DuplicateKey
    return out


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number out of range")
    return value


def _constant(text: str) -> None:
    raise ValueError("not a JSON value")


def parse_message(line: bytes) -> Message:
    """Parse one line. Raises RpcError with the reply that JSON-RPC asks for."""
    try:
        msg = json.loads(line.decode("utf-8"), object_pairs_hook=_object,
                         parse_float=_float, parse_constant=_constant)
    except _DuplicateKey:
        raise RpcError(INVALID_REQUEST, "Invalid request: duplicate object key") from None
    except (ValueError, RecursionError):
        raise RpcError(PARSE_ERROR, "Parse error") from None
    if not isinstance(msg, dict):
        raise RpcError(INVALID_REQUEST, "Invalid request: a message is one JSON object")

    rid = msg.get("id")
    known = rid if is_request_id(rid) else None
    if msg.get("jsonrpc") != "2.0":
        raise RpcError(INVALID_REQUEST, 'Invalid request: jsonrpc must be "2.0"', id=known)
    if "method" not in msg:
        if "id" in msg and ("result" in msg) != ("error" in msg):
            return Response(known, msg.get("result"), msg.get("error"))
        raise RpcError(INVALID_REQUEST, "Invalid request: no method", id=known)
    method = msg["method"]
    if not isinstance(method, str):
        raise RpcError(INVALID_REQUEST, "Invalid request: method must be a string", id=known)
    params = msg.get("params", {})
    if "id" not in msg:
        return Notification(method, params if isinstance(params, dict) else {})
    if known is None:
        raise RpcError(INVALID_REQUEST, "Invalid request: id must be a string or an integer")
    if not isinstance(params, dict):
        raise RpcError(INVALID_PARAMS, "Invalid params: params must be an object", id=known)
    return Request(known, method, params)


def result_message(id: RequestId, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": id, "result": result}


def error_message(id: RequestId | None, code: int, message: str, data: Any = None) -> dict:
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": id, "error": error}


def encode(message: dict) -> bytes:
    """One line, newline included. A lone surrogate becomes a JSON escape."""
    text = json.dumps(message, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return text.encode("utf-8", errors="backslashreplace") + b"\n"


class LineSplitter:
    """Turns chunks into lines without the newline, or None for a line over max_bytes.

    The rest of a long line is dropped as it arrives, so memory stays bounded.
    """

    def __init__(self, max_bytes: int = MAX_LINE_BYTES):
        self.max_bytes = max_bytes
        self._buffer = bytearray()
        self._dropping = False

    def feed(self, chunk: bytes) -> Iterator[bytes | None]:
        start = 0
        while (end := chunk.find(b"\n", start)) >= 0:
            if not self._dropping:
                self._buffer += chunk[start:end]
                yield None if len(self._buffer) > self.max_bytes else self._line()
            self._buffer.clear()
            self._dropping = False
            start = end + 1
        if not self._dropping:
            self._buffer += chunk[start:]
            if len(self._buffer) > self.max_bytes:
                self._buffer.clear()
                self._dropping = True
                yield None

    def end(self) -> Iterator[bytes]:
        """The last line, if the input stopped without a newline."""
        if self._buffer and not self._dropping:
            yield self._line()

    def _line(self) -> bytes:
        return bytes(self._buffer).rstrip(b"\r")


def read_lines(read: Callable[[int], bytes], max_bytes: int = MAX_LINE_BYTES) -> Iterator[bytes | None]:
    """All lines from ``read(n)``, which returns up to n bytes and b"" at end of input."""
    splitter = LineSplitter(max_bytes)
    while chunk := read(65536):
        yield from splitter.feed(chunk)
    yield from splitter.end()
