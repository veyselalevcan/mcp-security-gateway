"""Ties a server's requestState to the call it belongs to.

The client keeps the state between the two rounds, so it could change it or send it to
another server. It gets the state signed together with the server, tool and arguments.

The gateway uses the same form for the id of its own question to the user, with another key and
a prefix that a sealed server state cannot have.

With ``hide`` the client also cannot read the state: a server may have put personal data in it,
which is not masked there because the server must get its state back as it was.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from mcp_server.jsonrpc import INVALID_PARAMS, RpcError

LIFETIME_S = 900.0
NONCE_BYTES = 16


class StateSigner:
    def __init__(self, prefix: str = "", hide: bool = False) -> None:
        self._prefix = prefix
        self._key = secrets.token_bytes(32)  # a restart of the gateway ends open rounds
        self._hide = secrets.token_bytes(32) if hide else None

    def _cipher(self, nonce: bytes, data: bytes) -> bytes:
        """SHAKE-256 of a key and a fresh nonce as a key stream. The same call turns it back."""
        stream = hashlib.shake_256(self._hide + nonce).digest(len(data))
        return (int.from_bytes(data) ^ int.from_bytes(stream)).to_bytes(len(data))

    def _sign(self, call: list[Any], body: bytes) -> bytes:
        """``call`` is what the state is tied to: server, tool, arguments."""
        bound = json.dumps(call, sort_keys=True, separators=(",", ":")).encode()
        return hmac.digest(self._key, len(bound).to_bytes(8) + bound + body, "sha256")

    def seal(self, call: list[Any], state: str) -> str:
        body = json.dumps([time.monotonic() + LIFETIME_S, state]).encode()
        if self._hide:
            nonce = secrets.token_bytes(NONCE_BYTES)
            body = nonce + self._cipher(nonce, body)
        return self._prefix + base64.urlsafe_b64encode(self._sign(call, body) + body).decode()

    def is_mine(self, token: str) -> bool:
        """By its form only. ``open`` checks it."""
        return token.startswith(self._prefix)

    def open(self, call: list[Any], token: str) -> str:
        try:
            data = token.removeprefix(self._prefix).encode("ascii")
            raw = base64.b64decode(data, altchars=b"-_", validate=True)
        except ValueError:
            raw = b""
        signature, body = raw[:32], raw[32:]
        if hmac.compare_digest(signature, self._sign(call, body)):
            if self._hide:
                body = self._cipher(body[:NONCE_BYTES], body[NONCE_BYTES:])
            expires, state = json.loads(body)
            if time.monotonic() < expires:
                return state
        raise RpcError(INVALID_PARAMS, "Invalid params: requestState is not valid for this call")
