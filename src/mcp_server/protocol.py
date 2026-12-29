"""MCP 2026-07-28 rules that do not depend on which tools are offered."""

from __future__ import annotations

from typing import Any

from .jsonrpc import INVALID_PARAMS, RpcError

VERSION = "2026-07-28"
UNSUPPORTED_VERSION = -32022
META = "io.modelcontextprotocol/"


def check_meta(params: dict[str, Any]) -> None:
    """Every request states its version and capabilities. Other keys are ignored, unread."""
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        raise RpcError(INVALID_PARAMS, "Invalid params: _meta is required")
    version = meta.get(META + "protocolVersion")
    if not isinstance(version, str):
        raise RpcError(INVALID_PARAMS, f"Invalid params: _meta {META}protocolVersion is required")
    if not isinstance(meta.get(META + "clientCapabilities"), dict):
        raise RpcError(INVALID_PARAMS, f"Invalid params: _meta {META}clientCapabilities is required")
    if version != VERSION:
        raise RpcError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                       {"supported": [VERSION], "requested": version[:64]})


def reject_initialize() -> RpcError:
    """A legacy client may only be able to show this message to its user."""
    return RpcError(INVALID_PARAMS,
                    f"initialize is not supported; this server speaks MCP {VERSION} only",
                    {"supported": [VERSION]})


def complete(result: dict[str, Any], server_info: dict[str, str]) -> dict[str, Any]:
    return {"resultType": "complete", **result, "_meta": {META + "serverInfo": server_info}}
