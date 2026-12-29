"""Start the gateway: python -m mcp_gateway --config FILE [--scope FILE [--request FILE]].

Review and approve tools: python -m mcp_gateway tools --config FILE.
Answer the questions of a running gateway: python -m mcp_gateway approve --config FILE.
Check its audit log: python -m mcp_gateway verify --config FILE.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

from .audit import AuditError, Paths, verify
from .config import Config, ConfigError, load_config
from .gateway import Gateway, open_log
from .review import review
from .scope import load_scope
from .stdio import Session
from .terminal import ApprovalError, approve


async def run(gateway: Gateway) -> None:
    stdin, stdout = sys.stdin.fileno(), sys.stdout.fileno()
    sys.stdout = sys.stderr  # nothing but protocol messages may reach the real stdout

    def write(data: bytes) -> None:
        view = memoryview(data)
        while view:
            view = view[os.write(stdout, view):]

    warm_up = asyncio.create_task(gateway.warm_up())
    try:
        await Session(gateway, lambda size: os.read(stdin, size), write).run()
    finally:
        warm_up.cancel()
        await gateway.close()


def approve_tools(config: Config, folder: Path) -> None:
    """Takes the lock of the log, so it works only while no gateway runs."""
    if "pins" in config.switched_off:
        sys.exit("mcp_gateway: pins are switched off in this config")
    if not sys.stdin.isatty():  # against a mistake in a script; it does not stop an agent with a shell
        sys.exit("mcp_gateway: run this command yourself, in a terminal")
    audit = open_log(config, folder, "tools")
    try:
        review(config, folder, audit, input, print)
    except EOFError:
        sys.exit("mcp_gateway: no answer, stopped")
    finally:
        audit.close()


def answer_questions(config: Config, folder: Path) -> None:
    """Talks to the running gateway, which keeps the lock of the log."""
    if not sys.stdin.isatty():  # as above
        sys.exit("mcp_gateway: run this command yourself, in a terminal")
    paths = Paths.resolve(folder, **config.audit.model_dump(), pins=config.pins)
    try:
        approve(paths.key, input, print)
    except (EOFError, ApprovalError) as error:
        sys.exit(f"mcp_gateway: {error or 'no answer'}, stopped")
    except OSError as error:
        sys.exit(f"mcp_gateway: cannot read the audit key ({error.strerror})")


def main() -> None:
    parser = argparse.ArgumentParser(prog="mcp_gateway", description="MCP gateway over stdio.")
    parser.add_argument("command", nargs="?", choices=["tools", "approve", "verify"],
                        help="review and approve tools, answer open questions, or check the audit log, "
                             "instead of starting the gateway")
    parser.add_argument("--config", required=True, type=Path, help="TOML file with the servers")
    parser.add_argument("--scope", type=Path, help="TOML file with the scope of the task of this run")
    parser.add_argument("--request", type=Path, help="text file with the request of the user: a scope entry whose "
                        "item is not in it settles no question. Must not come from the agent")
    args = parser.parse_args()
    if args.scope and args.command:
        parser.error("--scope is only for starting the gateway")
    if args.request and args.command:
        parser.error("--request is only for starting the gateway")
    if args.request and not args.scope:
        parser.error("--request needs --scope")
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(name)s: %(message)s")
    try:
        config = load_config(args.config)
        scope = load_scope(args.scope, config.scope, config.any_item, args.request) if args.scope else None
    except ConfigError as error:
        parser.error(str(error))
    folder = args.config.resolve().parent
    try:
        if args.command == "verify":
            sys.exit(verify(Paths.resolve(folder, **config.audit.model_dump(), pins=config.pins)))
        if args.command == "tools":
            approve_tools(config, folder)
            return
        if args.command == "approve":
            answer_questions(config, folder)
            return
        audit = open_log(config, folder, "gateway", scope)
        try:
            asyncio.run(run(Gateway(config, folder, audit, scope)))
        finally:
            audit.close()
    except (AuditError, ConfigError) as error:
        parser.exit(2, f"mcp_gateway: {error}\n")
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
