"""What the client sees: one MCP server that offers the tools of all configured servers."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter
from collections.abc import Awaitable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from mcp_server import protocol
from mcp_server.jsonrpc import (INTERNAL_ERROR, INVALID_PARAMS, METHOD_NOT_FOUND, Request, Response,
                                RpcError)
from mcp_server.protocol import META

from . import __version__
from .approval import KEY, Ask, Question, Questions, Way, read_answer, request
from .audit import AuditError, AuditLog, Paths
from .config import Config, ConfigError
from .connection import ServerFailure, ServerTimeout
from .flow import Flow, FlowDecision, stricter
from .pii import Vault, redact
from .pins import Pins
from .policy import Action, Policy
from .schema import Schema, SchemaError
from .scope import Scope
from .state import StateSigner
from .terminal import Desk
from .upstream import NotSent, Tool, Upstream, request_meta

log = logging.getLogger("mcp_gateway")

SERVER_INFO = {"name": "mcp-gateway", "version": __version__}
MISSING_CAPABILITY = -32021
MAX_LOGGED_NAME = 128
MAX_SCHEMAS = 4096
CAPABILITY_OF = {"elicitation/create": "elicitation", "sampling/createMessage": "sampling",
                 "roots/list": "roots"}


@dataclass(frozen=True)
class Call:
    """One tools/call, ready to forward."""

    upstream: Upstream
    tool: str  # the server's own name
    found: Tool  # its definition when the call was checked
    capabilities: dict[str, Any]
    params: dict[str, Any]  # arguments, inputResponses, requestState: those the client sent
    # Set if the client brings an answer to a question of ours: its id, and what came back.
    answer: tuple[str, Any] | None = None

    @property
    def identity(self) -> list[Any]:
        return [self.upstream.name, self.tool, self.params.get("arguments")]


@dataclass(frozen=True)
class Verdict:
    action: Action
    refusal: str | None = None  # for the client and the log, set if the action is deny
    rule: str | None = None  # the policy rule that decided
    flow: str | None = None  # the flow rule that applies, if it asks or denies
    unmask: bool = False  # send the real values in place of the tokens
    scope_entry: int | None = None  # the entry of the scope file that the call is in
    settled: tuple[str, ...] = ()  # the controls that would have asked, if the scope settles the call

    @property
    def names(self) -> dict[str, Any]:
        """For the log."""
        return {key: value for key, value in (
            ("rule", self.rule), ("flow", self.flow), ("scope_entry", self.scope_entry),
            ("settled", list(self.settled))) if value}


def open_log(config: Config, folder: Path, run: str, scope: Scope | None = None) -> AuditLog:
    """The audit log of this config. Its start record says which controls are off, and which scope
    the run has. Raises AuditError."""
    off = config.switched_off
    if off:
        log.warning("WARNING: switched off for evaluation: %s", ", ".join(off))
    if config.any_item:
        log.warning("WARNING: for evaluation, a scope entry may allow any item")
    if scope and scope.mode != "deny_only":
        log.warning("the scope can settle calls without a question to you (%s)", scope.mode)
    paths = Paths.resolve(folder, **config.audit.model_dump(), pins=config.pins)
    untrusted = config.untrusted_definitions
    return AuditLog(paths, run=run, **({"switched_off": off} if off else {}),
                    **({"any_item": True} if config.any_item else {}),
                    **({"untrusted_definitions": untrusted} if untrusted else {}),
                    **({"scope": scope.digest, "scope_mode": scope.mode} if scope else {}),
                    **({"request": scope.request_digest} if scope and scope.request_digest else {}))


class Gateway:
    def __init__(self, config: Config, folder: Path, audit: AuditLog, scope: Scope | None = None):
        """``folder`` is the working directory of the servers. ``close`` also closes ``audit``.
        ``scope`` is the one that ``audit`` was opened with.

        Raises AuditError if the pin file cannot be trusted, and ConfigError if the flow table
        names a tool that was never approved.
        """
        self.limits = config.limits
        self._audit = audit
        off = config.switched_off
        self._vault = None if "pii" in off else Vault(config.limits.max_pii_values)
        self._max_restored = config.limits.max_restored_values
        self.upstreams = {name: Upstream(name, server, config.limits, folder, self._vault is not None)
                          for name, server in config.servers.items()}
        self._states = StateSigner(hide=self._vault is not None)
        self._pins = None if "pins" in off else Pins(audit.paths.pins, audit)
        self._policy = None if "policy" in off else Policy(config.rules)
        self._flow = None if "flow" in off or config.flow is None else Flow(config.flow, config.servers)
        if self._flow:
            self._check_flow(config)
        self._scope = scope
        self._approval = config.approval
        self._question_ids = StateSigner("approval.")
        self._questions = Questions(config.approval, self._expired)
        self._desk = Desk(self._questions, audit.mac, audit.run_id, self._log_terminal_answer)
        self._schemas: dict[str, Schema | None] = {}  # by pin, None for a schema that is not valid
        self._noted: dict[str, dict[str, str]] = {name: {} for name in config.servers}

    def _check_flow(self, config: Config) -> None:
        for name, server in config.servers.items():
            if server.output_labels is None:
                log.warning("server %s has no output_labels, so its answers count as private and "
                            "untrusted", name)
        for tool in config.flow_tools if self._pins else ():
            server, _, name = tool.partition("_")
            if self._pins.pin_of(server, name) is None:
                raise ConfigError(f"flow: {tool} is not an approved tool. Correct the name, or approve "
                                  "it with 'python -m mcp_gateway tools'")

    async def warm_up(self) -> None:
        """Start all servers now, so that the first request does not wait for it."""
        await asyncio.gather(*(u.list_tools() for u in self.upstreams.values()), return_exceptions=True)

    async def close(self) -> None:
        await self._desk.close()
        self._questions.close()
        await asyncio.gather(*(u.close() for u in self.upstreams.values()), return_exceptions=True)
        self._audit.close()

    async def handle(self, request: Request) -> dict[str, Any]:
        """The result of one request. Raises RpcError."""
        if request.method == "initialize":
            raise protocol.reject_initialize()
        methods = {"server/discover": self._discover, "tools/list": self._list, "tools/call": self._call}
        if request.method not in methods:
            raise RpcError(METHOD_NOT_FOUND, "Method not found")
        if request.method != "tools/call":  # a call is checked where its refusal is logged
            protocol.check_meta(request.params)
        return protocol.complete(await methods[request.method](request.params), SERVER_INFO)

    async def _discover(self, params: dict[str, Any]) -> dict[str, Any]:
        return {"supportedVersions": [protocol.VERSION], "capabilities": {"tools": {}},
                "instructions": "Tools of several servers. A tool is named <server>_<tool>.",
                "ttlMs": 3_600_000, "cacheScope": "private"}

    async def _list(self, params: dict[str, Any]) -> dict[str, Any]:
        if "cursor" in params:  # one page only, so we never issue a cursor
            raise RpcError(INVALID_PARAMS, "Invalid params: unknown cursor")
        listings = await asyncio.gather(*(u.list_tools() for u in self.upstreams.values()),
                                        return_exceptions=True)
        tools, ttl = [], None
        for name, listing in zip(self.upstreams, listings, strict=True):
            if isinstance(listing, ServerFailure):
                log.warning("server %s: left out of the tool list (%s)", name, listing)
                ttl = 0  # ask again soon, it may be back
                continue
            if isinstance(listing, BaseException):
                raise listing
            self._noted[name] = {t: pin for t, pin in self._noted[name].items() if t in listing.tools}
            for own_name, tool in listing.tools.items():
                if self._unapproved(name, own_name, tool):
                    await self._note(name, own_name, tool)
                elif self._policy is None or (self._policy.may_allow(f"{name}_{own_name}")
                                              and self._schema(tool)):
                    try:
                        shown = self._masked(tool.shown, Counter(), f"tool definitions of {name}")
                    except RecursionError:
                        log.warning("server %s: hid a tool, its definition is nested too deeply", name)
                        continue
                    tools.append({**shown, "name": f"{name}_{own_name}"})
            ttl = listing.ttl_ms if ttl is None else min(ttl, listing.ttl_ms)
        return {"tools": tools, "ttlMs": ttl, "cacheScope": "private"}

    async def _call(self, params: dict[str, Any]) -> dict[str, Any]:
        """Each call is in the log before it is sent, and its outcome after."""
        try:
            protocol.check_meta(params)
            call = await self._route(params)
            digest = self._arguments_digest(call)
        except asyncio.CancelledError:
            await self._log_refusal(params, "cancelled")
            raise
        except RpcError as error:
            await self._log_refusal(params, getattr(error, "reason", "invalid request"))
            raise
        except ServerFailure as failure:
            await self._log_refusal(params, "server unavailable")
            return _failed(str(failure))
        about = {"server": call.upstream.name, "tool": call.tool, "args": digest, "pin": call.found.pin}
        approval = None
        if call.answer:
            approval, why_not = await self._take_answer(*call.answer)
            about["question"] = call.answer[0]
            if approval is None:
                await self._log("call", decision="refuse", reason=why_not, **about)
                return _failed(f"refused, {why_not}")
            call = replace(call, params=approval.ask.params)  # what the user saw, not what came back
        # Every call passes here once, before anything is sent. Checks of the call go here. A call
        # that the user approved passes here again.
        restored, sent = Counter(), {}
        try:
            real = self._restored(call, restored, sent)
            verdict = self._decide(call, real)
        except RecursionError:
            await self._log_refusal(params, "invalid params")
            raise _refusal("invalid params", "Invalid params: arguments are nested too deeply") from None
        if verdict.unmask and verdict.action != "deny" and len(sent) > self._max_restored:
            verdict = replace(verdict, action="deny", unmask=False, refusal=(
                f"more than {self._max_restored} personal values would be put back in one call"))
        about |= verdict.names
        if verdict.action == "ask":
            ask = self._ask_about(call, verdict, real if verdict.unmask else None,
                                  self._vault.origins(sent) if verdict.unmask else ())
            if approval is None:
                try:
                    approval = self._questions.take_approved(ask)
                    if approval is None:
                        return await self._ask(call, ask, about)
                except RecursionError:
                    raise _refusal("invalid params", "Invalid params: nested too deeply") from None
                about["question"] = approval.id
            elif approval.key != ask.key:
                verdict = replace(verdict, action="deny", refusal=(
                    "the tool or the labels of the run changed after the user was asked"))
        if verdict.action == "deny":
            if self._unapproved(call.upstream.name, call.tool, call.found):
                await self._note(call.upstream.name, call.tool, call.found)
            await self._log("call", decision="refuse", reason=verdict.refusal, **about)
            return _failed(f"refused, {verdict.refusal}")
        sending = call.params
        if verdict.unmask:
            sending = {**call.params, "arguments": real}
            about["restored"] = dict(restored)
        else:
            sent = {}
        number, written = self._audit.write("call", decision="forward", **about)
        outcome, notes, masked = "gateway_error", [], Counter()
        try:
            try:
                await written
            except AuditError:
                return _failed("the audit log cannot be written, so the call was not run")
            response = await call.upstream.call(
                {"name": call.tool, **sending, "_meta": request_meta(call.capabilities)},
                pin=call.found.pin if self._pins or approval else None,
                last_check=lambda: self._last_check(
                    call, approval, number, notes, sending.get("arguments", {}), verdict, real))
            # Every answer passes here once, before the client sees it. Checks of it go here.
            result = self._answer(call, response, masked, sent)
            if result.get("resultType") == "input_required":
                outcome = "input_required"
            else:
                outcome = "tool_error" if result.get("isError") else "ok"
            return result
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        except ServerTimeout as failure:
            outcome = "timed_out"
            return _failed(str(failure))
        except NotSent as failure:
            outcome = failure.outcome
            return _failed(f"refused, {failure}")
        except ServerFailure as failure:
            outcome = "server_failure"
            return _failed(str(failure))
        except RpcError:
            outcome = "protocol_error"
            raise
        finally:
            # If this cannot be written the client still gets the real answer: the call has run,
            # and an error could make it run again. Later calls are refused.
            for note in notes:
                await self._written(note)
            counts = {"masked": dict(masked)} if masked else {}
            await self._log("outcome", call=number, outcome=outcome, **counts)

    def _restored(self, call: Call, counts: Counter[str], sent: dict[str, str]) -> Any:
        """The arguments with the values of their tokens, or None if nothing can be restored."""
        if self._vault is None or self._policy is None or "arguments" not in call.params:
            return None
        return self._vault.restore(call.params["arguments"], counts, sent)

    def _masked(self, value: Any, counts: Counter[str], source: str,
                sent: dict[str, str] | None = None) -> Any:
        return value if self._vault is None else self._vault.mask(value, counts, sent, source)

    def _unapproved(self, server: str, name: str, tool: Tool) -> str | None:
        """Why the pins do not let this definition through, or None."""
        if self._pins is None or (approved := self._pins.pin_of(server, name)) == tool.pin:
            return None
        return "new" if approved is None else "changed"

    def _decide(self, call: Call, real: Any = None) -> Verdict:
        """Pins, then rules, then the input schema, then the flow rule. The strictest answer counts.
        The scope comes last: it refuses a call that is not in it, and may settle a question. So it
        never changes a refusal.

        ``real`` are the arguments with tokens restored; the rules decide whether they are sent.
        """
        state = self._unapproved(call.upstream.name, call.tool, call.found)
        if state == "new":
            return Verdict("deny", "the tool is not approved")
        if state == "changed":
            return Verdict("deny", "the definition of the tool changed and is not approved")
        name = f"{call.upstream.name}_{call.tool}"
        action, rule, unmask = "allow", None, False
        arguments = call.params.get("arguments", {})
        if self._policy:
            decision = self._policy.decide(name, arguments, real)
            action, rule, unmask = decision.action, decision.rule, decision.unmask
            if rule is None:
                return Verdict("deny", "no rule allows this call")
            if action == "deny":
                return Verdict("deny", f"rule {rule} denies this call", rule)
            if unmask:
                arguments = real
                size = len(json.dumps(arguments, ensure_ascii=False).encode("utf-8", "surrogatepass"))
                if size > self.limits.max_line_bytes:
                    return Verdict("deny", "the arguments are too large with the values put back", rule)
            schema = self._schema(call.found)
            if schema is None:
                return Verdict("deny", "the input schema of the tool is not valid", rule)
            try:
                if not schema.allows(arguments):
                    return Verdict("deny", "the arguments do not fit the input schema of the tool", rule)
            except SchemaError as error:
                return Verdict("deny", str(error), rule)
        flow = self._flow.decide(name, arguments, unmask) if self._flow else FlowDecision()
        if flow.action == "deny":
            return Verdict("deny", f"flow rule {flow.rule} denies this call", rule, flow.rule)
        if self._scope is None:
            return Verdict(stricter(action, flow.action), None, rule, flow.rule, unmask)
        match = self._scope.match(name, arguments)
        if match is None:
            return Verdict("deny", "the call is not in the scope of the task", rule, flow.rule)
        held = tuple(control for control, answer in (("policy", action), ("flow", flow.action))
                     if answer == "ask")
        # Personal values are never put back without a question that would be asked today. An answer
        # to a question of the server is content that no entry can fix.
        if held and not unmask and self._scope.settles(match, "inputResponses" in call.params):
            return Verdict("allow", None, rule, flow.rule, unmask, match.entry, held)
        return Verdict(stricter(action, flow.action), None, rule, flow.rule, unmask, match.entry)

    # asking the user

    def _ask_about(self, call: Call, verdict: Verdict, real: Any, origins: tuple[str, ...]) -> Ask:
        return Ask(self._audit.run_id, call.upstream.name, call.tool, call.found.pin, call.params,
                   self._flow.labels if self._flow else None, verdict.rule, verdict.flow, real,
                   self._flow.sources if self._flow else {}, origins)

    async def _ask(self, call: Call, ask: Ask, about: dict[str, Any]) -> dict[str, Any]:
        """Ask, and log that before anybody can see the question. No way to ask is a no."""
        elicitation = call.capabilities.get("elicitation")
        by_form = elicitation is not None and (not elicitation or "form" in elicitation)
        # What is sent through the client may reach its model, so real values are never shown there.
        through: Way = ("client" if by_form and self._approval.through_client and ask.real is None
                        else "terminal")
        question, why_not = None, "too many questions to the user at this time"
        if through == "terminal" and not await self._desk.open():
            why_not = "the call needs the approval of the user, and there is no way to ask"
        else:
            question = self._questions.ask(ask, through)
        if question is None:
            await self._log("call", decision="refuse", reason=why_not, **about)
            return _failed(f"refused, {why_not}")
        try:
            logged = await self._write("call", decision="ask", question=question.id, through=through,
                                       labels=sorted(ask.labels or ()), **about)
            question.logged |= logged
        finally:
            if not question.logged:
                self._questions.expire(question)
        if not logged:
            return _failed("the audit log cannot be written, so the user was not asked")
        if through == "client":
            return request(question, self._question_ids.seal(call.identity, question.id))
        log.warning("a call of %s_%s waits for your approval. Run 'python -m mcp_gateway approve' in "
                    "a terminal, with the same --config", ask.server, ask.tool)
        why = (", and it would send personal data, so it is only asked in a terminal"
               if ask.real is not None else "")
        return _failed(f"not run yet, this call needs the approval of the user{why}. Ask the user to run "
                       "'python -m mcp_gateway approve' in a terminal, and then send exactly the same "
                       f"call again. The question is open for at most {self._approval.lifetime:.0f} seconds")

    async def _take_answer(self, question_id: str, responses: Any) -> tuple[Question | None, str]:
        """Use up a question asked through the client. It is gone, whatever the answer is."""
        question = self._questions.take(question_id)
        if question is None:
            return None, "the question was answered already or its time is over"
        answer = read_answer(responses)
        if not await self._write("answer", question=question.id, answer=answer, through="client"):
            return None, "the audit log cannot be written"
        return (question, "") if answer == "yes" else (None, "the user did not approve this call")

    async def _log_terminal_answer(self, question: Question, answer: str) -> bool:
        return await self._write("answer", question=question.id, answer=answer, through="terminal")

    def _expired(self, question: Question) -> None:
        try:
            self._audit.submit("expire", question=question.id)
        except AuditError:
            pass

    def _last_check(self, call: Call, approval: Question | None, number: int,
                    notes: list[Awaitable[None]], arguments: Any, verdict: Verdict,
                    real: Any) -> None:
        """Runs in the same step as the sending, so no other call can come between.

        The call may have waited for the server since it was decided. Raises NotSent.
        """
        if approval and asyncio.get_running_loop().time() >= approval.deadline:
            raise NotSent("approval_expired", "the time of the approval is over")
        name = f"{call.upstream.name}_{call.tool}"
        if approval:
            same = self._flow is None or self._flow.labels == approval.ask.labels
        elif self._scope:
            # The flow rule alone would refuse a settled call. So all is decided again, and the
            # result must be the one in the log.
            try:
                same = self._decide(call, real) == verdict
            except RecursionError:
                raise NotSent("gateway_error", "arguments are nested too deeply") from None
        else:
            same = self._flow is None or self._flow.decide(name, arguments, verdict.unmask).action == "allow"
        if not same:
            raise NotSent("labels_changed", "another call added a label to the run")
        if self._flow is None:
            return
        if added := self._flow.add(call.upstream.name):
            self._questions.outdated(self._flow.labels)
            try:
                notes.append(self._audit.write("label", call=number, added=added)[1])
            except AuditError as error:
                raise NotSent("gateway_error", str(error)) from None

    def _schema(self, tool: Tool) -> Schema | None:
        if tool.pin not in self._schemas:
            if len(self._schemas) >= MAX_SCHEMAS:
                self._schemas.clear()
            try:
                self._schemas[tool.pin] = Schema(tool.pinned.definition["inputSchema"])
            except SchemaError as error:
                log.warning("server %s: hid a tool, %s", tool.pinned.server, error)
                self._schemas[tool.pin] = None
        return self._schemas[tool.pin]

    async def _note(self, server: str, name: str, tool: Tool) -> None:
        """Log a definition that is not approved, once for as long as it stays the same."""
        if self._noted[server].get(name) == tool.pin:
            return
        self._noted[server][name] = tool.pin
        state = self._unapproved(server, name, tool)
        log.warning("server %s: %s is %s and hidden. To review it, stop the gateway and run "
                    "'python -m mcp_gateway tools'", server, name, state)
        await self._log("definition", server=server, tool=name, pin=tool.pin, state=state)

    async def _log(self, event: str, **fields: Any) -> None:
        """Write a record that nothing depends on; the log itself reports a failure."""
        await self._write(event, **fields)

    async def _write(self, event: str, **fields: Any) -> bool:
        """False if the record could not be written."""
        try:
            return await self._written(self._audit.write(event, **fields)[1])
        except AuditError:
            return False

    @staticmethod
    async def _written(record: Awaitable[None]) -> bool:
        try:
            await record
        except AuditError:
            return False
        return True

    async def _log_refusal(self, params: dict[str, Any], reason: str) -> None:
        name = params.get("name")
        # The name is the client's own text: cut here, and escaped by the log.
        extra = {"name": self._redacted(name)} if isinstance(name, str) else {}
        await self._log("call", decision="refuse", reason=reason, **extra)

    def _redacted(self, name: str) -> str:
        """A name the client sent, for the log or an error text."""
        return (name if self._vault is None else redact(name))[:MAX_LOGGED_NAME]

    def _arguments_digest(self, call: Call) -> str:
        try:
            return self._audit.digest(call.params.get("arguments"))
        except RecursionError:
            raise _refusal("invalid params", "Invalid params: arguments are nested too deeply") from None

    async def _route(self, params: dict[str, Any]) -> Call:
        name = params.get("name")
        if not isinstance(name, str):
            raise _refusal("invalid params", "Invalid params: name must be a string")
        for key, kind, text in (("arguments", dict, "an object"), ("inputResponses", dict, "an object"),
                                ("requestState", str, "a string")):
            if key in params and not isinstance(params[key], kind):
                raise _refusal("invalid params", f"Invalid params: {key} must be {text}")
        server, _, tool = name.partition("_")
        upstream = self.upstreams.get(server)
        found = await upstream.find_tool(tool) if upstream else None
        if found is None:
            raise _refusal("unknown tool", f"Unknown tool: {self._redacted(name)}")
        forwarded = {key: params[key] for key in ("arguments", "inputResponses", "requestState")
                     if key in params}
        call = Call(upstream, tool, found, _capabilities(params["_meta"]), forwarded)
        token = forwarded.get("requestState")
        if token is not None:
            try:
                if self._question_ids.is_mine(token):
                    only = {key: value for key, value in forwarded.items() if key == "arguments"}
                    return replace(call, params=only, answer=(
                        self._question_ids.open(call.identity, token), params.get("inputResponses")))
                forwarded["requestState"] = self._states.open(call.identity, token)
            except RpcError as error:
                error.reason = "invalid requestState"
                raise
        return call

    def _answer(self, call: Call, response: Response, counts: Counter[str],
                sent: dict[str, str]) -> dict[str, Any]:
        """The result for the client, with personal data masked. ``sent`` were restored for it."""
        source = f"answers of {call.upstream.name}"
        if response.error is not None:
            code, message = response.error["code"], response.error["message"]
            if -32099 <= code <= -32020 and code != MISSING_CAPABILITY:
                # Reserved by MCP, and about our own request rather than the client's.
                raise RpcError(INTERNAL_ERROR, "Internal error")
            try:
                message = self._masked(message, counts, source, sent)
                data = self._masked(response.error.get("data"), counts, source, sent)
            except RecursionError:
                raise ServerFailure("the answer was nested too deeply to check") from None
            raise RpcError(code, message, data)
        result = {key: value for key, value in response.result.items() if key != "_meta"}
        kind = result.get("resultType", "complete")
        complete = kind == "complete" and isinstance(result.get("content"), list)
        if not complete and not (kind == "input_required" and _may_ask(result, call.capabilities)):
            raise ServerFailure("the answer was not valid")
        # The state goes back to the server as it was, so it is not masked but sealed.
        state = None if complete else result.pop("requestState", None)
        try:
            result = self._masked(result, counts, source, sent)
        except RecursionError:
            raise ServerFailure("the answer was nested too deeply to check") from None
        if state is not None:
            result["requestState"] = self._states.seal(call.identity, state)
        return result


def _refusal(reason: str, message: str) -> RpcError:
    """An error for the client; ``reason`` is what the log says."""
    error = RpcError(INVALID_PARAMS, message)
    error.reason = reason
    return error


def _failed(why: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": f"Gateway: {why}"}], "isError": True}


def _capabilities(meta: dict[str, Any]) -> dict[str, Any]:
    """The client capabilities that work through the gateway, without their vendor parts."""
    declared = meta[META + "clientCapabilities"]
    known = {"elicitation": ("form", "url"), "sampling": ("context", "tools"), "roots": ()}
    return {name: {part: {} for part in parts if isinstance(declared[name].get(part), dict)}
            for name, parts in known.items() if isinstance(declared.get(name), dict)}


def _may_ask(result: dict[str, Any], capabilities: dict[str, Any]) -> bool:
    """A server may only ask for what the client said it can do."""
    asked = result.get("inputRequests", {})
    if not isinstance(asked, dict) or KEY in asked or not isinstance(result.get("requestState", ""), str):
        return False
    for request in asked.values():
        method = request.get("method") if isinstance(request, dict) else None
        if not isinstance(method, str) or CAPABILITY_OF.get(method) not in capabilities:
            return False
        params = request.get("params", {})
        if not isinstance(params, dict):
            return False
        if method == "elicitation/create":
            modes = capabilities["elicitation"] or {"form": {}}  # empty means form only
            if str(params.get("mode", "form")) not in modes:
                return False
    return bool(asked) or "requestState" in result
