"""The config file: servers, rules, flow, approval, scope, pin file, audit log and limits."""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .policy import Rule, ToolName

# No underscore, so that "<server>_<tool>" has one meaning. A dot would be clearer, but some
# clients refuse tool names with one.
ServerId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")]
Label = Literal["private", "untrusted"]
_PART = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
HostName = Annotated[str, Field(pattern=rf"^{_PART}(?:\.{_PART})+$", max_length=253)]


class ConfigError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, allow_inf_nan=False)


class Limits(_Strict):
    max_line_bytes: int = Field(default=1 << 20, ge=1024, description="one client message")
    max_result_bytes: int = Field(default=2 << 20, ge=1024, description="one server message")
    max_tools: int = Field(default=128, ge=1, description="per server")
    max_definition_bytes: int = Field(default=256 << 10, ge=1024, description="tool list of a server")
    max_requests: int = Field(default=64, ge=1, description="client requests in progress")
    max_active: int = Field(default=4, ge=1, description="calls a server runs at once")
    max_queued: int = Field(default=32, ge=0, description="calls that wait for a server")
    start_timeout: float = Field(default=15.0, gt=0)
    list_timeout: float = Field(default=10.0, gt=0)
    call_timeout: float = Field(default=90.0, gt=0, description="waiting included")
    max_pii_values: int = Field(default=10_000, ge=1, description="personal values with a token, per run")
    # each of them is looked for in every text of the answer, so the number is bounded
    max_restored_values: int = Field(default=100, ge=1, le=1000, description="values put back, per call")


class ServerConfig(_Strict):
    command: list[str] = Field(min_length=1)
    env: list[str] = []  # names to copy from our environment, so no value is in the file
    # What an answer of this server may hold. Without the key it counts as both: nobody said
    # that it is safe. An empty list says it holds neither.
    output_labels: list[Label] | None = None
    # The agent reads the tool definitions as text. "reviewed" says that somebody who can judge them
    # did so. The approval of the user does not say that, so without the key they count as untrusted.
    definitions: Literal["untrusted", "reviewed"] = "untrusted"

    @field_validator("command")
    @classmethod
    def _command(cls, command: list[str]) -> list[str]:
        program = command[0]
        if any("\0" in part for part in command):
            raise ValueError("a null character is not allowed")
        if not Path(program).is_absolute() and not re.fullmatch(r"[\w.+-]+", program):
            raise ValueError("the program must be an absolute path or a plain name")
        if program.lower().endswith((".bat", ".cmd")):
            raise ValueError("batch files run in a shell and are not supported")
        return command


class AuditConfig(_Strict):
    """Relative paths start at the folder of the config file. See ``audit``."""

    log: str = Field(min_length=1)
    head: str = Field(min_length=1)
    key: str = Field(min_length=1)


class KnownHosts(_Strict):
    """A plain web address with one of these hosts needs no question only because it goes out."""

    argument: str = Field(min_length=1, description="holds the address; the call may have no other")
    hosts: list[HostName] = Field(min_length=1, description="exact names, without those below them")


class FlowConfig(_Strict):
    """See ``flow``. A tool in none of the four lists counts as outgoing and as writing."""

    outgoing_tools: list[ToolName] = []
    lookup_tools: list[ToolName] = []  # they only read, but outsiders can see their arguments
    write_tools: list[ToolName] = []
    other_tools: list[ToolName] = []  # tools that neither send nor write
    private_and_untrusted_then_outgoing: Literal["ask", "deny"]
    untrusted_then_write: Literal["ask", "deny"]
    untrusted_then_outgoing: Literal["allow", "ask", "deny"] = "ask"
    known_hosts: dict[ToolName, KnownHosts] = {}  # only for untrusted_then_outgoing

    @model_validator(mode="after")
    def _one_meaning(self) -> FlowConfig:
        if set(self.other_tools) & {*self.outgoing_tools, *self.lookup_tools, *self.write_tools}:
            raise ValueError("a tool in other_tools cannot be in another list")
        if set(self.lookup_tools) & set(self.outgoing_tools):
            raise ValueError("a tool in lookup_tools cannot be in outgoing_tools")
        if not self.known_hosts.keys() <= set(self.outgoing_tools):
            raise ValueError("known_hosts names a tool that is not in outgoing_tools")
        return self


class ApprovalConfig(_Strict):
    """How the user is asked. See ``approval``."""

    through_client: bool = Field(default=True, description="false: only in a terminal")
    lifetime: float = Field(default=300.0, gt=0, le=3600, description="seconds from question to call")
    max_open: int = Field(default=8, ge=1, le=64)
    max_per_minute: int = Field(default=10, ge=1)


class Item(_Strict):
    """The argument that names the target of a tool, and how it is compared. See ``scope``."""

    argument: str = Field(min_length=1)
    kind: Literal["path", "url", "name"]  # name: an address, a ticket, a customer


class ScopeConfig(_Strict):
    """Used only if the gateway starts with a scope file.

    A call out of scope is refused in every mode. The settle modes also let a call in scope go
    without the question that a rule or the flow rule would ask: settle_fixed only if the scope
    fixes every argument, settle_all also with free content.
    """

    mode: Literal["deny_only", "settle_fixed", "settle_all"] = "deny_only"
    items: dict[ToolName, Item] = {}
    no_item: list[ToolName] = []  # tools without a target, for example one that lists all notes

    @model_validator(mode="after")
    def _one_meaning(self) -> ScopeConfig:
        if self.items.keys() & set(self.no_item):
            raise ValueError("a tool in no_item cannot be in items")
        return self


class Evaluation(_Strict):
    """Only to measure what each control does. The gateway says it on every start and in the log."""

    switch_off: list[Literal["flow", "pii", "pins", "policy"]] = []
    any_item: bool = False  # a scope entry may say "any" for the item, so it only names the tool

    @model_validator(mode="after")
    def _not_empty(self) -> Evaluation:
        if not self.model_fields_set:
            raise ValueError("needs switch_off or any_item")
        return self


class Config(_Strict):
    version: Literal[1]
    default: Literal["deny"] = "deny"  # there is no other; the key is there to be read
    rules: list[Rule] = []
    flow: FlowConfig | None = None
    approval: ApprovalConfig = ApprovalConfig()
    scope: ScopeConfig | None = None
    pins: str | None = Field(default=None, min_length=1, description="file of the approved tools")
    evaluation: Evaluation | None = None
    servers: dict[ServerId, ServerConfig] = Field(min_length=1, max_length=16)
    audit: AuditConfig  # required: the gateway never runs without its log
    limits: Limits = Limits()

    @property
    def switched_off(self) -> list[str]:
        return sorted(set(self.evaluation.switch_off)) if self.evaluation else []

    @property
    def any_item(self) -> bool:
        return self.evaluation is not None and self.evaluation.any_item

    @property
    def flow_tools(self) -> list[str]:
        flow = self.flow
        return [*flow.outgoing_tools, *flow.lookup_tools, *flow.write_tools, *flow.other_tools] if flow else []

    @property
    def untrusted_definitions(self) -> list[str]:
        """The servers whose tool definitions make every run untrusted from its start."""
        if self.flow is None or "flow" in self.switched_off:
            return []
        return [name for name, server in self.servers.items() if server.definitions == "untrusted"]

    @model_validator(mode="after")
    def _consistent(self) -> Config:
        if self.pins is None and "pins" not in self.switched_off:
            raise ValueError("pins: the path of the pin file is required")
        ids = [rule.id for rule in self.rules]
        for rule in self.rules:
            if ids.count(rule.id) > 1:
                raise ValueError(f"rules: the id {rule.id} is used twice")
            if rule.tool.partition("_")[0] not in self.servers:
                raise ValueError(f"rules: {rule.id} names a server that is not configured")
        if self.flow is None and "flow" not in self.switched_off:
            raise ValueError("flow: the table is required")
        for tool in self.flow_tools:
            if tool.partition("_")[0] not in self.servers:
                raise ValueError(f"flow: {tool} names a server that is not configured")
        for tool in [*self.scope.items, *self.scope.no_item] if self.scope else ():
            if tool.partition("_")[0] not in self.servers:
                raise ValueError(f"scope: {tool} names a server that is not configured")
        return self


def load_config(path: Path) -> Config:
    """Raises ConfigError. Its text names keys, never values."""
    try:
        with open(path, "rb") as file:
            config = Config.model_validate(tomllib.load(file))
    except OSError as error:
        raise ConfigError(f"cannot read the config file: {error.strerror}") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ConfigError(f"the config file is not valid TOML: {error}") from None
    except ValidationError as error:
        raise ConfigError("\n".join(
            f"{'.'.join(map(str, e['loc']))}: {e['msg']}".removeprefix(": ") for e in error.errors())) from None
    missing = {name for server in config.servers.values() for name in server.env
               if name not in os.environ}
    if missing:
        raise ConfigError(f"environment variable not set: {', '.join(sorted(missing))}")
    return config


def find_program(program: str) -> str:
    """Look a plain name up in PATH only, never in the current folder."""
    if Path(program).is_absolute():
        return program
    names = [program]
    if os.name == "nt" and not program.lower().endswith((".exe", ".com")):
        names = [program + ".exe", program + ".com"]
    for folder in os.get_exec_path():
        for name in names:
            candidate = Path(folder) / name
            if candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    raise FileNotFoundError("program not found in PATH")
