"""The policy: which calls the user's rules allow. What no rule allows is refused.

A test of an argument has three results. YES: it holds. NO: the argument is there, has the right
type, and the test does not hold. UNSURE: the argument is missing or has another type, or the
server may read it in another way than we do. An allow rule applies only if every test says YES
and every argument of the call is named in the rule. A deny or ask rule applies unless a test
says NO. So a strange argument never opens a way and never gets around a rule.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Action = Literal["deny", "ask", "allow"]  # the strictest first
ToolName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,31}_[A-Za-z0-9_.-]+$", max_length=128)]
Scalar = str | bool | int | float


class Result(IntEnum):
    NO = 0
    UNSURE = 1
    YES = 2


_MISSING = object()
MAX_TEXT = 4096  # a longer text is not compared loosely, and is never a path
_BAD_CHARACTERS = re.compile(r"[\x00-\x1f\x7f\\:~%$*?\"<>|]")
# With a query, a port or a user name it is not plain, and "%", ";" and "\" have more than one reading.
_ADDRESS = re.compile(r"https://([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:/([A-Za-z0-9._~/-]*))?")
_DEVICE = re.compile(r"(con|prn|aux|nul|com\d|lpt\d) *(\..*)?", re.IGNORECASE)


def _loose(text: str) -> str:
    """The same for texts that a server may take for equal: case, width and outer spaces."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).upper().casefold()).strip()


def path_parts(path: str) -> list[str] | None:
    """The parts of a plain relative path with "/", or None if a program may read it another way."""
    if len(path) > MAX_TEXT or _BAD_CHARACTERS.search(path) or unicodedata.normalize("NFKC", path) != path:
        return None
    if any(unicodedata.category(character) in ("Cf", "Cs", "Zl", "Zp") for character in path):
        return None
    parts = path.split("/")
    for part in parts:  # an empty part is also a slash at the start or the end
        if not part.strip() or part[0] == " " or part[-1] in " ." or _DEVICE.fullmatch(part):
            return None
    return parts


def address_parts(address: str) -> list[str] | None:
    """The host and the parts of the path of a plain https address, or None if it is not plain."""
    plain = _ADDRESS.fullmatch(address) if len(address) <= MAX_TEXT else None
    if plain is None:
        return None
    parts = (plain[2] or "").removesuffix("/").split("/") if plain[2] else []
    if any(not part.strip(".") for part in parts):  # empty, "." or ".."
        return None
    return [plain[1], *parts]


def _equals(wanted: Scalar, value: Any) -> Result:
    if type(value) is not type(wanted):
        return Result.UNSURE
    if value == wanted:
        return Result.YES
    if isinstance(wanted, str) and (len(value) > MAX_TEXT or _loose(value) == _loose(wanted)):
        return Result.UNSURE
    return Result.NO


def _under(folder: str, value: Any) -> Result:
    parts = path_parts(value) if isinstance(value, str) else None
    if parts is None:
        return Result.UNSURE
    if folder == ".":
        return Result.YES
    wanted = folder.rstrip("/").split("/")
    start = parts[:len(wanted)]
    if start == wanted and len(parts) > len(wanted):
        return Result.YES
    # The folder itself, a folder above it, or the same name in another case.
    same = all(_loose(one) == _loose(two) for one, two in zip(start, wanted, strict=False))
    return Result.UNSURE if same else Result.NO


def _starts(address: str, value: Any) -> Result:
    """The address itself, or one below it: the same host, and a path that goes on after a "/"."""
    parts = address_parts(value) if isinstance(value, str) else None
    wanted = address_parts(address)
    if parts is None or wanted is None:
        return Result.UNSURE
    if parts[:len(wanted)] == wanted:
        return Result.YES
    same = all(_loose(one) == _loose(two) for one, two in zip(parts, wanted, strict=False))
    return Result.UNSURE if same else Result.NO


def _max_length(limit: int, value: Any) -> Result:
    if not isinstance(value, str):
        return Result.UNSURE
    return Result.YES if len(value) <= limit else Result.NO


def _digits(value: Any) -> Result:
    if not isinstance(value, str) or len(value) > MAX_TEXT:
        return Result.UNSURE
    if re.fullmatch(r"[0-9]+", value):
        return Result.YES
    # signs, spaces, "_" and digits of other alphabets: a program may still read a number
    return Result.UNSURE if re.fullmatch(r"[\s+_-]*(?:\d[\s_]*)+", _loose(value)) else Result.NO


class ArgumentTest(BaseModel):
    """All tests that are given must hold."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, allow_inf_nan=False)

    equals: Scalar | None = None
    one_of: list[Scalar] | None = Field(default=None, min_length=1)
    under: str | None = None
    starts: str | None = None  # a plain https address, with its host and the start of its path
    max_length: int | None = Field(default=None, ge=0)
    digits: Literal[True] | None = None  # a text of the digits 0 to 9 only
    any: Literal[True] | None = None  # says only that the rule knows this argument

    @model_validator(mode="after")
    def _some_test(self) -> ArgumentTest:
        given = self.model_dump(exclude_none=True)
        if not given:
            raise ValueError("needs a test")
        if "any" in given and len(given) > 1:
            raise ValueError("'any' stands alone")
        if self.under not in (None, ".") and path_parts(self.under.removesuffix("/")) is None:
            raise ValueError("'under' must be a plain relative folder with '/', or '.'")
        if self.starts is not None and address_parts(self.starts) is None:
            raise ValueError("'starts' must be a plain https address")
        return self

    def check(self, value: Any) -> Result:
        if self.any:
            return Result.YES  # also when it is missing
        if value is _MISSING:
            return Result.UNSURE
        results = []
        if self.equals is not None:
            results.append(_equals(self.equals, value))
        if self.one_of is not None:
            results.append(max(_equals(each, value) for each in self.one_of))
        if self.under is not None:
            results.append(_under(self.under, value))
        if self.starts is not None:
            results.append(_starts(self.starts, value))
        if self.max_length is not None:
            results.append(_max_length(self.max_length, value))
        if self.digits:
            results.append(_digits(value))
        return min(results)


class Rule(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    tool: ToolName
    action: Action
    args: dict[str, ArgumentTest] = {}
    # The server gets the real values in place of the tokens, see ``pii``. The tests of such a rule
    # are about the real values.
    unmask_pii: bool = False

    @model_validator(mode="after")
    def _no_unmask_on_deny(self) -> Rule:
        if self.unmask_pii and self.action == "deny":
            raise ValueError("unmask_pii has no meaning on a deny rule")
        return self

    def applies(self, arguments: dict[str, Any]) -> bool:
        result = min((test.check(arguments.get(name, _MISSING)) for name, test in self.args.items()),
                     default=Result.YES)
        if self.action == "allow":
            return result is Result.YES and arguments.keys() <= self.args.keys()
        return result is not Result.NO


@dataclass(frozen=True)
class Decision:
    action: Action
    rule: str | None = None  # None: no rule applies, so the answer is deny
    unmask: bool = False  # send the real values


class Policy:
    def __init__(self, rules: Iterable[Rule]):
        self._rules: dict[str, list[Rule]] = {}
        for rule in rules:
            self._rules.setdefault(rule.tool, []).append(rule)

    def decide(self, tool: str, arguments: dict[str, Any],
               real: dict[str, Any] | None = None) -> Decision:
        """The strictest rule that applies, the first of them in the file.

        ``arguments`` are what the client sent, ``real`` the same with tokens restored. Only a rule
        with unmask_pii tests the real values. If such a rule could let them through, deny and ask
        rules also see them, so that restoring never gets around a rule. The values are restored
        only if every rule that applies has unmask_pii.
        """
        real = arguments if real is None else real
        rules = self._rules.get(tool, [])
        candidate = real != arguments and any(rule.unmask_pii and rule.applies(real) for rule in rules)
        applying = [rule for rule in rules if rule.applies(real if rule.unmask_pii else arguments)
                    or (candidate and rule.action != "allow" and rule.applies(real))]
        for action in ("deny", "ask", "allow"):
            for rule in applying:
                if rule.action == action:
                    unmask = candidate and action != "deny" and all(each.unmask_pii for each in applying)
                    return Decision(action, rule.id, unmask)
        return Decision("deny")

    def may_allow(self, tool: str) -> bool:
        """False if no call of this tool can go through, not even after a question: no allow or ask
        rule, or a deny rule for all calls."""
        rules = self._rules.get(tool, [])
        return any(rule.action != "deny" for rule in rules) and not any(
            rule.action == "deny" and all(test.any for test in rule.args.values()) for rule in rules)
