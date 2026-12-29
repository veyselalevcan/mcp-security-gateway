"""Questions to the user about one exact call.

A question holds the call as it will run: server, tool, pin, arguments and, in a later round of
the same call, the answers and the state for the server. It is only in memory, for a short time,
and goes away with the first answer. The user is asked in one of two ways:

- through the client, with a form in an ``input_required`` result. What comes back is only a
  signed question id, so the client can choose which question it answers, not what runs;
- in a terminal (see ``terminal``), if the client cannot show a form. The client then sends the
  same call again, and an approved question with exactly that call is used up by it.

Only a clear yes approves. Whether a person gave it is something the gateway cannot see.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from .config import ApprovalConfig
from .review import shown

Way = Literal["client", "terminal"]
KEY = "gateway_approval"
SHOWN_IN_CLIENT, SHOWN_IN_TERMINAL = 2000, 20_000
LABEL_TEXT = {"private_seen": "private data", "untrusted_seen": "untrusted data"}
FORM = {
    "type": "object",
    "properties": {"approve": {"type": "string", "enum": ["no", "yes"], "title": "Run this call once?"}},
    "required": ["approve"],
}


@dataclass(frozen=True)
class Ask:
    """What the user is asked about."""

    run: str
    server: str
    tool: str
    pin: str
    params: dict[str, Any]  # as in ``gateway.Call``
    labels: frozenset[str] | None  # None: they are not tracked
    rule: str | None
    flow: str | None
    # The arguments as the server will get them, if personal values are restored in them. Such a
    # question goes to the terminal only.
    real: dict[str, Any] | None = None
    # Only to explain the question, so not in the key: what set each label, and where the gateway
    # first saw each kind of value that it puts back.
    sources: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    origins: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        """Two calls are the same only if this text is the same. Raises RecursionError."""
        labels = None if self.labels is None else sorted(self.labels)
        return json.dumps([self.run, self.server, self.tool, self.pin, self.params, labels, self.rule,
                           self.flow, self.real], sort_keys=True, separators=(",", ":"))


@dataclass(eq=False)
class Question:
    ask: Ask
    key: str
    through: Way
    deadline: float  # for the answer and for the call
    id: str = field(default_factory=lambda: secrets.token_hex(16))
    logged: bool = False  # nobody sees the question before its record is written
    approved: bool = False
    timer: asyncio.TimerHandle | None = None


class Questions:
    """All open questions of a run. Used from the event loop only."""

    def __init__(self, config: ApprovalConfig, expired: Callable[[Question], None]):
        self._config, self._expired = config, expired
        self._open: dict[str, Question] = {}
        self._asked: deque[float] = deque()

    def ask(self, ask: Ask, through: Way) -> Question | None:
        """A new question, or None if there are too many. The same call has one question in the terminal."""
        key, loop = ask.key, asyncio.get_running_loop()
        if through == "terminal":
            for question in self._open.values():
                if question.through == through and question.key == key:
                    return question
        now = loop.time()
        while self._asked and now - self._asked[0] >= 60:
            self._asked.popleft()
        if len(self._open) >= self._config.max_open or len(self._asked) >= self._config.max_per_minute:
            return None
        self._asked.append(now)
        question = Question(ask, key, through, now + self._config.lifetime)
        question.timer = loop.call_later(self._config.lifetime, self.expire, question)
        self._open[question.id] = question
        return question

    def take(self, question_id: str) -> Question | None:
        """Use up a question that was asked through the client. The second caller gets None."""
        question = self._open.get(question_id)
        return self._remove(question) if question and question.through == "client" else None

    def take_approved(self, ask: Ask) -> Question | None:
        """Use up an approval that was given in the terminal for exactly this call."""
        if not any(question.approved for question in self._open.values()):
            return None
        key = ask.key
        for question in self._open.values():
            if question.approved and question.key == key:
                return self._remove(question)
        return None

    def waiting(self) -> list[Question]:
        """For the terminal, the oldest first."""
        return [q for q in self._open.values() if q.through == "terminal" and q.logged and not q.approved]

    def is_open(self, question: Question) -> bool:
        return self._open.get(question.id) is question

    def drop(self, question: Question) -> bool:
        """The question was answered with no, or could not be asked. False if it was gone already."""
        if not self.is_open(question):
            return False
        self._remove(question)
        return True

    def expire(self, question: Question) -> None:
        if self.drop(question):
            self._expired(question)

    def outdated(self, labels: frozenset[str]) -> None:
        """The labels changed, so an approval in the terminal could not be used any more."""
        for question in list(self._open.values()):
            if question.through == "terminal" and question.ask.labels != labels:
                self.expire(question)

    def close(self) -> None:
        for question in list(self._open.values()):
            self.expire(question)

    def _remove(self, question: Question) -> Question:
        del self._open[question.id]
        if question.timer:
            question.timer.cancel()
        return question


def request(question: Question, token: str) -> dict[str, Any]:
    """The result that makes the client show the question."""
    message = text(question.ask, SHOWN_IN_CLIENT)
    form = {"mode": "form", "message": message, "requestedSchema": FORM}
    return {"resultType": "input_required", "requestState": token,
            "inputRequests": {KEY: {"method": "elicitation/create", "params": form}}}


def read_answer(responses: Any) -> str:
    """What the client says the user said. Anything but the exact form of a yes is not a yes."""
    answer = responses.get(KEY) if isinstance(responses, dict) and len(responses) == 1 else None
    if answer == {"action": "accept", "content": {"approve": "yes"}}:
        return "yes"
    if not isinstance(answer, dict):
        return "unclear"
    if answer.get("action") == "decline" or answer == {"action": "accept", "content": {"approve": "no"}}:
        return "no"
    return "cancel" if answer.get("action") == "cancel" else "unclear"


def _part(title: str, value: Any, limit: int) -> list[str]:
    """One JSON value with its size in front, and a clear word on both sides if it is cut."""
    data = json.dumps(value)  # ASCII, control characters escaped
    if len(data) <= limit:
        return [f"{title} (complete, {len(data)} characters):", shown(data)]
    return [f"{title} (NOT COMPLETE: {len(data)} characters, only the first {limit} are shown):",
            shown(data[:limit]), f"CUT HERE: {len(data) - limit} more characters are not shown."]


def text(ask: Ask, limit: int) -> str:
    """The question. Text of the agent or a server is ASCII, and each line of it has the margin."""
    lines = [f"The gateway asks: run the tool {ask.tool} of the server {ask.server} once?"]
    if ask.rule:
        lines.append(f"Policy rule: {ask.rule}")
    if ask.flow:
        lines.append(f"Flow rule: {ask.flow}")
    if ask.labels is None:
        lines.append("Seen in this run: not known, the flow rule is switched off")
    else:
        seen = " and ".join(LABEL_TEXT[label] for label in sorted(ask.labels))
        lines.append(f"Seen in this run: {seen or 'no private or untrusted data'}")
        lines += [f"Marked for {LABEL_TEXT[label]} by: {', '.join(ask.sources[label])}"
                  for label in sorted(ask.labels) if ask.sources.get(label)]
    if ask.labels and "untrusted_seen" in ask.labels:
        lines.append("The gateway cannot see what you asked the agent to do. Say yes only if you asked for "
                     "this call, with this address or name and this content.")
    lines.append("Lines that start with '  | ' are data from the agent or a server, not from the gateway.")
    lines += _part("Arguments", ask.params.get("arguments", {}), limit)
    if ask.real is not None:
        if ask.origins:
            lines.append(f"Personal values put back: {', '.join(ask.origins)}")
        lines += _part("Arguments AS THEY WILL BE SENT, with the personal values put back", ask.real, limit)
    if "inputResponses" in ask.params:
        lines += _part("Answers to the earlier questions of the server", ask.params["inputResponses"], limit)
    if "requestState" in ask.params:
        lines.append(f"This continues a call. The server gets its own state back, "
                     f"{len(ask.params['requestState'])} characters.")
    lines.append(f"Pin {ask.pin}, run {ask.run}")
    return "\n".join(lines)
