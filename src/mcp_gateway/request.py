"""The request check: is the item of a scope entry written in the user's request?

An entry may answer a question for the user only if it is. If not, the entry still refuses the calls
outside it, but a call that would be held is held, and the user is asked. So the check turns no
refusal into a pass and adds no refusal. It uses no model and does not guess: in doubt the answer is
no, and the user is asked.

Trust: the text must come from the user, or from the launcher that got it from the user, as a file
next to the scope file when the gateway starts. The gateway cannot check that. A request that an
agent or a tool result could write makes the check worthless.

What counts as written in the request:

- Only the item counts: the note, address, recipient or ticket. Other arguments do not.
- The item stands alone. Between it and the next space, line end or end of the text there is nothing
  but quotes, brackets and, after it, ``. , ; : ! ?``. Two dots in a row are not allowed. So
  ``ann@x.com`` is not in ``joann@x.com``, ``mailto:ann@x.com`` or ``ann@x.com,bob@x.com``. A number may
  have one ``#`` in front.
- Spaces are the plain, the no-break and the ideographic space, tab and line ends. All other invisible
  characters are part of the word next to them, so that word is another one.
- Both texts are put in Unicode form NFC, so the two ways to write an accent are the same. Nothing
  else is folded: full width and lookalike letters are other letters.
- Upper and lower case are the same in names and hosts, but not in paths, of notes or of addresses.
- A note (``equals``) needs its whole path. A folder (``under``) needs the folder itself, with or without
  a last ``/``: a longer path in it does not name the folder.
- An address (``equals`` or ``starts``) may be written without ``https://`` and with or without a last
  ``/``. A longer address, or one with a query, is another one.
- Never written in the request: an item without a letter or digit, an entry of a tool that has no item,
  and one that allows any item.
- An empty request names nothing. One longer than ``MAX_REQUEST`` characters names nothing either.

Known limits. The check sees that a name is there, not why: "do not write to Ann" names Ann, and so
does a text that the user pasted. A short name or number can be there by chance, as 3 in "3 notes".
It does not see the action: a ticket that is to be read is also named for closing it.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from pathlib import Path

from .config import ConfigError
from .policy import ArgumentTest

MAX_REQUEST = 100_000
_SPACES = " \u00a0\u3000\t\r\n"
_BEFORE = "([{<\"'`\u00ab\u201c\u2018\u201e"
_AFTER = ")]}>\"'`\u00bb\u201d\u2019.,;:!?"
_HTTPS = "https://"


def _lower(text: str) -> str:
    """Lower case, with each character in its place."""
    return "".join(low if len(low := char.lower()) == 1 else char for char in text)


class Request:
    def __init__(self, text: str, digest: str = ""):
        """``digest`` is the hash of the file."""
        self.digest = digest
        self._text = unicodedata.normalize("NFC", text) if len(text) <= MAX_REQUEST else ""
        self._low = _lower(self._text)

    def names(self, kind: str, test: ArgumentTest) -> bool:
        """Whether the request names the item of an entry. ``kind`` is the kind of the item."""
        wanted = next((value for value in (test.equals, test.under, test.starts) if value is not None), None)
        if type(wanted) not in (str, int):
            return False
        item = unicodedata.normalize("NFC", str(wanted))
        if not any(char.isalnum() for char in item):
            return False
        if kind == "path":
            return self._has(item, exact_from=0, slash=test.under is not None)
        if kind == "url":
            item = item.removeprefix(_HTTPS).removesuffix("/")
            host = len(item.split("/")[0])
            return (self._has(item, exact_from=host, slash=True)
                    or self._has(_HTTPS + item, exact_from=len(_HTTPS) + host, slash=True))
        return self._has(item) or (re.fullmatch("[0-9]+", item) is not None and self._has("#" + item))

    def _has(self, item: str, exact_from: int | None = None, slash: bool = False) -> bool:
        """``exact_from``: from here on the case counts. ``slash``: one may follow."""
        low, place = _lower(item), -1
        while (place := self._low.find(low, place + 1)) >= 0:
            end = place + len(item)
            if exact_from is not None and self._text[place + exact_from:end] != item[exact_from:]:
                continue
            if slash and self._text.startswith("/", end):
                end += 1
            if self._alone(place, end):
                return True
        return False

    def _alone(self, start: int, end: int) -> bool:
        while start and self._text[start - 1] not in _SPACES:
            start -= 1
            if self._text[start] not in _BEFORE:
                return False
        for place in range(end, len(self._text)):
            char = self._text[place]
            if char in _SPACES:
                break
            if char not in _AFTER or self._text.startswith("..", place):
                return False
        return True


def load_request(path: Path) -> Request:
    """Raises ConfigError. Its text shows nothing of the request."""
    try:
        data = path.read_bytes()
        return Request(data.decode("utf-8-sig"), hashlib.sha256(data).hexdigest())
    except OSError as error:
        raise ConfigError(f"cannot read the request file: {error.strerror}") from None
    except UnicodeDecodeError:
        raise ConfigError("the request file is not UTF-8 text") from None
