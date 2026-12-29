"""Personal data: find it, put a token in its place, and put the value back where a rule allows it.

Four types, by format and checksum only: email address, phone number, IBAN, payment card number.
No model, so no names and no postal addresses. ``find`` states what is found; docs/personal-data.md says what
is missed. All patterns are bounded, so the time grows linearly with the text. Masking runs in the event loop, so
nothing here may be quadratic.

A token is ``[pii:<type>:<12 random letters>]``. It says nothing about the value: it is not made
from it. The map from tokens to values is only in memory and only for one run.
"""

from __future__ import annotations

import re
import secrets
import string
import unicodedata
from collections import Counter
from typing import Any, NamedTuple

KINDS = ("email", "phone", "iban", "card")
TOKEN = re.compile(r"\[pii:(?:email|phone|iban|card):[a-z]{12}\]")
TOKEN_LETTERS = 12


def _shadow_table() -> dict[int, str]:
    """One character for one character, so that positions stay: other forms of ASCII to ASCII."""
    table = {}
    for low, high in ((0xFF01, 0xFF5E), (0x1D7CE, 0x1D7FF), (0x2070, 0x209F), (0xFE50, 0xFE6B)):
        for code in range(low, high + 1):
            plain = unicodedata.normalize("NFKC", chr(code))
            if len(plain) == 1 and plain.isascii() and plain.isprintable():
                table[code] = plain
    table |= dict.fromkeys((*range(0x2010, 0x2016), 0x2212, 0xFE58), "-")
    table |= dict.fromkeys((0x00A0, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000), " ")
    return table


_SHADOW = _shadow_table()

# email: the part after "@" first, then up to 64 characters before it.
_DOMAIN = re.compile(r"@(?:[\w-]{1,63}\.){1,8}[^\W\d_]{2,24}(?![\w-])")
_LOCAL = re.compile(r'(?:[\w.%+-]{1,64}|"[^"\\\r\n]{1,64}")\Z')

_IBAN_START = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}[^A-Za-z0-9]{0,3}[0-9]{2}")
_IBAN_LENGTH = {entry[:2]: int(entry[2:]) for entry in (
    "AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DJ27 DK18 DO28 "
    "EE20 EG29 ES24 FI18 FK18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 IL23 IQ23 IS26 "
    "IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MN20 MR27 MT31 MU30 "
    "NI28 NL18 NO15 OM23 PK24 PL28 PS29 PT25 QA29 RO24 RS22 RU33 SA24 SC31 SD18 SE24 SI19 SK24 SM27 "
    "SO23 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20").split()}

_IBAN_GAP = re.compile(r"[^A-Za-z0-9]{0,3}")
_IBAN_LEAST_DIGITS = 10  # for the unusual forms, so that a sentence hardly ever looks like an IBAN

_DIGIT_RUN = re.compile(r"[0-9]+(?:[ -][0-9]+)*")
_DIGITS = re.compile(r"[0-9]+")
_CARD_APART = re.compile(  # groups set apart by dots or two spaces: only the printed shapes
    r"(?<![\w.])[0-9]{4}(?P<s>\.|  )(?:(?:[0-9]{4}(?P=s)){2}(?:[0-9]{4}(?:(?P=s)[0-9]{1,3})?|[0-9])|[0-9]{6}(?P=s)[0-9]{4,5})"
    r"(?!\w|\.[0-9])")
_CARD_PREFIX = re.compile(  # the lengths that go with each prefix are checked in _is_card
    r"(?P<visa>4)|(?P<master>5[1-5]|2(?:22[1-9]|2[3-9]|[3-6]|7[01]|720))|(?P<amex>3[47])|"
    r"(?P<diners>30[0-5]|3[68])|(?P<discover>6011|65|64[4-9])|(?P<jcb>35(?:2[89]|[3-8]))|(?P<union>62)")
_CARD_LENGTHS = {"visa": (13, 16, 19), "master": (16,), "amex": (15,), "diners": (14,),
                 "discover": (16, 17, 18, 19), "jcb": (16, 17, 18, 19), "union": (16, 17, 18, 19)}

_PHONE = re.compile(
    r"(?<![\w.+/\-])(?:"
    # with "+": 8 to 15 digits, at most two separators between two of them
    r"(?P<plus>\+[1-9](?:[ .\-/()]{0,2}[0-9]){7,14})"
    # with "00": the country code set apart
    r"|(?P<zeros>(?<![0-9] )00[1-9][0-9]{0,2}[ .\-/](?:[ .\-/()]{0,2}[0-9]){6,14})"
    # North America
    r"|(?P<nanp>(?:1[ .\-])?(?:\([2-9][0-9]{2}\) ?[2-9][0-9]{2}[ .\-]"
    r"|[2-9][0-9]{2}(?P<s>[ .\-])[2-9][0-9]{2}(?P=s))[0-9]{4})"
    # national with a leading 0, in groups
    r"|(?P<trunk>(?<![0-9] )(?:\(0[1-9][0-9]{0,4}\)|0[1-9][0-9]{0,4})(?:[ .\-/][0-9]{1,8}){1,4}"
    r"|0 ?\([1-9][0-9]{2,3}\)(?: [0-9]{2,4}){2,3})"
    # three groups of three, as in Portugal and Spain
    r"|(?P<three>(?<![0-9] )[6-9][0-9]{2} [0-9]{3} [0-9]{3}(?! [0-9]| ?(?:EUR|USD|GBP|€|\$)))"
    r")(?!\w|[.\-/,:][0-9])")

# A field name says that its number is a phone number, so the number needs no form of its own: with
# ":" or "=" any 7 to 15 digits, else only digits without separators. "phone" may end a longer name.
_PHONE_NAME = (r"(?:phone|telefon[eo]?|(?<![^\W_])(?:tel|mobile|mob|cell|fax|gsm|whatsapp))s?"
               r"(?:[ _-]?(?:number|num|no|nr)(?![^\W\d_]))?")
_PHONE_FIELD = re.compile(
    _PHONE_NAME + r"\.?(?: ?\([^()\r\n]{0,20}\))?[\"'*`]{0,3}"
    r"(?:\s{0,3}[:=][\"'*`\s]{0,4}(?P<named>\+?\(?[0-9](?:[ .\-/()]{0,2}[0-9]){6,14})"
    r"|\s{1,3}(?:is )?(?P<bare>[0-9]{7,15}))(?!\w|[.\-/,:][0-9])", re.IGNORECASE)
_PHONE_KEY = re.compile(_PHONE_NAME + r"\Z", re.IGNORECASE)
_PHONE_VALUE = re.compile(r"\s*[0-9]{7,15}\s*")


def _iban_end(text: str, start: int) -> int | None:
    """Where the IBAN that starts here ends, or None.

    Up to three other characters may stand between two of its characters. Anything but a single
    space, hyphen or dot is an unusual form, and that needs a minimum of digits.
    """
    length = _IBAN_LENGTH.get(text[start:start + 2].upper())
    if length is None:
        return None
    found, position, unusual = list(text[start:start + 2]), start + 2, False
    while len(found) < length:
        character = text[position:position + 1]
        if not (character.isascii() and character.isalnum()):
            gap = _IBAN_GAP.match(text, position)[0]
            unusual |= gap not in (" ", "-", ".") or len(found) < 4
            position += len(gap)
            character = text[position:position + 1]
            if not (character.isascii() and character.isalnum()):
                return None
        found.append(character)
        position += 1
    after = text[position:position + 1]
    if after.isascii() and after.isalnum():
        return None
    if unusual and sum(map(str.isdigit, found)) < _IBAN_LEAST_DIGITS:
        return None
    number = "".join(str(int(character, 36)) for character in found[4:] + found[:4])
    return position if int(number) % 97 == 1 else None


def _is_card(digits: str) -> bool:
    prefix = _CARD_PREFIX.match(digits)
    if prefix is None or len(digits) not in _CARD_LENGTHS[prefix.lastgroup]:
        return False
    total = sum(map(int, digits[-1::-2]))
    total += sum(sum(divmod(int(digit) * 2, 10)) for digit in digits[-2::-2])
    return total % 10 == 0


def _cards(text: str) -> list[tuple[int, int]]:
    """Windows of whole digit groups. A letter or a decimal point at an end of the run stops it."""
    spans = []
    for run in _DIGIT_RUN.finditer(text):
        if run.end() - run.start() < 13:
            continue
        groups = [group.span() for group in _DIGITS.finditer(text, run.start(), run.end())]
        before, after = text[max(0, run.start() - 2):run.start()], text[run.end():run.end() + 2]
        if before[-1:].isalpha() or before[-1:] == "_" or (before[-1:] == "." and before[:-1].isdigit()):
            del groups[0]
        if after[:1].isalpha() or after[:1] == "_" or (after[:1] == "." and after[1:].isdigit()):
            del groups[-1:]
        first = 0
        while first < len(groups):
            start, end = groups[first]
            # A card is one group, or starts with a group of 4. Skipping the rest saves most time.
            if not (end - start == 4 or 13 <= end - start <= 19) or not _CARD_PREFIX.match(text, start):
                first += 1
                continue
            digits, sizes, separators, best = "", [], set(), None
            for last in range(first, len(groups)):
                start, end = groups[last]
                if last > first:
                    separators.add(text[start - 1])
                digits += text[start:min(end, start + 20)]
                sizes.append(end - start)
                if len(digits) > 19 or len(separators) > 1:
                    break
                grouped = last == first or (sizes[0] == 4 and all(2 <= size <= 6 for size in sizes[1:-1])
                                            and (2 if len(digits) > 13 else 1) <= sizes[-1] <= 6)
                if len(digits) >= 13 and grouped and _is_card(digits):
                    best = last
            if best is None:
                first += 1
            else:
                spans.append((groups[first][0], groups[best][1]))
                first = best + 1
    spans += [match.span() for match in _CARD_APART.finditer(text) if _is_card("".join(_DIGITS.findall(match[0])))]
    return spans


def _phones(text: str) -> list[tuple[int, int]]:
    spans = []
    for match in _PHONE.finditer(text):
        digits = sum(character.isdigit() for character in match[0])
        if match["zeros"] and not 10 <= digits <= 17:
            continue
        if match["trunk"] and not 9 <= digits <= 11:
            continue
        spans.append(match.span())
    spans += [match.span(match.lastgroup) for match in _PHONE_FIELD.finditer(text)]
    return spans


def _emails(text: str) -> list[tuple[int, int]]:
    spans = []
    for domain in _DOMAIN.finditer(text):
        local = _LOCAL.search(text, max(0, domain.start() - 66), domain.start())
        if local:
            spans.append((local.start(), domain.end()))
    return spans


def _ibans(text: str) -> list[tuple[int, int]]:
    ends = ((match.start(), _iban_end(text, match.start())) for match in _IBAN_START.finditer(text))
    return [(start, end) for start, end in ends if end is not None]


def find(text: str) -> list[tuple[int, int, str]]:
    """(start, end, type) of each value, in the order of the text, without overlaps."""
    plain = text if text.isascii() else text.translate(_SHADOW)
    found: list[tuple[int, int, str]] = []
    for kind, finder in (("email", _emails), ("iban", _ibans), ("card", _cards), ("phone", _phones)):
        added, place, done = [], 0, 0  # one pass over both lists: no insert into the middle
        for start, end in sorted(finder(plain), key=lambda span: span[0]):
            while place < len(found) and found[place][1] <= start:
                place += 1
            if start >= done and (place == len(found) or end <= found[place][0]):
                added.append((start, end, kind))
                done = end
        found = sorted(found + added)
    return found


def redact(text: str) -> str:
    """For texts of the gateway itself: the values go, and nothing remembers them."""
    parts, done = [], 0
    for start, end, kind in find(text):
        parts += [text[done:start], f"[{kind} removed]"]
        done = end
    return "".join([*parts, text[done:]])


class _Echo(NamedTuple):
    """The values restored for one call, prepared once for all the texts of its answer."""

    types: dict[str, str]
    longest_first: list[str]
    any_of: re.Pattern[str] | None  # passes over a text that holds none of them
    source: str  # where the text comes from, for the user


class Vault:
    """The tokens of one run."""

    def __init__(self, max_values: int):
        self._max = max_values
        self._tokens: dict[tuple[type, str | int], str] = {}
        self._values: dict[str, tuple[str | int, str]] = {}  # token -> value and type
        self._origins: dict[str, str] = {}  # token -> where the value was seen first

    def _token(self, value: str | int, kind: str, source: str) -> str:
        """The same value gets the same token. If the map is full, a new value is gone for good."""
        key = (type(value), value)
        token = self._tokens.get(key)
        if token is None:
            if len(self._tokens) >= self._max:
                return f"[pii:{kind}:removed]"
            letters = "".join(secrets.choice(string.ascii_lowercase) for _ in range(TOKEN_LETTERS))
            token = self._tokens[key] = f"[pii:{kind}:{letters}]"
            self._values[token] = value, kind
            self._origins[token] = source
        return token

    def origins(self, sent: dict[str, str]) -> tuple[str, ...]:
        """For the user: the type of each restored value and where the gateway saw it first."""
        found = {}
        for value, kind in sent.items():
            keys = [(str, value), *([(int, int(value))] if value.isascii() and value.isdigit() else [])]
            for token in filter(None, map(self._tokens.get, keys)):
                found[f"{kind} from the {self._origins[token]}"] = None
        return tuple(found)

    def mask(self, value: Any, counts: Counter[str], sent: dict[str, str] | None = None,
             source: str = "answers of a server") -> Any:
        """A copy of a JSON value without personal data: texts, keys and card numbers, at any depth.

        ``sent`` are the values that were restored for this call, with their types: they are masked
        wherever they come back, also where no pattern would see them. Raises RecursionError.
        """
        values = sorted(sent or {}, key=len, reverse=True)
        any_of = re.compile("|".join(map(re.escape, values))) if values else None
        return self._mask_value(value, counts, _Echo(sent or {}, values, any_of, source))

    def _mask_value(self, value: Any, counts: Counter[str], echo: _Echo, phone: bool = False) -> Any:
        """``phone``: the key above says that the value is a phone number."""
        if phone and (type(value) is int or isinstance(value, str)) and _PHONE_VALUE.fullmatch(str(value)):
            counts["phone"] += 1
            return self._token(value, "phone", echo.source)
        if isinstance(value, str):
            return self._mask_text(value, counts, echo)
        if isinstance(value, list):
            return [self._mask_value(item, counts, echo, phone) for item in value]
        if isinstance(value, dict):
            masked: dict[str, Any] = {}
            numbers: dict[str, int] = {}  # masked key -> the last number given to it
            for key, item in value.items():
                new = name = self._mask_text(key, counts, echo)
                if new in masked:
                    number = numbers.get(name, 1)
                    while new in masked:  # a server's own key can look numbered; each is passed once
                        number += 1
                        new = f"{name} #{number}"
                    numbers[name] = number
                masked[new] = self._mask_value(item, counts, echo, _PHONE_KEY.search(key) is not None)
            return masked
        if type(value) is int and value > 0:
            kind = echo.types.get(str(value)) or ("card" if _is_card(str(value)) else None)
            if kind:
                counts[kind] += 1
                return self._token(value, kind, echo.source)
        return value

    def _mask_text(self, text: str, counts: Counter[str], echo: _Echo) -> str:
        if echo.any_of and echo.any_of.search(text):
            for value in echo.longest_first:
                if value in text:
                    counts[echo.types[value]] += text.count(value)
                    text = text.replace(value, self._token(value, echo.types[value], echo.source))
        spans = find(text)
        if not spans:
            return text
        parts, done = [], 0
        for start, end, kind in spans:
            parts += [text[done:start], self._token(text[start:end], kind, echo.source)]
            counts[kind] += 1
            done = end
        return "".join([*parts, text[done:]])

    def restore(self, value: Any, counts: Counter[str], sent: dict[str, str]) -> Any:
        """A copy with the values in place of the tokens of this run. Other texts stay as they are.

        Object keys stay. Fills ``counts`` and ``sent``. Raises RecursionError.
        """
        if isinstance(value, list):
            return [self.restore(item, counts, sent) for item in value]
        if isinstance(value, dict):
            return {key: self.restore(item, counts, sent) for key, item in value.items()}
        if not isinstance(value, str):
            return value

        def real(match: re.Match[str]) -> str:
            known = self._values.get(match[0])
            if known is None:
                return match[0]
            counts[known[1]] += 1
            sent[str(known[0])] = known[1]
            return str(known[0])

        known = self._values.get(value)
        if known and type(known[0]) is int:
            real(TOKEN.fullmatch(value))
            return known[0]
        return TOKEN.sub(real, value)
