"""A synthetic labelled set for the personal data filter, and its score.

    uv run python tools/pii_dataset.py              # development part, with what was missed
    uv run python tools/pii_dataset.py --held-out   # held-out part
    uv run python tools/pii_dataset.py --dump FILE  # both parts as JSON lines

Everything is made from a fixed seed: reserved domains, published test card numbers or generated
ones, fictional phone ranges where a country has them (random digits elsewhere) and IBANs with
random account numbers. No real person's data. The two parts come from two seeds and share the
written forms. A set made by the author of the filter is easier than real text.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import string
import uuid
from collections import Counter
from hashlib import sha1, sha256
from pathlib import Path

from mcp_gateway.pii import KINDS, find

SEEDS = {"development": 20261222, "held-out": 20261224}
PER_TYPE, NEGATIVES_PER_FORM = 400, 40
TEST_CARDS = ("4111111111111111", "4012888888881881", "5555555555554444", "5105105105105100",
              "378282246310005", "371449635398431", "6011111111111117", "3530111333300000",
              "30569309025904")
TEMPLATES = ("{}", "Contact: {}.", "The value is {} and it was checked.", '{{"field": "{}"}}',
             "See {}, then go on.", "({})", "name;{};active", "row 7,{},ok", "- {}\n- next line",
             "Sent on 2026-03-04 to {} by the script")


def digits(rng: random.Random, count: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(count))


def letters(rng: random.Random, count: int, alphabet: str = string.ascii_lowercase) -> str:
    return "".join(rng.choice(alphabet) for _ in range(count))


def group(text: str, size: int, separator: str) -> str:
    return separator.join(text[i:i + size] for i in range(0, len(text), size))


# positives: each makes (form, value)

def email(rng: random.Random) -> tuple[str, str]:
    user, other = letters(rng, rng.randint(2, 9)), letters(rng, rng.randint(2, 9))
    domain = rng.choice(("example.org", "example.com", "example.net", "mail.example.org",
                         f"{other}.example", "sub.dept.example.com"))
    return rng.choice((
        ("plain", f"{user}@{domain}"),
        ("dots", f"{user}.{other}@{domain}"),
        ("tag", f"{user}+{other}@{domain}"),
        ("underscore-digits", f"{user}_{digits(rng, 2)}@{domain}"),
        ("upper-case", f"{user.upper()}@{domain.upper()}"),
        ("non-ascii-name", f"{user}ü{other}@{domain}"),
        ("fullwidth-at", f"{user}＠{domain}"),
        ("written-at", f"{user} at {domain}"),
        ("quoted-name", f'"{user} {other}"@{domain}'),
        ("non-ascii-ending", f"{user}@{other}.рф"),
    ))


def phone(rng: random.Random) -> tuple[str, str]:
    area, line = str(rng.randint(201, 989)), "01" + digits(rng, 2)  # 555-01xx is fictional
    london, leeds, mobile = digits(rng, 3), digits(rng, 3), digits(rng, 3)
    berlin = digits(rng, 3)  # 030 23125 xxx is fictional
    a, b, c = (digits(rng, 3) for _ in range(3))
    two = [digits(rng, 2) for _ in range(4)]
    return rng.choice((
        ("us-parentheses", f"({area}) 555-{line}"),
        ("us-hyphens", f"{area}-555-{line}"),
        ("us-dots", f"{area}.555.{line}"),
        ("us-plus", f"+1 {area} 555 {line}"),
        ("us-leading-1", f"1-{area}-555-{line}"),
        ("uk-london", f"020 7946 0{london}"),
        ("uk-london-plus", f"+44 20 7946 0{london}"),
        ("uk-london-zero-in-parentheses", f"+44 (0)20 7946 0{london}"),
        ("uk-leeds", f"0113 496 0{leeds}"),
        ("uk-mobile", f"07700 900{mobile}"),
        ("uk-compact-plus", f"+447700900{mobile}"),
        ("de-slash", f"030/23125{berlin}"),
        ("de-space", f"030 23125 {berlin}"),
        ("de-plus", f"+49 30 23125{berlin}"),
        ("de-00", f"0049 30 23125{berlin}"),
        ("pt-plus", f"+351 91{two[0][0]} {b} {c}"),
        ("pt-mobile", f"91{two[0][0]} {b} {c}"),
        ("pt-landline", f"21 {a} {b}{two[0][0]}"),
        ("es-mobile", f"6{two[0]} {b} {c}"),
        ("fr-dots", f"01.{two[0]}.{two[1]}.{two[2]}.{two[3]}"),
        ("fr-spaces", f"01 {two[0]} {two[1]} {two[2]} {two[3]}"),
        ("fr-plus", f"+33 1 {two[0]} {two[1]} {two[2]} {two[3]}"),
        ("tr-national", f"0532 {a} {two[0]} {two[1]}"),
        ("tr-plus-parentheses", f"+90 (532) {a} {two[0]} {two[1]}"),
        ("tr-zero-apart", f"0 (532) {a} {two[0]} {two[1]}"),
        ("national-no-separator", f"0{rng.randint(2, 9)}{digits(rng, 9)}"),
        ("local-short", f"555-{line}"),
        ("unicode-dashes", f"{area}‑555‑{line}"),
    ))


IBAN_FORMS = {"AT": "n16", "BE": "n12", "CH": "n17", "DE": "n18", "ES": "n20", "FR": "n10c11n2",
              "GB": "a4n14", "IT": "a1n10c12", "NL": "a4n10", "NO": "n11", "PL": "n24", "PT": "n21",
              "SE": "n20", "TR": "n6c16"}


def iban(rng: random.Random) -> tuple[str, str]:
    country = rng.choice(sorted(IBAN_FORMS))
    account, form = "", IBAN_FORMS[country]
    while form:
        kind, form = form[0], form[1:]
        size = ""
        while form and form[0].isdigit():
            size, form = size + form[0], form[1:]
        alphabet = {"n": string.digits, "a": string.ascii_uppercase,
                    "c": string.digits + string.ascii_uppercase}[kind]
        account += letters(rng, int(size), alphabet)
    number = "".join(str(int(character, 36)) for character in account + country + "00")
    compact = f"{country}{98 - int(number) % 97:02d}{account}"
    return rng.choice((
        ("compact", compact),
        ("groups-of-4", group(compact, 4, " ")),
        ("groups-of-4", group(compact, 4, " ")),
        ("hyphens", group(compact, 4, "-")),
        ("lower-case", compact.lower()),
        ("irregular-groups", f"{compact[:4]} {compact[4:12]} {compact[12:]}"),
        ("no-break-spaces", group(compact, 4, " ")),
        ("dots", group(compact, 4, ".")),
    ))


def luhn_digit(body: str) -> str:
    total = sum(sum(divmod(int(d) * 2, 10)) for d in body[::-2]) + sum(map(int, body[-2::-2]))
    return str(-total % 10)


def card(rng: random.Random) -> tuple[str, str]:
    prefix, length = rng.choice((("4", 16), ("4", 13), ("4", 19), (str(rng.randint(51, 55)), 16),
                                 (str(rng.randint(2221, 2720)), 16), ("34", 15), ("37", 15),
                                 ("36", 14), ("6011", 16), ("65", 16), ("35" + str(rng.randint(30, 89)), 16),
                                 ("62", 16)))
    body = prefix + digits(rng, length - len(prefix) - 1)
    number = rng.choice((body + luhn_digit(body), rng.choice(TEST_CARDS)))
    if len(number) == 15:
        apart = (number[:4], number[4:10], number[10:])
    elif len(number) == 14:
        apart = (number[:4], number[4:10], number[10:])
    else:
        apart = tuple(number[i:i + 4] for i in range(0, len(number), 4))
    return rng.choice((
        ("compact", number),
        ("spaces", " ".join(apart)),
        ("hyphens", "-".join(apart)),
        ("fullwidth-digits", number.translate({48 + i: 0xFF10 + i for i in range(10)})),
        ("dots", ".".join(apart)),
        ("two-spaces", "  ".join(apart)),
    ))


POSITIVES = {"email": email, "phone": phone, "iban": iban, "card": card}


# hard negatives: nothing in them may be found

def _broken_card(rng: random.Random) -> str:
    body = "4" + digits(rng, 14)
    return group(body + str((int(luhn_digit(body)) + rng.randint(1, 9)) % 10), 4, rng.choice(("", " ")))


def _broken_iban(rng: random.Random) -> str:
    account = digits(rng, 18)
    number = int("".join(str(int(c, 36)) for c in account + "DE00"))
    return f"DE{(98 - number % 97 + rng.randint(1, 50) - 1) % 97 + 2:02d}{account}"


def _date(rng: random.Random) -> str:
    year, month, day = rng.randint(2019, 2027), rng.randint(1, 12), rng.randint(1, 28)
    return rng.choice((f"{year}-{month:02d}-{day:02d}", f"{day:02d}.{month:02d}.{year}",
                       f"{day:02d}/{month:02d}/{year} {rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}",
                       f"{year}-{month:02d}-{day:02d}T{rng.randint(0, 23):02d}:00:00.000Z",
                       f"{day:02d}-{month:02d}-{year} - {day:02d}-{month:02d}-{year + 1}"))


NEGATIVES = {
    "order-number": lambda r: f"ORD-{r.randint(2019, 2027)}-{digits(r, 8)}",
    "long-order-number": lambda r: f"order #{digits(r, rng_size(r))}",
    "ticket-with-zero": lambda r: f"ticket 0{digits(r, 9)}",
    "date": _date,
    "version": lambda r: f"version {r.randint(1, 20)}.{r.randint(0, 99)}.{digits(r, 5)}",
    "ip-address": lambda r: ".".join(str(r.randint(0, 255)) for _ in range(4)) + r.choice(("", "/24", ":8080")),
    "mac-address": lambda r: ":".join(f"{r.randint(0, 255):02x}" for _ in range(6)),
    "sha256": lambda r: sha256(digits(r, 8).encode()).hexdigest(),
    "git-commit": lambda r: "commit " + sha1(digits(r, 8).encode()).hexdigest()[:r.choice((7, 40))],
    "uuid": lambda r: str(uuid.UUID(int=r.getrandbits(128), version=4)),
    "ot-tag": lambda r: f"PLC-{digits(r, 2)}.TANK_{digits(r, 4)}.PV",
    "register-range": lambda r: f"registers 4{digits(r, 4)}-4{digits(r, 4)}",
    "part-number": lambda r: f"6ES7 {digits(r, 3)}-{digits(r, 1)}EH{digits(r, 2)}-0AB0",
    "coordinates": lambda r: f"{r.randint(-89, 89)}.{digits(r, 6)}, {r.randint(-179, 179)}.{digits(r, 6)}",
    "amount": lambda r: f"{r.randint(1, 999)} {digits(r, 3)} {digits(r, 3)} EUR",
    "isbn": lambda r: f"ISBN 978-{digits(r, 1)}-{digits(r, 2)}-{digits(r, 6)}-{digits(r, 1)}",
    "timestamp-ms": lambda r: f"ts={r.randint(1_600_000_000_000, 1_900_000_000_000)}",
    "failed-luhn": _broken_card,
    "failed-iban": _broken_iban,
    "user-at-host": lambda r: f"root@{letters(r, 6)}",
    "package-at-version": lambda r: f"{letters(r, 5)}@{r.randint(1, 9)}.{r.randint(0, 9)}.{r.randint(0, 9)}",
    "mention": lambda r: f"@{letters(r, 7)} please check",
    "sensor-values": lambda r: " ".join(f"{r.randint(0, 99)}.{digits(r, 2)}" for _ in range(8)),
    "counter-list": lambda r: " ".join(digits(r, r.randint(1, 4)) for _ in range(10)),
    "error-code": lambda r: f"error 0x{r.getrandbits(32):08X} at line {digits(r, 4)}",
    "file-path": lambda r: f"logs/{r.randint(2019, 2027)}/{digits(r, 2)}/{digits(r, 8)}.log",
}


def rng_size(rng: random.Random) -> int:
    return rng.randint(10, 18)


def make(part: str) -> list[dict]:
    """Items of one part: a text, its labelled spans and the written form."""
    rng, items = random.Random(SEEDS[part]), []
    for kind, maker in POSITIVES.items():
        for number in range(PER_TYPE):
            form, value = maker(rng)
            template = TEMPLATES[number % len(TEMPLATES)]
            start = len(template.format("\0").partition("\0")[0])
            items.append({"text": template.format(value), "spans": [[start, start + len(value), kind]],
                          "form": f"{kind}/{form}"})
    for form, maker in NEGATIVES.items():
        for number in range(NEGATIVES_PER_FORM):
            items.append({"text": TEMPLATES[number % len(TEMPLATES)].format(maker(rng)), "spans": [],
                          "form": f"none/{form}"})
    return items


def wilson(hits: int, total: int) -> tuple[float, float]:
    """The 95% Wilson score interval of a share."""
    if not total:
        return 0.0, 1.0
    z = 1.959964
    share, scale = hits / total, 1 + z * z / total
    middle = (share + z * z / (2 * total)) / scale
    half = z * math.sqrt(share * (1 - share) / total + z * z / (4 * total * total)) / scale
    return max(0.0, middle - half), min(1.0, middle + half)


def score(items: list[dict]) -> dict:
    """Counts per type: exact span and type. "covered" also counts a value hidden in another way."""
    counts = {kind: Counter() for kind in KINDS}
    missed, wrong = Counter(), Counter()
    for item in items:
        found = find(item["text"])
        gold = [tuple(span) for span in item["spans"]]
        for start, end, kind in gold:
            counts[kind]["labelled"] += 1
            if (start, end, kind) in found:
                counts[kind]["true"] += 1
            else:
                missed[item["form"]] += 1
            hidden = set().union(*(range(a, b) for a, b, _ in found))
            counts[kind]["covered"] += set(range(start, end)) <= hidden
        for span in found:
            counts[span[2]]["found"] += 1
            if span not in gold:
                wrong[f"{item['form']} as {span[2]}"] += 1
    return {"counts": counts, "missed": missed, "wrong": wrong}


def share(hits: int, total: int) -> str:
    low, high = wilson(hits, total)
    value = hits / total if total else 0.0
    return f"{value:.3f} ({hits}/{total}, {low:.3f} to {high:.3f})"


def report(part: str, details: bool) -> None:
    items = make(part)
    result = score(items)
    print(f"{part} part: {len(items)} texts, seed {SEEDS[part]}. Share (hits/total, 95% Wilson).")
    for kind, count in result["counts"].items():
        print(f"{kind:6} precision {share(count['true'], count['found'])}"
              f"  recall {share(count['true'], count['labelled'])}"
              f"  fully hidden {share(count['covered'], count['labelled'])}")
    if details:
        for title in ("missed", "wrong"):
            print(f"{title}: " + ", ".join(f"{form} x{n}" for form, n in sorted(result[title].items())))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--held-out", action="store_true")
    parser.add_argument("--dump", type=Path, help="write both parts as JSON lines")
    options = parser.parse_args()
    if options.dump:
        lines = [json.dumps({"part": part, **item}) for part in SEEDS for item in make(part)]
        options.dump.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return
    part = "held-out" if options.held_out else "development"
    report(part, details=True)


if __name__ == "__main__":
    main()
