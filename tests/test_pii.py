"""The patterns and the token map. All values are synthetic."""

import time
from collections import Counter

import pytest
from hypothesis import given
from hypothesis import strategies as st
from mcp_gateway.config import Limits
from mcp_gateway.pii import KINDS, TOKEN, Vault, find, redact

EMAIL = "ana.test@example.org"
IBAN = "DE89 3704 0044 0532 0130 00"  # the published example IBAN
CARD = "4111 1111 1111 1111"
PHONE = "+351 912 345 678"
VALUES = {"email": EMAIL, "iban": IBAN, "card": CARD, "phone": PHONE}


def found(text):
    return [(text[start:end], kind) for start, end, kind in find(text)]


@pytest.mark.parametrize(("text", "kind"), [
    (EMAIL, "email"), ("a+b_1@mail.example.com", "email"), ('"a b"@example.org', "email"),
    ("анна@пример.example", "email"), ("x@example.рф", "email"), ("x＠example.org", "email"),
    (PHONE, "phone"), ("+1 202 555 0100", "phone"), ("(202) 555-0100", "phone"), ("202.555.0100", "phone"),
    ("1-202-555-0100", "phone"), ("020 7946 0000", "phone"), ("0049 30 23125000", "phone"), ("030/23125000", "phone"),
    ("0 (532) 000 00 00", "phone"), ("912 345 678", "phone"), ("202‑555‑0100", "phone"),
    (IBAN, "iban"), (IBAN.replace(" ", ""), "iban"), (IBAN.replace(" ", "-"), "iban"),
    (IBAN.replace(" ", "."), "iban"), (IBAN.replace(" ", " "), "iban"), (IBAN.lower(), "iban"),
    ("GB82 WEST 1234 5698 7654 32", "iban"),
    (CARD, "card"), (CARD.replace(" ", ""), "card"), (CARD.replace(" ", "-"), "card"), (CARD.replace(" ", "."), "card"),
    (CARD.replace(" ", "  "), "card"), ("3782 822463 10005", "card"), ("3782.822463.10005", "card"),
    ("".join(chr(0xFF10 + int(d)) for d in "4111111111111111"), "card"),
])
def test_written_forms(text, kind):
    for before, after in (("", ""), ("x: ", "."), ('{"a": "', '"}'), ("row 7,", ",ok")):
        assert found(before + text + after) == [(text, kind)]
    assert redact(f"see {text} now") == f"see [{kind} removed] now"


@pytest.mark.parametrize("text", [
    "4111 1111 1111 1112", "DE90 3704 0044 0532 0130 00", "root@localhost", "left-pad@1.3.0", "@someone",
    "2026-03-04", "04.03.2026 12:30", "version 12.4.55123", "192.168.100.200:8080", "aa:bb:cc:dd:ee:ff",
    "PLC-01.TANK_0042.PV", "registers 40001-40010", "666 130 275 EUR", "7031 962 879 488 207 5", "0123456789",
    "d" * 40, "550e8400-e29b-41d4-a716-446655440000",
])
def test_what_is_not_personal(text):
    assert found(text) == []


@pytest.mark.parametrize("gap", ["/", "_", " / ", "  ", " - ", "|", ", ", "\u200b", "\u00a0", "\n", "*"], ids=ascii)
def test_iban_with_other_separators(gap):
    """Whatever stands between the groups: country, length and checksum decide."""
    for number in ("DE89 3704 0044 0532 0130 00", "PT50 0002 0123 1234 5678 9015 4"):
        written = number.replace(" ", gap)
        assert found(f"iban: {written}.") == [(written, "iban")]
    wrong = "DE90 3704 0044 0532 0130 00".replace(" ", gap)
    assert "iban" not in [kind for _, kind in found(wrong)]


def test_words_do_not_make_an_iban():
    """An unusual form needs ten digits, so prose with a fitting checksum is not one."""
    for check in range(100):
        assert found(f"no {check:02d}, abcd, efgh, ijk") == []


@pytest.mark.parametrize(("before", "number"), [
    ("phone: ", "07700900123"), ("Phone=", "912345678"), ("tel: ", "02079460000"), ("Tel: ", "21 345 6789"),
    ("mobile number: ", "07700 900123"), ('"phone": "', "07700900123"), ("work_phone: ", "2025550100"),
    ("telephone: ", "5550100"), ("fax: ", "02079460001"),
])
def test_phone_after_a_field_name(before, number):
    assert found(f"Silva, {before}{number}") == [(number, "phone")]


@pytest.mark.parametrize("text", [
    "07700900123", "ticket: 07700900123", "order number: 20261104", "hotel: 1234567", "phone: 112", "phone: 123456",
    "phone: 1234567890123456", "phone model 3310", "excel: 1234567", "phoneme: 1234567", "mobility: 1234567",
    "phone: ask Ana",
])
def test_numbers_without_a_phone_field(text):
    assert found(text) == []


@pytest.mark.parametrize(("key", "value", "masked"), [
    ("phone", "07700900123", True), ("phone", 7700900123, True), ("Work-Phone", "5550100", True),
    ("phone", ["07700900123"], True), ("phone", "123456", False), ("phone", 12, False), ("phone", True, False),
    ("id", "07700900123", False), ("hotel", "07700900123", False),
], ids=str)
def test_phone_under_a_json_key(key, value, masked):
    vault, counts = Vault(10), Counter()
    out = vault.mask({key: value}, counts)
    assert (counts == {"phone": 1}) == masked and (out != {key: value}) == masked


def test_origins():
    vault = Vault(10)
    one = vault.mask(EMAIL, Counter(), source="answers of web")
    assert vault.mask(EMAIL, Counter(), source="answers of crm") == one  # the first source counts
    two = vault.mask("4111 1111 1111 1111", Counter(), source="answers of crm")
    sent = {}
    vault.restore([one, two], Counter(), sent)
    shown = " / ".join(map(str, vault.origins(sent)))
    assert "answers of web" in shown and "answers of crm" in shown and EMAIL not in shown
    assert not vault.origins({})


@pytest.mark.parametrize("text", [  # named in docs/personal-data.md as not found
    "ana.test at example.org", "ana.test@exam\u200bple.org", "4111 1111\u200b1111 1111", "YW5hQGV4YW1wbGUub3Jn",
    "ana.test%40example.org", "ana.test\\u0040example.org", "555-0100", "02079460000", "21 345 6789",
    "Ana Test, 1 Example Street",
])
def test_known_misses(text):
    assert found(text) == []


def test_a_value_in_two_parts_is_not_seen():
    vault = Vault(10)
    blocks = [{"type": "text", "text": "ana.test@"}, {"type": "text", "text": "example.org"}]
    assert vault.mask(blocks, Counter()) == blocks


def test_values_do_not_overlap_and_keep_their_order():
    text = " ".join(VALUES.values()) + f" {EMAIL}"
    spans = find(text)
    assert [kind for *_, kind in spans] == ["email", "iban", "card", "phone", "email"]
    assert all(one[1] <= two[0] for one, two in zip(spans, spans[1:], strict=False))


def test_tokens():
    vault, other, counts = Vault(100), Vault(100), Counter()
    one = vault.mask(f"{EMAIL} and {EMAIL}, not b@example.org", counts)
    first, again, different = [match[0] for match in TOKEN.finditer(one)]
    assert first == again != different and counts == {"email": 3}
    assert vault.mask(EMAIL, counts) == first  # stable within the run
    assert other.mask(EMAIL, counts) != first  # and not made from the value
    assert vault.mask(EMAIL.upper(), counts) != first  # another written form is another value
    assert EMAIL not in one and "ana.test" not in first  # "ana" alone can be in the random letters
    assert vault.mask(one, Counter()) == one  # a token is not masked again


def test_json_values():
    vault, counts = Vault(100), Counter()
    value = {EMAIL: [PHONE, {"deep": IBAN, "card": int(CARD.replace(" ", ""))}], "b@example.org": 1,
             "n": 5, "f": 1.5, "t": True, "none": None, "bad": -5, "no": 4111111111111112}
    masked = vault.mask(value, counts)
    assert counts == {"email": 2, "phone": 1, "iban": 1, "card": 1}
    assert not any(v in repr(masked) for v in (EMAIL, PHONE, IBAN, "4111111111111111,", "b@example.org"))
    assert [masked[k] for k in ("n", "f", "t", "none", "no")] == [5, 1.5, True, None, 4111111111111112]
    assert value[EMAIL][0] == PHONE  # a copy
    back = vault.restore(masked, Counter(), {})
    assert back[next(iter(masked))] == value[EMAIL]  # keys stay tokens, the rest is back, also the number


def test_keys_that_become_equal():
    vault = Vault(0)  # a full map: every email becomes the same text
    masked = vault.mask({"a@example.org": 1, "b@example.org": 2, "c@example.org": 3}, Counter())
    assert masked == {"[pii:email:removed]": 1, "[pii:email:removed] #2": 2, "[pii:email:removed] #3": 3}


def test_numbered_keys_stay_unique():
    vault = Vault(0)
    own = "[pii:email:removed] #2"  # the server sends a key that looks numbered
    value = {own: 0, "a@example.org": 1, "b@example.org": 2, "c@example.org": 3}
    assert list(vault.mask(value, Counter()).items()) == [
        (own, 0), ("[pii:email:removed]", 1), ("[pii:email:removed] #3", 2), ("[pii:email:removed] #4", 3)]
    last = {"a@example.org": 1, "b@example.org": 2, own: 3}
    assert list(vault.mask(last, Counter())) == ["[pii:email:removed]", own, f"{own} #2"]


def timed(function, *arguments):
    start = time.perf_counter()
    result = function(*arguments)
    return result, time.perf_counter() - start


def test_time_on_many_keys_that_become_equal():
    value = {f"u{number}@example.org": number for number in range(20_000)}
    masked, seconds = timed(Vault(0).mask, value, Counter())
    assert len(masked) == len(value) and seconds < 15  # quadratic: about a minute


def test_time_with_many_restored_values():
    sent = {f"w{number:05d} q": "phone" for number in range(4000)}
    texts = ["nothing to see"] * 100_000
    masked, seconds = timed(Vault(1).mask, texts, Counter(), sent)
    assert masked == texts and seconds < 15  # every value looked for in every text: over half a minute


def test_time_to_redact_many_values():
    text = "a@example.org " * 70_000  # a tool name of the client, one megabyte
    redacted, seconds = timed(redact, text)
    assert redacted == "[email removed] " * 70_000 and seconds < 15  # a new copy per value: far longer


def test_longest_restored_value_first():
    vault = Vault(10)
    sent = {"12345678": "card", "1234567890": "phone"}
    masked = vault.mask("<1234567890> <12345678>", Counter(), sent)
    assert [token.split(":")[1] for token in TOKEN.findall(masked)] == ["phone", "card"]  # not card twice
    assert TOKEN.sub("#", masked) == "<#> <#>"


def test_an_overlapping_find_is_dropped():
    text = "4111111111111111@example.org and +351 912 345 678"
    assert [(text[start:end], kind) for start, end, kind in find(text)] == [
        ("4111111111111111@example.org", "email"), ("+351 912 345 678", "phone")]


def test_two_emails_that_share_a_part():
    assert find("a@b.example@c.example") == [(0, 11, "email")]


def test_the_limit_of_restored_values_has_a_ceiling():
    assert Limits().max_restored_values == 100
    with pytest.raises(ValueError):
        Limits(max_restored_values=1001)


def test_full_map():
    vault, counts = Vault(1), Counter()
    first = vault.mask(EMAIL, counts)
    assert vault.mask("b@example.org " + CARD, counts) == "[pii:email:removed] [pii:card:removed]"
    assert vault.mask(EMAIL, counts) == first  # what is known stays usable
    assert vault.restore("[pii:email:removed]", counts, {}) == "[pii:email:removed]"
    assert vault.restore(first, counts, {}) == EMAIL


def test_restore():
    vault = Vault(100)
    token = vault.mask(EMAIL, Counter())
    number = vault.mask(4111111111111111, Counter())
    counts, sent = Counter(), {}
    value = {"a": [f"mail to <{token}>.", number, f"x{number}"], token: 3, "n": 1}
    assert vault.restore(value, counts, sent) == {
        "a": [f"mail to <{EMAIL}>.", 4111111111111111, "x4111111111111111"], token: 3, "n": 1}
    assert counts == {"email": 1, "card": 2} and sent == {EMAIL: "email", "4111111111111111": "card"}
    for other in ("[pii:email:aaaaaaaaaaaa]", token.upper(), token[:-1], token.replace("email", "phone"),
                  token[:-2] + "a]" if token[-2] != "a" else token[:-2] + "b]", Vault(5).mask(EMAIL, Counter())):
        assert vault.restore(other, counts, sent) == other


def test_restored_values_are_masked_where_no_pattern_sees_them():
    vault = Vault(100)
    token = vault.mask(PHONE, Counter())
    counts = Counter()
    text = f"id{PHONE}x and {int('4111111111111111')}"
    assert PHONE not in vault.mask(text, counts, {PHONE: "phone"})
    assert vault.mask({f"k{PHONE}": f"9{PHONE}9"}, counts, {PHONE: "phone"}) == {f"k{token}": f"9{token}9"}
    assert vault.mask(12345, counts, {"12345": "card"}) != 12345


def test_restore_is_one_pass():
    vault = Vault(100)
    inner = vault.mask(EMAIL, Counter())
    vault._values["[pii:phone:bbbbbbbbbbbb]"] = (inner, "phone")  # a value that looks like a token
    assert vault.restore("see [pii:phone:bbbbbbbbbbbb]", Counter(), {}) == f"see {inner}"


@given(st.text(), st.sampled_from(KINDS), st.text())
def test_any_text_around_a_value(before, kind, after):
    text = f"{before} ; {VALUES[kind]} ; {after}"
    vault = Vault(1000)
    masked = vault.mask(text, Counter())
    assert VALUES[kind] not in masked.replace(before, "").replace(after, "")
    assert vault.restore(masked, Counter(), {}) == text or TOKEN.search(text)


HOSTILE = ["a", "@", "a@", "a.", "@a.", '"', "1", "1 ", "1-", "1.", "1  ", "+1 ", "0 ", "(", "00 ", "0(123)",
           "DE12", "DE12 ", "DE12.", "4111 ", "4111.", "4111  ", "999 ", "a@b.cd", "＠a.bb ", "a" * 63 + "@",
           "@" + "a" * 63 + ".", '"a"@b.co ', "0123456789-",
           "phone ", "phone: 1", "phone: 1 ", "tel (", "phone:   ", "1 /", "DE///89///", "D/", "DE89///"]


@pytest.mark.parametrize("unit", HOSTILE)
def test_time_on_long_hostile_text(unit):
    """One megabyte, the size of the largest client message. Quadratic time would take minutes."""
    text = (unit * (1 + (1 << 20) // len(unit)))[:1 << 20]
    start = time.perf_counter()
    Vault(100).mask(text, Counter())
    assert time.perf_counter() - start < 20
