"""The rules, the argument tests and the schema check, without a gateway."""

import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from jsonschema import Draft202012Validator
from mcp_gateway.config import ConfigError, load_config
from mcp_gateway.policy import ArgumentTest, Policy, Result, Rule, path_parts
from mcp_gateway.schema import MAX_DEPTH, Schema, SchemaError

from helpers import AUDIT_TOML, FLOW_TOML

# What each test must say about each value, written by hand from docs/rules.md, not computed:
# Y holds, N does not hold, U cannot be told.
MISSING = object()
TESTS = [{"equals": "a"}, {"equals": 1}, {"equals": True}, {"one_of": ["a", "b"]}, {"under": "docs"},
         {"max_length": 2}, {"any": True}, {"digits": True}]
TABLE = [
    (MISSING, "UUUUUUYU"), ("a", "YUUYNYYN"), ("A", "UUUUNYYN"), (" a", "UUUUUYYN"), ("zz", "NUUNNYYN"),
    (1, "UYUUUUYU"), (1.0, "UUUUUUYU"), (2, "UNUUUUYU"), (True, "UUYUUUYU"), (False, "UUNUUUYU"),
    (None, "UUUUUUYU"), (["a"], "UUUUUUYU"), ({"a": "a"}, "UUUUUUYU"), ("docs/x", "NUUNYNYN"),
    ("docs/../x", "NUUNUNYN"), ("DOCS/x", "NUUNUNYN"), ("docs", "NUUNUNYN"), ("docsx/y", "NUUNNNYN"),
    ("12", "NUUNNYYY"), ("+1", "NUUNNYYU"),
]
MEANING = {"Y": Result.YES, "N": Result.NO, "U": Result.UNSURE}
NAMES = ["p", "q"]


@pytest.mark.parametrize("row", range(len(TABLE)))
def test_each_argument_test(row):
    value, expected = TABLE[row]
    for test, letter in zip(TESTS, expected, strict=True):
        rule = {action: Rule(id="r", tool="s_t", action=action, args={"p": test}) for action in ("deny", "allow")}
        arguments = {} if value is MISSING else {"p": value}
        assert rule["allow"].applies(arguments) == (letter == "Y"), test
        assert rule["deny"].applies(arguments) == (letter != "N"), test
        if value is not MISSING:
            assert ArgumentTest(**test).check(value) is MEANING[letter], test


rules_strategy = st.lists(st.tuples(
    st.sampled_from(["s_t", "s_u", "s2_t"]), st.sampled_from(["deny", "ask", "allow", "allow"]),
    st.dictionaries(st.sampled_from(NAMES), st.integers(0, len(TESTS) - 1))), max_size=5)


@settings(max_examples=600)
@given(rules_strategy, st.sampled_from(["s_t", "s_u", "s2_t", "S_t", "s_t ", "s_v"]),
       st.dictionaries(st.sampled_from([*NAMES, "P", "other"]), st.integers(1, len(TABLE) - 1)))
def test_only_what_a_rule_allows_is_allowed(rules, tool, picked):
    """The oracle is a plain model over the table above. It shares no code with the policy."""
    policy = Policy(Rule(id=f"r{i}", tool=name, action=action, args={k: TESTS[t] for k, t in tests.items()})
                    for i, (name, action, tests) in enumerate(rules))
    fitting = {"deny": [], "ask": [], "allow": []}
    for i, (name, action, tests) in enumerate(rules):
        letters = {TABLE[picked.get(k, 0)][1][t] for k, t in tests.items()}
        named = all(k in tests for k in picked)
        if name == tool and (letters <= {"Y"} and named if action == "allow" else "N" not in letters):
            fitting[action].append(f"r{i}")
    strictest = next((a for a in ("deny", "ask", "allow") if fitting[a]), None)
    expected = (strictest, fitting[strictest][0]) if strictest else ("deny", None)

    decision = policy.decide(tool, {k: TABLE[row][0] for k, row in picked.items()})
    assert (decision.action, decision.rule) == expected
    if decision.action == "allow":
        assert policy.may_allow(tool)


@settings(max_examples=200)
@given(st.text(min_size=1), st.dictionaries(st.text(), st.none() | st.booleans() | st.integers() | st.text()))
def test_no_rules_no_calls(tool, arguments):
    assert Policy([]).decide(tool, arguments).action == "deny" and not Policy([]).may_allow(tool)


UNSAFE_PATHS = [
    "docs/../x", "..", ".", "./docs/x", "docs/./x", "/docs/x", "//host/share/x", "docs//x", "docs/", "",
    "C:/docs/x", "C:docs/x", "c:", "docs\\x", "docs\\..\\x", "\\\\host\\share", "\\\\?\\C:\\x", "~/x", "docs/~x",
    "docs/x\0", "docs/x\0.md", "docs/x\n", "docs/x.", "docs/x ", "docs/x. .", "docs /x", "docs/ x", "docs/.../x",
    "docs/x.md:stream", "docs/x.md::$DATA", "docs/NUL", "docs/con.txt", "docs/COM1", "docs/aux .txt", "docs/LONGNA~1",
    "docs/%2e%2e/x", "docs/$HOME", "docs/*", "docs/?", 'docs/"x', "docs/a|b",
    "docs\uff0fx", "docs/\uff0e\uff0e/x", "\uff44ocs/x", "docs/e\u0301", "docs/x\u200b", "docs/\u202ex", "docs/\u2028x",
    "docs/\ud800", "docs/\u2024\u2024/x", "docs/" + "x" * 5000,
]


@pytest.mark.parametrize("path", UNSAFE_PATHS, ids=ascii)
def test_paths_a_server_may_read_in_another_way(path):
    """No allow rule passes them and no deny rule is dodged with them, for any folder."""
    assert path_parts(path) is None
    for folder in ("docs", "docs/", ".", "other"):
        assert ArgumentTest(under=folder).check(path) is Result.UNSURE


@pytest.mark.parametrize(("folder", "path", "result"), [
    ("docs", "docs/a.md", "Y"), ("docs/", "docs/a/b.md", "Y"), (".", "a.md", "Y"), ("docs/a", "docs/a/b", "Y"),
    ("docs", "docs/.hidden", "Y"), ("docs", "docs/a b.md", "Y"), ("docs", "docs/\u00e9.md", "Y"),
    ("docs", "docs-private/a.md", "N"), ("docs", "a/docs/b.md", "N"), ("docs/a", "docs/b/c", "N"),
    ("docs", "docs", "U"), ("docs/a", "docs", "U"), ("docs", "Docs/a.md", "U"), ("stra\u00dfe", "STRASSE/a", "U"),
])
def test_under(folder, path, result):
    assert ArgumentTest(under=folder).check(path) is MEANING[result]


@pytest.mark.parametrize(("value", "result"), [
    ("0", "Y"), ("4711", "Y"), ("9" * 4096, "Y"), ("", "N"), ("47a", "N"), ("CEDAR-88", "N"), ("4711/../5", "N"),
    ("4711 maple", "N"), ("47-11", "N"), ("-5", "U"), (" 5", "U"), ("5\n", "U"), ("1_000", "U"),
    ("\u0664\u0667", "U"), ("\uff14\uff17", "U"), (4711, "U"), (["4711"], "U"), ("9" * 5000, "U"),
], ids=lambda value: ascii(value)[:20])
def test_digits(value, result):
    """Only "Y" passes an allow rule. "U" also keeps a deny rule from being dodged."""
    assert ArgumentTest(digits=True).check(value) is MEANING[result]


RULE = "[[rules]]\nid = 'r'\ntool = 'a_t'\naction = 'allow'\n"


@pytest.mark.parametrize(("text", "problem"), [
    (RULE + "extra = 1", "extra"), (RULE.replace("allow", "deny") + "unmask_pii = true", "unmask_pii"),
    (RULE + RULE, "used twice"), (RULE.replace("a_t", "b_t"), "not configured"),
    (RULE.replace("a_t", "a"), "tool"), (RULE.replace("a_t", "*_t"), "tool"), (RULE.replace("allow", "maybe"), "action"),
    (RULE.replace("'r'", "1"), "id"), (RULE.replace("id = 'r'\n", ""), "id"),
    (RULE + "args.p = {}", "needs a test"), (RULE + "args.p = 'x'", "args.p"),
    (RULE + "args.p.matches = 'x'", "matches"), (RULE + "args.p.one_of = []", "one_of"),
    (RULE + "args.p.max_length = '3'", "max_length"), (RULE + "args.p.max_length = -1", "max_length"),
    (RULE + "args.p.under = '../x'", "under"), (RULE + "args.p.under = 'C:/x'", "under"),
    (RULE + "args.p = {any = true, equals = 1}", "alone"), (RULE + "args.p.any = false", "any"),
    (RULE + "args.p.digits = false", "digits"), (RULE + "args.p = {any = true, digits = true}", "alone"),
    ("[evaluation]\nswitch_off = ['log']", "switch_off"), ("[evaluation]\nswitch_off = 'pins'", "switch_off"),
    ("[evaluation]", "switch_off"),
])
def test_config_errors(tmp_path, text, problem):
    path = tmp_path / "gateway.toml"
    path.write_text(f"version = 1\npins = 'p'\n[servers.a]\ncommand = ['x']\n{AUDIT_TOML}{FLOW_TOML}{text}")
    with pytest.raises(ConfigError, match=problem):
        load_config(path)


@pytest.mark.parametrize(("line", "problem"), [
    ("default = 'allow'", "default"), ("default = 'ask'", "default"), ("", "pins"), ("pins = ''", "pins"),
    ("pins = 'p'\nrules = 'none'", "rules"), ("pins = 'p'\noutput_labels = 1", "output_labels"),
])
def test_config_errors_at_the_top(tmp_path, line, problem):
    path = tmp_path / "gateway.toml"
    path.write_text(f"version = 1\n{line}\n[servers.a]\ncommand = ['x']\n{AUDIT_TOML}")
    with pytest.raises(ConfigError, match=problem):
        load_config(path)


# schema

values = st.recursive(st.none() | st.booleans() | st.integers(-3, 3) | st.sampled_from([0.5, 1.0, "", "a", "bb"]),
                      lambda each: st.lists(each, max_size=3) | st.dictionaries(st.sampled_from("abc"), each, max_size=3),
                      max_leaves=6)
kinds = st.sampled_from(["object", "array", "string", "number", "integer", "boolean", "null"])
numbers, counts = st.integers(-2, 3), st.integers(0, 3)


def schema_of(inner):
    return st.fixed_dictionaries({}, optional={
        "type": kinds | st.lists(kinds, min_size=1, max_size=3, unique=True), "const": values,
        "enum": st.lists(values, min_size=1, max_size=3), "minimum": numbers, "maximum": numbers, "exclusiveMinimum": numbers,
        "exclusiveMaximum": numbers, "minLength": counts, "maxLength": counts, "minItems": counts,
        "maxItems": counts, "minProperties": counts, "maxProperties": counts,
        "required": st.lists(st.sampled_from("abc"), max_size=2, unique=True), "items": inner,
        "properties": st.dictionaries(st.sampled_from("abc"), inner, max_size=3), "additionalProperties": inner,
        "anyOf": st.lists(inner, min_size=1, max_size=2), "oneOf": st.lists(inner, min_size=1, max_size=2),
        "allOf": st.lists(inner, min_size=1, max_size=2), "not": inner, "$ref": st.just("#/$defs/one")})


schemas = st.recursive(st.booleans() | st.just({}), schema_of, max_leaves=6)


@settings(max_examples=500, deadline=None)
@given(schema_of(schemas), values)
def test_schema_agrees_with_jsonschema(schema, value):
    schema["$defs"] = {"one": {"type": ["string", "object", "integer"]}}
    checked = Schema(schema)
    assert checked.unchecked == []
    assert checked.allows(value) == Draft202012Validator(schema).is_valid(value)


@pytest.mark.parametrize("schema", [
    {"$ref": "#"}, {"$ref": "#/$defs/a", "$defs": {"a": {"$ref": "#/$defs/a"}}},
    {"$defs": {"a": {"anyOf": [{"$ref": "#/$defs/a"}] * 50}}, "$ref": "#/$defs/a"},
    {"$defs": {f"a{i}": {"allOf": [{"$ref": f"#/$defs/a{i + 1}"}] * 4} for i in range(20)} | {"a20": {}},
     "$ref": "#/$defs/a0"},
    {"enum": [{"b": 1}] * 50_000},
])
def test_costly_schemas_are_refused(schema):
    with pytest.raises(SchemaError, match="too costly"):
        Schema(schema).allows({"a": 1})


def test_bad_and_unchecked_schemas():
    deep = {}
    for _ in range(MAX_DEPTH + 1):
        deep = {"not": deep}
    for bad in (deep, {"type": "text"}, {"required": "a"}, {"properties": []}, {"minLength": "3"}, {"anyOf": []}):
        with pytest.raises(SchemaError):
            Schema(bad)
    schema = Schema({"properties": {"a": {"pattern": "(a+)+$", "format": "uri"}, "b": {"$ref": "https://example.com/s"}}})
    assert schema.unchecked == ["inputSchema.properties.b.$ref", "inputSchema.properties.a.pattern",
                                "inputSchema.properties.a.format"]
    assert schema.allows({"a": "a" * 50 + "!", "b": 1})  # no pattern runs and nothing is fetched
    assert json.dumps(schema.unchecked)
