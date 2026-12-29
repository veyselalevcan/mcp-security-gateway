"""Checks arguments against the inputSchema of a tool, for the part of JSON Schema tools use.

Our own small checker, because the schema comes from the server: nothing is fetched, no pattern
runs, and the work is bounded. ``unchecked`` lists what is in a schema and not checked here.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

MAX_STEPS = 20_000
MAX_DEPTH = 64

_NUMBER = (int, float)
_TYPES: dict[str, Callable[[Any], bool]] = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "number": lambda v: isinstance(v, _NUMBER) and not isinstance(v, bool),
    "integer": lambda v: not isinstance(v, bool) and (
        isinstance(v, int) or isinstance(v, float) and v.is_integer()),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}
# keyword: (type it looks at, what must hold)
_LIMITS: dict[str, tuple[str, Callable[[Any, Any], bool]]] = {
    "minimum": ("number", lambda v, limit: v >= limit),
    "maximum": ("number", lambda v, limit: v <= limit),
    "exclusiveMinimum": ("number", lambda v, limit: v > limit),
    "exclusiveMaximum": ("number", lambda v, limit: v < limit),
    "minLength": ("string", lambda v, limit: len(v) >= limit),
    "maxLength": ("string", lambda v, limit: len(v) <= limit),
    "minItems": ("array", lambda v, limit: len(v) >= limit),
    "maxItems": ("array", lambda v, limit: len(v) <= limit),
    "minProperties": ("object", lambda v, limit: len(v) >= limit),
    "maxProperties": ("object", lambda v, limit: len(v) <= limit),
}
_ONE = {"additionalProperties", "items", "not"}  # the value is a schema
_LIST = {"anyOf", "oneOf", "allOf"}
_MAP = {"properties", "$defs", "definitions"}
_NOTES = {"title", "description", "default", "examples", "deprecated", "readOnly", "writeOnly",
          "$comment", "$schema"}  # these ask for no check


class SchemaError(Exception):
    """The schema is not valid, or a check costs too much. The text is ours."""


def _is_schema(value: Any) -> bool:
    return isinstance(value, (dict, bool))


def _valid(key: str, value: Any) -> bool:
    if key == "type":
        kinds = value if isinstance(value, list) else [value]
        return bool(kinds) and all(isinstance(kind, str) and kind in _TYPES for kind in kinds)
    if key == "required":
        return isinstance(value, list) and all(isinstance(name, str) for name in value)
    if key == "enum":
        return isinstance(value, list)
    if key in _LIMITS:
        return _TYPES["number"](value)
    if key in _ONE:
        return _is_schema(value)
    if key in _LIST:
        return isinstance(value, list) and bool(value) and all(map(_is_schema, value))
    if key in _MAP:
        return isinstance(value, dict) and all(map(_is_schema, value.values()))
    return True


class Schema:
    """One inputSchema. Raises SchemaError if a keyword we check has a value it cannot have."""

    def __init__(self, root: dict[str, Any]):
        self._root = root
        self.unchecked: list[str] = []
        self._steps = 0
        waiting: list[tuple[str, Any, int]] = [("inputSchema", root, 0)]
        while waiting:
            where, schema, depth = waiting.pop()
            if depth > MAX_DEPTH:
                raise SchemaError("the input schema is nested too deeply")
            if isinstance(schema, bool):
                continue
            for key, value in schema.items():
                if not _valid(key, value):
                    raise SchemaError(f"the input schema has a bad '{key}'")
                at = f"{where}.{key}"
                if key in _ONE:
                    waiting.append((at, value, depth + 1))
                elif key in _LIST:
                    waiting += [(f"{at}.{i}", each, depth + 1) for i, each in enumerate(value)]
                elif key in _MAP:
                    waiting += [(f"{at}.{name}", each, depth + 1) for name, each in value.items()]
                elif key == "$ref":
                    if self._target(value) is None:
                        self.unchecked.append(at)
                elif key not in _LIMITS and key not in _NOTES and key not in (
                        "type", "required", "enum", "const"):
                    self.unchecked.append(at)

    def allows(self, arguments: Any) -> bool:
        """Raises SchemaError if that takes too long to find out."""
        self._steps = MAX_STEPS
        try:
            return self._check(self._root, arguments)
        except RecursionError:
            raise SchemaError("the check of the arguments was too costly") from None

    def _spend(self, steps: int = 1) -> None:
        self._steps -= steps
        if self._steps < 0:
            raise SchemaError("the check of the arguments was too costly")

    def _target(self, ref: Any) -> dict[str, Any] | bool | None:
        """Only "#", "#/$defs/NAME" and "#/definitions/NAME" are followed."""
        if ref == "#":
            return self._root
        parts = ref.split("/") if isinstance(ref, str) else []
        if len(parts) == 3 and parts[0] == "#" and parts[1] in ("$defs", "definitions"):
            return self._root.get(parts[1], {}).get(parts[2])
        return None

    def _check(self, schema: dict[str, Any] | bool, value: Any) -> bool:
        self._spend()
        if isinstance(schema, bool):
            return schema
        if "type" in schema:
            kinds = schema["type"]
            if not any(_TYPES[kind](value) for kind in ([kinds] if isinstance(kinds, str) else kinds)):
                return False
        if "const" in schema and not self._same(schema["const"], value):
            return False
        if "enum" in schema and not any(self._same(each, value) for each in schema["enum"]):
            return False
        for key, (kind, holds) in _LIMITS.items():
            if key in schema and _TYPES[kind](value) and not holds(value, schema[key]):
                return False
        if isinstance(value, dict) and not self._check_object(schema, value):
            return False
        if isinstance(value, list) and "items" in schema and not (
                all(self._check(schema["items"], item) for item in value[self._first(schema):])):
            return False
        if "$ref" in schema and (target := self._target(schema["$ref"])) is not None and (
                not self._check(target, value)):
            return False
        return (all(self._check(each, value) for each in schema.get("allOf", []))
                and ("anyOf" not in schema or any(self._check(each, value) for each in schema["anyOf"]))
                and ("oneOf" not in schema or sum(self._check(each, value) for each in schema["oneOf"]) == 1)
                and ("not" not in schema or not self._check(schema["not"], value)))

    @staticmethod
    def _first(schema: dict[str, Any]) -> int:
        """Where "items" starts: after the items of "prefixItems", which are not checked."""
        prefix = schema.get("prefixItems")
        return len(prefix) if isinstance(prefix, list) else 0

    def _check_object(self, schema: dict[str, Any], value: dict[str, Any]) -> bool:
        required = schema.get("required", [])
        self._spend(len(required))
        if not all(name in value for name in required):
            return False
        named = schema.get("properties", {})
        # patternProperties is not checked, so what it may cover is not held against the call.
        others = True if "patternProperties" in schema else schema.get("additionalProperties", True)
        return all(self._check(named.get(name, others), item) for name, item in value.items())

    def _same(self, one: Any, two: Any) -> bool:
        """Equal in JSON: 1 is 1.0, but it is not true."""
        self._spend()
        if isinstance(one, bool) or isinstance(two, bool):
            return one is two
        if isinstance(one, str) and isinstance(two, str):
            self._spend(len(one) // 1000)
            return one == two
        if isinstance(one, dict) and isinstance(two, dict):
            return one.keys() == two.keys() and all(self._same(one[key], two[key]) for key in one)
        if isinstance(one, list) and isinstance(two, list):
            return len(one) == len(two) and all(map(self._same, one, two))
        return type(one) is type(two) and one == two or (
            isinstance(one, _NUMBER) and isinstance(two, _NUMBER) and one == two)
