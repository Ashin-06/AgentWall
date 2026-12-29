"""
Deterministic JSON Schema Tool-Argument Validator.

Validates tool-call arguments against declared JSON Schemas (including MCP `inputSchema`)
before execution, rejecting malformed types, missing required fields, enum/pattern/range/
length violations, and unexpected extra fields when `additionalProperties: false`.
"""

from __future__ import annotations

import json
import re
import threading
import unicodedata
from dataclasses import dataclass, field
from typing import Any


def _tool_key(name: Any) -> str:
    s = unicodedata.normalize("NFKC", str(name or ""))
    s = "".join(c for c in s if unicodedata.category(c) != "Cf").lower()
    return re.sub(r"[^a-z0-9]", "", s)


@dataclass
class SchemaError:
    path: str
    message: str
    keyword: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "message": self.message, "keyword": self.keyword}


@dataclass
class SchemaValidationResult:
    valid: bool
    tool_name: str = ""
    errors: list[SchemaError] = field(default_factory=list)

    @property
    def reason(self) -> str:
        if self.valid:
            return "Arguments conform to tool schema"
        first = "; ".join(f"{e.path}: {e.message}" for e in self.errors[:3])
        return f"Schema validation failed for '{self.tool_name}': {first}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "tool_name": self.tool_name,
            "reason": self.reason,
            "errors": [e.to_dict() for e in self.errors],
        }


def _matches_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return True


def _validate_node(value: Any, schema: dict[str, Any], path: str, errors: list[SchemaError]) -> None:
    if not isinstance(schema, dict):
        return

    # 1. `type` (string or list of allowed type strings)
    expected_type = schema.get("type")
    if isinstance(expected_type, str):
        if not _matches_type(value, expected_type):
            errors.append(
                SchemaError(
                    path=path,
                    keyword="type",
                    message=f"expected type '{expected_type}', got {type(value).__name__}",
                )
            )
            return
    elif isinstance(expected_type, list) and expected_type and not any(
        _matches_type(value, str(t)) for t in expected_type
    ):
        errors.append(
            SchemaError(
                path=path,
                keyword="type",
                message=f"expected one of types {expected_type}, got {type(value).__name__}",
            )
        )
        return

    # 2. `const` and `enum`
    if "const" in schema and value != schema["const"]:
        errors.append(
            SchemaError(path=path, keyword="const", message=f"must equal {schema['const']!r}")
        )
    if (
        "enum" in schema
        and isinstance(schema["enum"], list)
        and not any(type(value) is type(opt) and value == opt for opt in schema["enum"])
    ):
        errors.append(
            SchemaError(
                path=path,
                keyword="enum",
                message=f"value {value!r} not in allowed enum {schema['enum']!r}",
            )
        )

    # 3. String constraints (`minLength`, `maxLength`, `pattern`)
    if isinstance(value, str):
        min_len = schema.get("minLength")
        if isinstance(min_len, int) and len(value) < min_len:
            errors.append(
                SchemaError(path=path, keyword="minLength", message=f"length {len(value)} < minLength {min_len}")
            )
        max_len = schema.get("maxLength")
        if isinstance(max_len, int) and len(value) > max_len:
            errors.append(
                SchemaError(path=path, keyword="maxLength", message=f"length {len(value)} > maxLength {max_len}")
            )
        pattern = schema.get("pattern")
        if isinstance(pattern, str):
            try:
                if re.search(pattern, value) is None:
                    errors.append(
                        SchemaError(path=path, keyword="pattern", message=f"string does not match pattern {pattern!r}")
                    )
            except re.error:
                errors.append(
                    SchemaError(path=path, keyword="pattern", message=f"invalid schema regex {pattern!r}")
                )

    # 4. Numeric constraints (`minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)) and value < minimum:
            errors.append(
                SchemaError(path=path, keyword="minimum", message=f"value {value} < minimum {minimum}")
            )
        maximum = schema.get("maximum")
        if isinstance(maximum, (int, float)) and value > maximum:
            errors.append(
                SchemaError(path=path, keyword="maximum", message=f"value {value} > maximum {maximum}")
            )
        ex_min = schema.get("exclusiveMinimum")
        if isinstance(ex_min, (int, float)) and value <= ex_min:
            errors.append(
                SchemaError(path=path, keyword="exclusiveMinimum", message=f"value {value} <= exclusiveMinimum {ex_min}")
            )
        ex_max = schema.get("exclusiveMaximum")
        if isinstance(ex_max, (int, float)) and value >= ex_max:
            errors.append(
                SchemaError(path=path, keyword="exclusiveMaximum", message=f"value {value} >= exclusiveMaximum {ex_max}")
            )

    # 5. Array constraints (`items`, `minItems`, `maxItems`, `uniqueItems`)
    if isinstance(value, list):
        min_items = schema.get("minItems")
        if isinstance(min_items, int) and len(value) < min_items:
            errors.append(
                SchemaError(path=path, keyword="minItems", message=f"array length {len(value)} < minItems {min_items}")
            )
        max_items = schema.get("maxItems")
        if isinstance(max_items, int) and len(value) > max_items:
            errors.append(
                SchemaError(path=path, keyword="maxItems", message=f"array length {len(value)} > maxItems {max_items}")
            )
        if schema.get("uniqueItems") is True:
            seen_serialized: set[str] = set()
            for item in value:
                sig = json.dumps(item, sort_keys=True, default=str)
                if sig in seen_serialized:
                    errors.append(
                        SchemaError(path=path, keyword="uniqueItems", message="array contains duplicate items")
                    )
                    break
                seen_serialized.add(sig)
        items_schema = schema.get("items")
        if isinstance(items_schema, dict):
            for idx, item in enumerate(value):
                _validate_node(item, items_schema, f"{path}[{idx}]", errors)

    # 6. Object constraints (`required`, `properties`, `additionalProperties`)
    if isinstance(value, dict):
        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if req_key not in value:
                    errors.append(
                        SchemaError(
                            path=f"{path}.{req_key}",
                            keyword="required",
                            message=f"missing required property '{req_key}'",
                        )
                    )

        props = schema.get("properties")
        props_dict = props if isinstance(props, dict) else {}
        add_props = schema.get("additionalProperties", True)

        for k, v in value.items():
            child_path = f"{path}.{k}"
            if k in props_dict:
                prop_schema = props_dict[k]
                if isinstance(prop_schema, dict):
                    _validate_node(v, prop_schema, child_path, errors)
            else:
                if add_props is False:
                    errors.append(
                        SchemaError(
                            path=child_path,
                            keyword="additionalProperties",
                            message=f"unexpected additional property '{k}' is forbidden by schema",
                        )
                    )
                elif isinstance(add_props, dict):
                    _validate_node(v, add_props, child_path, errors)


def validate_arguments(
    arguments: Any,
    schema: dict[str, Any],
    *,
    tool_name: str = "",
) -> SchemaValidationResult:
    """Validate `arguments` against JSON Schema `schema`."""
    errors: list[SchemaError] = []
    if not isinstance(schema, dict) or not schema:
        return SchemaValidationResult(valid=True, tool_name=tool_name)
    _validate_node(arguments, schema, "$", errors)
    return SchemaValidationResult(valid=len(errors) == 0, tool_name=tool_name, errors=errors)


class SchemaRegistry:
    """Thread-safe registry mapping normalized tool names to their JSON Schemas."""

    _instance: SchemaRegistry | None = None

    @classmethod
    def instance(cls) -> SchemaRegistry:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        cls._instance = None

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._schemas: dict[str, dict[str, Any]] = {}

    def register(self, tool_name: str, schema: dict[str, Any]) -> None:
        tk = _tool_key(tool_name)
        if not tk:
            raise ValueError(f"Invalid tool name for schema registration: {tool_name!r}")
        if not isinstance(schema, dict):
            raise TypeError("Tool schema must be a JSON Schema dict")
        with self._lock:
            self._schemas[tk] = dict(schema)

    def register_mcp_tools(self, tool_defs: list[dict[str, Any]]) -> int:
        count = 0
        for td in tool_defs:
            name = str(td.get("name") or "")
            schema = td.get("inputSchema") or td.get("input_schema")
            if name and isinstance(schema, dict):
                self.register(name, schema)
                count += 1
        return count

    def has_schema(self, tool_name: str) -> bool:
        with self._lock:
            return _tool_key(tool_name) in self._schemas

    def get_schema(self, tool_name: str) -> dict[str, Any] | None:
        with self._lock:
            s = self._schemas.get(_tool_key(tool_name))
            return dict(s) if s is not None else None

    def clear(self) -> None:
        with self._lock:
            self._schemas.clear()

    def validate(
        self,
        tool_name: str,
        arguments: Any,
        *,
        override_schema: dict[str, Any] | None = None,
    ) -> SchemaValidationResult:
        schema = override_schema if override_schema is not None else self.get_schema(tool_name)
        if schema is None:
            return SchemaValidationResult(valid=True, tool_name=tool_name)
        return validate_arguments(arguments, schema, tool_name=tool_name)
