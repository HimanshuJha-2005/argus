"""Independent, deterministic JSON Payload Schema inference and merging."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qs

from argus_python.scanners.entropy import iter_entropy_matches
from argus_python.scanners.pii import iter_pii_matches
from argus_python.scanners.secrets import iter_secret_matches

SchemaStatus = Literal[
    "empty",
    "valid_json",
    "plain_text",
    "invalid_json",
    "truncated",
    "depth_exceeded",
    "size_exceeded",
    "sampling_limit",
]

DEFAULT_MAX_SCHEMA_DEPTH = 32
DEFAULT_MAX_SCHEMA_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_ARRAY_ITEMS = 256
DEFAULT_MAX_OBJECT_KEYS = 512
DEFAULT_MAX_ACCUMULATED_PROPERTIES = 512

_SENSITIVE_KEY_PATTERNS = (
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AIza",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "xapp-",
    "-----BEGIN ",
    "://",
)


def _is_sensitive_property_name(name: str) -> bool:
    if not name:
        return False
    if "@" in name and "." in name.split("@", 1)[-1]:
        return True
    if "eyJ" in name and name.count(".") >= 2:
        return True
    if any(pat in name for pat in _SENSITIVE_KEY_PATTERNS):
        return True
    if any(True for _ in iter_secret_matches(name)):
        return True
    if any(True for _ in iter_pii_matches(name)):
        return True
    if any(True for _ in iter_entropy_matches(name)):
        return True
    return False


def _count_schema_properties(schema: dict[str, Any]) -> int:
    total = 0
    stack: list[dict[str, Any]] = [schema]
    while stack:
        cur = stack.pop()
        props = cur.get("properties")
        if isinstance(props, dict):
            total += len(props)
            for v in props.values():
                if isinstance(v, dict):
                    stack.append(v)
        items = cur.get("items")
        if isinstance(items, dict):
            stack.append(items)
        any_of = cur.get("anyOf")
        if isinstance(any_of, list):
            for branch in any_of:
                if isinstance(branch, dict):
                    stack.append(branch)
    return total


@dataclass(frozen=True, slots=True)
class SchemaInferenceResult:
    """Detailed outcome of passive Payload Schema inference."""

    schema: dict[str, Any]
    status: SchemaStatus
    truncated: bool = False
    depth_reached: int = 0


def _reject_nonstandard_json(constant: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {constant}")


def _primitive_schema(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if value is None:
        return {"type": "null"}
    return {"type": "string"}


def _clone_schema(schema: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in schema.items():
        if isinstance(v, dict):
            out[k] = _clone_schema(v)
        elif isinstance(v, list):
            out[k] = [_clone_schema(item) if isinstance(item, dict) else item for item in v]
        else:
            out[k] = v
    return out


def _flatten_variants(schema: dict[str, Any]) -> list[dict[str, Any]]:
    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        out: list[dict[str, Any]] = []
        for item in schema["anyOf"]:
            if isinstance(item, dict):
                out.extend(_flatten_variants(item))
        return out
    return [_clone_schema(schema)]


def _merge_object_schemas(schema_a: dict[str, Any], schema_b: dict[str, Any]) -> dict[str, Any]:
    props_a = schema_a.get("properties")
    props_b = schema_b.get("properties")
    merged_props: dict[str, dict[str, Any]] = {}
    if isinstance(props_a, dict) and isinstance(props_b, dict):
        for prop_name in sorted(props_a.keys() | props_b.keys()):
            pa = props_a.get(prop_name)
            pb = props_b.get(prop_name)
            if isinstance(pa, dict) and isinstance(pb, dict):
                merged_props[prop_name] = merge_json_schemas(pa, pb)
            elif isinstance(pa, dict):
                merged_props[prop_name] = _clone_schema(pa)
            elif isinstance(pb, dict):
                merged_props[prop_name] = _clone_schema(pb)
    else:
        source = props_a if isinstance(props_a, dict) else props_b
        if isinstance(source, dict):
            for prop_name in sorted(source.keys()):
                ps = source[prop_name]
                if isinstance(ps, dict):
                    merged_props[prop_name] = _clone_schema(ps)

    req_a = schema_a.get("required")
    req_b = schema_b.get("required")
    merged_obj: dict[str, Any] = {
        "type": "object",
        "properties": merged_props,
    }
    if isinstance(req_a, list) and req_a and isinstance(req_b, list) and req_b:
        common_required = set(req_a) & set(req_b)
        if common_required:
            merged_obj["required"] = sorted(common_required)
    if schema_a.get("additionalProperties") is True or schema_b.get("additionalProperties") is True:
        merged_obj["additionalProperties"] = True
    return merged_obj


def merge_json_schemas(schema_a: dict[str, Any], schema_b: dict[str, Any]) -> dict[str, Any]:
    """Deterministically and commutatively merges two JSON Schema / OpenAPI 3.1 fragments."""
    if not schema_a:
        return _clone_schema(schema_b)
    if not schema_b:
        return _clone_schema(schema_a)
    if schema_a == schema_b:
        return _clone_schema(schema_a)

    type_a = schema_a.get("type")
    type_b = schema_b.get("type")
    if type_a == "object" and type_b == "object":
        return _merge_object_schemas(schema_a, schema_b)
    if type_a == "array" and type_b == "array":
        items_a = schema_a.get("items")
        items_b = schema_b.get("items")
        if isinstance(items_a, dict) and items_a and isinstance(items_b, dict) and items_b:
            merged_items = merge_json_schemas(items_a, items_b)
        elif isinstance(items_a, dict) and items_a:
            merged_items = _clone_schema(items_a)
        elif isinstance(items_b, dict) and items_b:
            merged_items = _clone_schema(items_b)
        else:
            merged_items = {}
        return {"type": "array", "items": merged_items}
    if (
        len(schema_a) == 1
        and len(schema_b) == 1
        and isinstance(type_a, str)
        and isinstance(type_b, str)
    ):
        if (type_a == "integer" and type_b == "number") or (
            type_a == "number" and type_b == "integer"
        ):
            return {"type": "number"}
        t1, t2 = (type_a, type_b) if type_a < type_b else (type_b, type_a)
        return {"anyOf": [{"type": t1}, {"type": t2}]}

    # Iterative stack-free-depth merge handles normal schema depths cleanly
    variants = _flatten_variants(schema_a) + _flatten_variants(schema_b)

    object_variants: list[dict[str, Any]] = []
    array_variants: list[dict[str, Any]] = []
    primitive_types: set[str] = set()
    other_variants: dict[str, dict[str, Any]] = {}

    for var in variants:
        vtype = var.get("type")
        if vtype == "object":
            object_variants.append(var)
        elif vtype == "array":
            array_variants.append(var)
        elif isinstance(vtype, str) and set(var.keys()) == {"type"}:
            primitive_types.add(vtype)
        else:
            key = json.dumps(var, sort_keys=True, separators=(",", ":"))
            other_variants[key] = var

    # Widen integer + number -> number
    if "integer" in primitive_types and "number" in primitive_types:
        primitive_types.discard("integer")

    merged_list: list[dict[str, Any]] = [{"type": ptype} for ptype in sorted(primitive_types)]

    if object_variants:
        merged_props: dict[str, dict[str, Any]] = {}
        common_required: set[str] | None = None
        for obj in object_variants:
            props = obj.get("properties")
            if isinstance(props, dict):
                for prop_name, prop_schema in props.items():
                    if isinstance(prop_schema, dict):
                        if prop_name in merged_props:
                            merged_props[prop_name] = merge_json_schemas(
                                merged_props[prop_name], prop_schema
                            )
                        else:
                            merged_props[prop_name] = _clone_schema(prop_schema)
            req = obj.get("required")
            req_set = set(req) if isinstance(req, list) else set()
            common_required = req_set if common_required is None else (common_required & req_set)

        merged_obj: dict[str, Any] = {
            "type": "object",
            "properties": {k: merged_props[k] for k in sorted(merged_props.keys())},
        }
        if common_required:
            merged_obj["required"] = sorted(common_required)
        merged_list.append(merged_obj)

    if array_variants:
        merged_items: dict[str, Any] = {}
        for arr in array_variants:
            items = arr.get("items")
            if isinstance(items, dict) and items:
                merged_items = merge_json_schemas(merged_items, items)
        merged_list.append({"type": "array", "items": merged_items})

    for key in sorted(other_variants.keys()):
        merged_list.append(other_variants[key])

    if len(merged_list) == 1:
        return merged_list[0]
    merged_list.sort(key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")))
    return {"anyOf": merged_list}


def _build_schema_iterative(
    root_value: Any,
    *,
    max_depth: int,
    max_array_items: int,
    max_object_keys: int,
) -> tuple[dict[str, Any], int, bool, bool]:
    """Iteratively converts parsed JSON AST into a deterministic OpenAPI/JSON schema."""
    root_slot: dict[str, Any] = {}
    depth_reached = 0
    depth_exceeded = False
    sampled_subset = False

    # Task tuples:
    # ("visit", value, depth, target_container, target_key_or_idx)
    # ("merge_items", array_schema_dict, collected_item_schemas)
    stack: list[tuple[Any, ...]] = [("visit", root_value, 0, root_slot, "root")]

    while stack:
        task = stack.pop()
        op = task[0]

        if op == "merge_items":
            _, arr_schema, item_schemas = task
            merged: dict[str, Any] = {}
            for item_schema in item_schemas:
                if not item_schema:
                    continue
                if not merged:
                    merged = item_schema
                elif merged != item_schema:
                    merged = merge_json_schemas(merged, item_schema)
            arr_schema["items"] = merged
            continue

        _, val, depth, container, target_key = task
        if depth > depth_reached:
            depth_reached = depth

        if not isinstance(val, (dict, list)):
            container[target_key] = _primitive_schema(val)
            continue

        if depth >= max_depth:
            depth_exceeded = True
            container[target_key] = {}
            continue

        if isinstance(val, dict):
            sampled_subset |= len(val) > max_object_keys
            props: dict[str, Any] = {}
            if all(type(k) is str for k in val):
                raw_items = sorted(val.items())[:max_object_keys]
            else:
                raw_items = sorted(
                    ((str(k), v) for k, v in val.items()),
                    key=lambda kv: kv[0],
                )[:max_object_keys]
            sorted_items = [
                ("<redacted_key>" if _is_sensitive_property_name(k) else k, v)
                for k, v in raw_items
            ]
            keys = list(dict.fromkeys(k for k, _ in sorted_items))
            obj_schema: dict[str, Any] = {
                "type": "object",
                "properties": props,
            }
            if keys:
                obj_schema["required"] = keys
            container[target_key] = obj_schema
            for k, child_val in reversed(sorted_items):
                stack.append(("visit", child_val, depth + 1, props, k))
            continue

        # list
        if not val:
            container[target_key] = {"type": "array", "items": {}}
            continue

        sampled_subset |= len(val) > max_array_items
        sampled = val[:max_array_items]
        item_schemas: list[dict[str, Any]] = [{} for _ in range(len(sampled))]
        arr_schema = {"type": "array", "items": {}}
        container[target_key] = arr_schema
        stack.append(("merge_items", arr_schema, item_schemas))
        for idx in range(len(sampled) - 1, -1, -1):
            stack.append(("visit", sampled[idx], depth + 1, item_schemas, idx))

    return root_slot.get("root", {}), depth_reached, depth_exceeded, sampled_subset


def infer_schema_observation(
    payload: str | bytes | None,
    *,
    media_type: str = "application/json",
    max_depth: int = DEFAULT_MAX_SCHEMA_DEPTH,
    max_bytes: int = DEFAULT_MAX_SCHEMA_BYTES,
    max_array_items: int = DEFAULT_MAX_ARRAY_ITEMS,
    max_object_keys: int = DEFAULT_MAX_OBJECT_KEYS,
    is_truncated: bool = False,
) -> SchemaInferenceResult:
    """Infers a bounded, deterministic JSON schema observation from raw payload bytes or text."""
    if payload is None:
        return SchemaInferenceResult(schema={}, status="empty")

    if isinstance(payload, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(payload)
        if not raw_bytes:
            return SchemaInferenceResult(schema={}, status="empty")
        if is_truncated:
            return SchemaInferenceResult(schema={}, status="truncated", truncated=True)
        if len(raw_bytes) > max_bytes:
            return SchemaInferenceResult(schema={}, status="size_exceeded", truncated=True)
        text = raw_bytes.decode("utf-8-sig", errors="replace")
    else:
        text = str(payload)
        if not text.strip():
            return SchemaInferenceResult(schema={}, status="empty")
        if is_truncated:
            return SchemaInferenceResult(schema={}, status="truncated", truncated=True)
        if len(text) > max_bytes or (
            len(text) * 4 > max_bytes
            and not text.isascii()
            and len(text.encode("utf-8", errors="replace")) > max_bytes
        ):
            return SchemaInferenceResult(schema={}, status="size_exceeded", truncated=True)

    if text.startswith("\ufeff"):
        text = text[1:]
    stripped = text.lstrip()
    if not stripped:
        return SchemaInferenceResult(schema={}, status="empty")

    norm_media = media_type.split(";", 1)[0].strip().lower()
    if norm_media == "application/x-www-form-urlencoded":
        parsed_form = parse_qs(stripped, keep_blank_values=True)
        form_props: dict[str, Any] = {}
        form_keys: list[str] = []
        for raw_k, vals in sorted(parsed_form.items())[: max(1, max_object_keys)]:
            safe_k = "<redacted_key>" if _is_sensitive_property_name(raw_k) else raw_k
            if safe_k not in form_props:
                form_keys.append(safe_k)
            form_props[safe_k] = (
                {"type": "array", "items": {"type": "string"}}
                if len(vals) > 1
                else {"type": "string"}
            )
        form_schema: dict[str, Any] = {"type": "object", "properties": form_props}
        if form_keys:
            form_schema["required"] = form_keys
        return SchemaInferenceResult(schema=form_schema, status="valid_json", depth_reached=1)

    try:
        parsed = json.loads(stripped, parse_constant=_reject_nonstandard_json)
    except RecursionError:
        return SchemaInferenceResult(schema={}, status="depth_exceeded", truncated=True)
    except (json.JSONDecodeError, ValueError):
        if stripped.startswith(("{", "[")):
            return SchemaInferenceResult(schema={}, status="invalid_json")
        return SchemaInferenceResult(schema={"type": "string"}, status="plain_text")

    schema, depth_reached, depth_exceeded, sampled_subset = _build_schema_iterative(
        parsed,
        max_depth=max(1, max_depth),
        max_array_items=max(1, max_array_items),
        max_object_keys=max(1, max_object_keys),
    )
    status: SchemaStatus = "depth_exceeded" if depth_exceeded else "valid_json"
    if sampled_subset and not depth_exceeded:
        status = "sampling_limit"
    return SchemaInferenceResult(
        schema=schema,
        status=status,
        truncated=depth_exceeded or sampled_subset,
        depth_reached=depth_reached,
    )


def infer_json_schema(
    payload_text: str | bytes,
    *,
    max_depth: int = DEFAULT_MAX_SCHEMA_DEPTH,
    max_bytes: int = DEFAULT_MAX_SCHEMA_BYTES,
    is_truncated: bool = False,
) -> dict[str, Any]:
    """Convenience wrapper returning the inferred schema dict (or {} on empty/truncated/invalid JSON)."""
    return infer_schema_observation(
        payload_text,
        max_depth=max_depth,
        max_bytes=max_bytes,
        is_truncated=is_truncated,
    ).schema


class SchemaAccumulator:
    """Stateful schema synthesizer ready for future Contract/Collector aggregation."""

    def __init__(
        self,
        *,
        max_depth: int = DEFAULT_MAX_SCHEMA_DEPTH,
        max_bytes: int = DEFAULT_MAX_SCHEMA_BYTES,
        max_total_properties: int = DEFAULT_MAX_ACCUMULATED_PROPERTIES,
    ) -> None:
        self._max_depth = max_depth
        self._max_bytes = max_bytes
        self._max_total_properties = max(1, max_total_properties)
        self._schema: dict[str, Any] = {}
        self._observation_count = 0
        self._ignored_count = 0

    def observe(
        self,
        payload: str | bytes | None,
        *,
        media_type: str = "application/json",
        is_truncated: bool = False,
    ) -> SchemaInferenceResult:
        result = infer_schema_observation(
            payload,
            media_type=media_type,
            max_depth=self._max_depth,
            max_bytes=self._max_bytes,
            is_truncated=is_truncated,
        )
        return self.merge_observation(result)

    def merge_observation(self, result: SchemaInferenceResult) -> SchemaInferenceResult:
        if result.schema and result.status in {"valid_json", "plain_text"}:
            merged = merge_json_schemas(self._schema, result.schema)
            if _count_schema_properties(merged) <= self._max_total_properties:
                self._schema = merged
                self._observation_count += 1
            else:
                if self._schema.get("type") == "object" and "additionalProperties" not in self._schema:
                    self._schema["additionalProperties"] = True
                self._ignored_count += 1
        else:
            self._ignored_count += 1
        return result

    @property
    def schema(self) -> dict[str, Any]:
        return _clone_schema(self._schema)

    @property
    def observation_count(self) -> int:
        return self._observation_count

    @property
    def ignored_count(self) -> int:
        return self._ignored_count
