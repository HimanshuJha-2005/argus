from argus_python.schema import SchemaAccumulator, infer_json_schema, infer_schema_observation, merge_json_schemas


def test_infer_json_schema_handles_empty_and_mixed_arrays_and_primitives():
    payload = '{"empty":[],"nums":[1,2.5],"mixed":[1,"two",null],"objs":[{"a":1},{"a":2,"b":"x"}]}'
    schema = infer_json_schema(payload)
    assert schema["type"] == "object"
    props = schema["properties"]
    assert props["empty"] == {"type": "array", "items": {}}
    assert props["nums"] == {"type": "array", "items": {"type": "number"}}
    assert props["mixed"]["type"] == "array"
    assert len(props["mixed"]["items"]["anyOf"]) == 3
    assert props["objs"]["items"]["type"] == "object"
    assert set(props["objs"]["items"]["properties"].keys()) == {"a", "b"}
    assert props["objs"]["items"]["required"] == ["a"]


def test_infer_json_schema_handles_truncated_invalid_and_deeply_nested():
    # Truncated JSON must not poison endpoint schemas with {"type": "string"}
    assert infer_json_schema('{"blob":"xxxx', is_truncated=True) == {}
    assert infer_json_schema('{"broken": [1, 2') == {}
    assert infer_json_schema('{"nan": NaN}') == {}
    assert infer_json_schema("plain text status") == {"type": "string"}

    # Deeply nested JSON (depth > recursion limit) must not raise RecursionError
    depth = 1200
    deep = ('{"a":' * depth) + "1" + ("}" * depth)
    obs = infer_schema_observation(deep, max_depth=16)
    assert obs.status in {"valid_json", "depth_exceeded"}
    assert obs.schema["type"] == "object"


def test_merge_schemas_and_accumulator_are_order_independent_and_deterministic():
    s1 = infer_json_schema('{"id":1,"score":10,"note":null}')
    s2 = infer_json_schema('{"id":2,"score":10.5,"extra":"ok"}')

    merged_ab = merge_json_schemas(s1, s2)
    merged_ba = merge_json_schemas(s2, s1)
    assert merged_ab == merged_ba
    assert merged_ab["required"] == ["id", "score"]
    assert merged_ab["properties"]["score"] == {"type": "number"}
    assert "extra" in merged_ab["properties"]
    assert "note" in merged_ab["properties"]

    acc = SchemaAccumulator()
    acc.observe(b'{"id":1,"tag":"a"}')
    acc.observe(b'{"id":2,"opt":true}')
    acc.observe(b'{"truncated":', is_truncated=True)
    assert acc.observation_count == 2
    assert acc.ignored_count == 1
    assert acc.schema["required"] == ["id"]
    assert set(acc.schema["properties"].keys()) == {"id", "opt", "tag"}


def test_merge_fast_paths_and_utf8_byte_limit():
    s_int_obj = infer_json_schema('{"count":1,"items":[1,2],"nested":{"a":1}}')
    s_num_obj = infer_json_schema('{"count":2.5,"items":[1.5],"nested":{"b":"x"}}')
    merged_ab = merge_json_schemas(s_int_obj, s_num_obj)
    merged_ba = merge_json_schemas(s_num_obj, s_int_obj)
    assert merged_ab == merged_ba
    assert merged_ab["properties"]["count"] == {"type": "number"}
    assert merged_ab["properties"]["items"] == {"type": "array", "items": {"type": "number"}}
    assert set(merged_ab["properties"]["nested"]["properties"].keys()) == {"a", "b"}
    assert "required" not in merged_ab["properties"]["nested"]

    # Fast primitive merge
    assert merge_json_schemas({"type": "string"}, {"type": "integer"}) == {
        "anyOf": [{"type": "integer"}, {"type": "string"}]
    }
    assert merge_json_schemas({"type": "integer"}, {"type": "number"}) == {"type": "number"}

    # Mutating returned schema does not mutate inputs
    merged_ab["properties"]["extra"] = {"type": "string"}
    assert "extra" not in s_int_obj["properties"]
    assert "extra" not in s_num_obj["properties"]

    # Non-ASCII UTF-8 byte boundary (10 chars * 2 bytes = 20 UTF-8 bytes > max_bytes=16)
    non_ascii_payload = '{"k":"' + ("é" * 10) + '"}'
    obs = infer_schema_observation(non_ascii_payload, max_bytes=16)
    assert obs.status == "size_exceeded"
    assert obs.truncated is True


def test_schema_accumulator_preserves_additional_properties_flag_across_merges():
    from argus_python.schema import SchemaAccumulator

    acc = SchemaAccumulator(max_total_properties=2)
    acc.observe(b'{"a":1,"b":2}')
    acc.observe(b'{"a":1,"b":2,"c":3}')  # triggers cap -> additionalProperties=True
    assert acc.schema.get("additionalProperties") is True
    acc.observe(b'{"a":2,"b":3}')  # subsequent valid merge must preserve additionalProperties
    assert acc.schema.get("additionalProperties") is True
