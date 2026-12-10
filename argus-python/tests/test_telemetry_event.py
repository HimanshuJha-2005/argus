import base64
from argus_python.telemetry import MAX_PAYLOAD_BYTES, TelemetryEvent, truncate_payload


def test_truncate_payload_caps_at_64kb():
    oversized = b"a" * (MAX_PAYLOAD_BYTES + 500)
    capped, truncated = truncate_payload(oversized)
    assert len(capped) == MAX_PAYLOAD_BYTES
    assert truncated is True


def test_truncate_payload_preserves_small_body():
    body = b'{"order_id": "ord_123"}'
    capped, truncated = truncate_payload(body)
    assert capped == body
    assert truncated is False


def test_telemetry_event_wire_dict_has_all_14_fields():
    event = TelemetryEvent.create(
        http_method="POST",
        route_template="/api/v1/users/{user_id}",
        path="/api/v1/users/usr_42",
        response_status=201,
        duration_nanos=250_000,
        principal_id="usr_admin",
        roles=["ADMIN"],
        request_headers={"content-type": "application/json"},
        response_headers={"content-type": "application/json"},
        request_payload=b'{"name":"Alice"}',
        response_payload=b'{"ok":true}',
    )

    wire = event.to_wire_dict()
    expected_keys = {
        "event_id",
        "timestamp_epoch_ms",
        "duration_nanos",
        "http_method",
        "route_template",
        "path",
        "response_status",
        "principal_id",
        "roles",
        "request_headers",
        "response_headers",
        "request_payload",
        "response_payload",
        "payload_truncated",
    }
    assert set(wire.keys()) == expected_keys
    assert wire["http_method"] == "POST"
    assert wire["route_template"] == "/api/v1/users/{user_id}"
    assert wire["path"] == "/api/v1/users/usr_42"
    assert wire["response_status"] == 201
    assert wire["payload_truncated"] is False
    assert base64.b64decode(wire["request_payload"]) == b'{"name":"Alice"}'


def test_create_supports_payload_truncated_override_and_normalizes_fields():
    event = TelemetryEvent.create(
        http_method="post",
        route_template="",
        path="/orders/123",
        response_status=200,
        duration_nanos=-5,
        roles=[" ADMIN ", "", "USER"],
        request_payload=b"short",
        payload_truncated=True,
    )
    assert event.http_method == "POST"
    assert event.route_template == "/orders/123"
    assert event.duration_nanos == 0
    assert event.roles == ("ADMIN", "USER")
    assert event.payload_truncated is True


def test_wire_roundtrip_and_deterministic_json_with_unicode():
    body = '{"greeting":"नमस्ते 🚀","amount":42}'.encode("utf-8")
    event = TelemetryEvent.create(
        http_method="PUT",
        route_template="/api/v1/items/{id}",
        path="/api/v1/items/it_1",
        response_status=200,
        duration_nanos=123_456,
        principal_id="usr_unicode",
        roles=("EDITOR",),
        request_headers={"content-type": "application/json; charset=utf-8"},
        response_headers={"x-custom": "ok"},
        request_payload=body,
        response_payload=b"",
        timestamp_epoch_ms=1765380000123,
        event_id="11111111-1111-4111-8111-111111111111",
    )
    wire = event.to_wire_dict()
    rehydrated = TelemetryEvent.from_wire_dict(wire)
    assert rehydrated == event
    assert event.to_json() == rehydrated.to_json()


def test_truncate_payload_handles_str_and_memoryview():
    capped, truncated = truncate_payload("héllo", max_bytes=4)
    assert capped == b"h\xc3\xa9l"
    assert truncated is True
    mv_capped, mv_trunc = truncate_payload(memoryview(b"abc"))
    assert mv_capped == b"abc"
    assert mv_trunc is False
