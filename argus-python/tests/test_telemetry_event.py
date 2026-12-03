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
