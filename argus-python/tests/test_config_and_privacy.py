import pytest

from argus_python.config import SensorConfig
from argus_python.privacy import PrivacyPolicy, mask_sensitive_value, should_skip_body


def test_sensor_config_validates_loopback_and_limits():
    cfg = SensorConfig()
    assert cfg.collector_url == "http://127.0.0.1:4319/v1/telemetry"
    assert cfg.buffer_capacity == 16_384
    assert cfg.l1_payload_bytes == 262_144
    assert cfg.max_payload_bytes == 2_097_152
    assert cfg.flush_interval_seconds == pytest.approx(0.10)

    with pytest.raises(ValueError, match="loopback"):
        SensorConfig(collector_url="https://evil.example.com/v1/telemetry")

    with pytest.raises(ValueError, match="loopback"):
        SensorConfig(
            collector_url="http://collector.internal:4319/v1/telemetry",
            allow_remote_collector=True,
        )

    with pytest.raises(ValueError, match="power of two"):
        SensorConfig(buffer_capacity=100)

    with pytest.raises(ValueError, match="max_payload_bytes"):
        SensorConfig(max_payload_bytes=2_200_000)


def test_sensor_config_from_env_parses_values():
    cfg = SensorConfig.from_env(
        {
            "ARGUS_SERVICE_NAME": "billing-api",
            "ARGUS_BUFFER_CAPACITY": "4096",
            "ARGUS_PRIVACY_MODE": "minimal",
            "ARGUS_ENABLE_EXPORTER": "false",
        }
    )
    assert cfg.service_name == "billing-api"
    assert cfg.buffer_capacity == 4096
    assert cfg.enable_exporter is False
    assert cfg.privacy.capture_request_body is False
    assert cfg.privacy.capture_response_body is False
    assert cfg.privacy.header_mode == "allowlist"


def test_privacy_policy_redacts_sensitive_headers_and_merges_duplicates():
    policy = PrivacyPolicy()
    headers = policy.sanitize_headers(
        [
            (b"Authorization", b"Bearer super-secret-jwt-value"),
            (b"Cookie", b"session=secret123"),
            (b"X-API-Key", b"my-secret-key-999"),
            (b"X-Custom-Token", b"tok-12345"),
            (b"Accept", b"application/json"),
            (b"Accept", b"text/plain"),
            (b"X-Principal-Id", b"usr_42"),
        ]
    )
    assert headers["authorization"] == "[REDACTED]"
    assert headers["cookie"] == "[REDACTED]"
    assert headers["x-api-key"] == "[REDACTED]"
    assert headers["x-custom-token"] == "[REDACTED]"
    assert headers["accept"] == "application/json, text/plain"
    assert headers["x-principal-id"] == "usr_42"


def test_privacy_policy_minimal_mode_drops_non_allowlisted_headers():
    policy = PrivacyPolicy.minimal()
    headers = policy.sanitize_headers(
        [
            (b"X-Debug-User-Email", b"alice@example.com"),
            (b"Content-Type", b"application/json"),
            (b"X-Tool-Caller", b"Claude Tool Caller"),
        ]
    )
    assert "x-debug-user-email" not in headers
    assert headers["content-type"] == "application/json"
    assert headers["x-tool-caller"] == "Claude Tool Caller"


def test_mask_sensitive_value_never_leaks_majority_of_short_secrets():
    assert mask_sensitive_value("123456") == "***"
    masked_pan = mask_sensitive_value("ABCDE1234F", 2, 4)
    assert "BCDE123" not in masked_pan
    assert len(masked_pan.replace(".", "").replace("*", "")) <= 4
    masked_long = mask_sensitive_value("Xy9Km2Qp7Zr4Wt8Vb3Nc6Df1Gh5Jk0Mn", 4, 4)
    assert masked_long == "Xy9K...k0Mn"


def test_should_skip_body_matches_content_type_and_encoding_edge_cases():
    assert should_skip_body([]) is False
    assert (
        should_skip_body(
            [
                (b"Content-Encoding", b"identity"),
                (b"Content-Type", b"application/json; charset=utf-8"),
            ]
        )
        is False
    )
    assert should_skip_body([(bytearray(b"Content-Encoding"), bytearray(b"gzip"))]) is True
    assert should_skip_body({"content-type": "multipart/form-data; boundary=abc"}) is True
    assert should_skip_body([(b"Content-Type", b"image/png")]) is True


def test_sanitize_request_with_auth_modes_and_duplicates():
    raw = [
        (b"X-Principal-Id", b"   "),
        (b"X-Principal-Id", b"usr_first"),
        (b"X-Principal-Id", b"usr_second"),
        (b"X-Principal-Roles", b"admin, auditor"),
        (b"Authorization", b"Bearer tok-secret"),
        (b"X-Trace-Id", b"trace-1"),
    ]

    std_headers, std_principal, std_roles = PrivacyPolicy.standard().sanitize_request_with_auth(
        raw, need_principal=True, need_roles=True
    )
    assert std_principal == "usr_first"
    assert std_roles == ("admin", "auditor")
    assert std_headers["authorization"] == "[REDACTED]"
    assert std_headers["x-trace-id"] == "trace-1"
    assert "usr_first" in std_headers["x-principal-id"]

    min_headers, min_principal, min_roles = PrivacyPolicy.minimal().sanitize_request_with_auth(
        raw, need_principal=True, need_roles=True
    )
    assert min_principal == "usr_first"
    assert min_roles == ("admin", "auditor")
    assert "x-principal-id" not in min_headers
    assert "authorization" not in min_headers

    drop_headers, drop_principal, drop_roles = PrivacyPolicy(
        header_mode="drop_all"
    ).sanitize_request_with_auth(raw, need_principal=True, need_roles=True)
    assert drop_headers == {}
    assert drop_principal == ""
    assert drop_roles == ()

    no_auth_headers, no_p, no_r = PrivacyPolicy.standard().sanitize_request_with_auth(
        raw, need_principal=False, need_roles=False
    )
    assert no_p == ""
    assert no_r == ()
    assert "x-trace-id" in no_auth_headers


def test_privacy_redacts_extended_auth_jwt_bearer_session_and_hmac_headers():
    policy = PrivacyPolicy.standard()
    sanitized = policy.sanitize_headers(
        [
            (b"x-custom-auth", b"raw-auth"),
            (b"x-jwt", b"eyJaaa.bbb.ccc"),
            (b"x-bearer", b"tok-123"),
            (b"x-session", b"sess-xyz"),
            (b"x-hmac-sig", b"deadbeef"),
            (b"x-signature", b"sig-123"),
            (b"x-principal-id", b"usr_42"),
        ]
    )
    for sensitive in ("x-custom-auth", "x-jwt", "x-bearer", "x-session", "x-hmac-sig", "x-signature"):
        assert sanitized[sensitive] == "[REDACTED]"
    assert sanitized["x-principal-id"] == "usr_42"
