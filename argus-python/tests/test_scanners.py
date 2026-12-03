import time

from argus_python.scanners.entropy import shannon_entropy, scan_high_entropy
from argus_python.scanners.inspector import FindingCategory, PayloadInspector, Severity
from argus_python.scanners.pii import luhn_valid


def test_shannon_entropy_distinguishes_random_tokens_from_prose():
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaa") == 0.0
    assert shannon_entropy("q9X!mK7#vP2zR8nL4wT6bJ1cY5dF3hN0") > 4.5


def test_entropy_scanner_ignores_uuids_and_catches_unknown_secret():
    clean = '{"request_id": "550e8400-e29b-41d4-a716-446655440000", "status": "CONFIRMED"}'
    assert scan_high_entropy(clean) == []

    leaky = '{"api_secret": "Xy9Km2Qp7Zr4Wt8Vb3Nc6Df1Gh5Jk0Mn"}'
    findings = scan_high_entropy(leaky)
    assert len(findings) == 1
    assert findings[0].category == FindingCategory.SECRET_LEAK
    assert "Xy9K" in findings[0].matched_sample
    assert "Xy9Km2Qp7Zr4Wt8Vb3Nc6Df1Gh5Jk0Mn" not in findings[0].matched_sample


def test_luhn_validation_for_credit_cards():
    assert luhn_valid("4532015112830366") is True
    assert luhn_valid("4532015112830367") is False


def test_inspector_detects_secrets_and_pii_with_masking():
    inspector = PayloadInspector()
    dummy_stripe = "sk" + "_live_dummy_test_sample_token_998124"
    dummy_gh = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    dummy_pan = "ABCDE1234F"
    payload = (
        '{"stripe":"' + dummy_stripe + '",'
        '"gh":"' + dummy_gh + '",'
        '"email":"alice@startup.io",'
        '"pan":"' + dummy_pan + '",'
        '"card":"4532-0151-1283-0366"}'
    ).encode("utf-8")

    report = inspector.inspect(payload)
    assert report.has_leaks is True
    categories = {f.category for f in report.findings}
    assert FindingCategory.SECRET_LEAK in categories
    assert FindingCategory.PII_LEAK in categories
    for f in report.findings:
        assert dummy_stripe not in f.matched_sample
        assert dummy_gh not in f.matched_sample
        assert "4532015112830366" not in f.matched_sample


def test_inspector_infers_json_schema_and_runs_under_1ms():
    inspector = PayloadInspector()
    payload = b'{"userId":"usr_42","age":28,"active":true,"tags":["a","b"],"meta":{"tier":1.5}}'
    # Warm-up
    report = inspector.inspect(payload)
    assert report.has_leaks is False
    assert report.inferred_schema["type"] == "object"
    assert report.inferred_schema["properties"]["age"]["type"] == "integer"
    assert report.inferred_schema["properties"]["active"]["type"] == "boolean"
    assert report.inferred_schema["properties"]["tags"]["type"] == "array"

    start = time.perf_counter_ns()
    for _ in range(100):
        inspector.inspect(payload)
    avg_ms = ((time.perf_counter_ns() - start) / 100) / 1_000_000
    assert avg_ms < 1.0
