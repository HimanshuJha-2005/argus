import time

from argus_python.scanners.entropy import shannon_entropy, scan_high_entropy
from argus_python.scanners.inspector import (
    FindingCategory,
    InspectionPolicy,
    PayloadInspector,
    Severity,
)
from argus_python.scanners.pii import luhn_valid, scan_pii
from argus_python.scanners.secrets import scan_secrets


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


def test_inspector_eliminates_duplicate_entropy_and_overlapping_pii_findings():
    inspector = PayloadInspector()
    dummy_stripe = "sk" + "_live_dummy_test_sample_token_998124"
    dummy_db = "postgresql://svc_user:sup3rS3cretPass!@db.internal.local/orders"
    payload = (
        '{"stripe":"'
        + dummy_stripe
        + '","db":"'
        + dummy_db
        + '","card":"4532-0151-1283-0366"}'
    ).encode("utf-8")

    report = inspector.inspect(payload)
    descriptions = [f.description for f in report.findings]
    # Stripe key must not also be emitted as a High-Entropy Secret Token
    assert descriptions.count("Stripe API Key") == 1
    assert "High-Entropy Secret Token" not in descriptions
    # DB connection string must not emit an overlapping Email Address finding
    assert "Database Connection String with Credentials" in descriptions
    assert "Email Address" not in descriptions
    # Card number must not emit an overlapping Phone Number finding
    assert "Payment Card Number (Luhn-Verified)" in descriptions
    assert "Phone Number" not in descriptions


def test_pii_and_entropy_reduce_false_positives_on_timestamps_paths_and_identifiers():
    # Epoch seconds, epoch ms, invalid SSN area, REST URL paths, camelCase names
    clean_payload = (
        '{"timestamp_epoch_ms":1765380000123,"created_ts":1765380000,'
        '"route":"/api/v1/orders/ord_998124/items","handler":"DefaultPayloadInspector",'
        '"invalid_ssn":"000-12-3456","bad_ssn":"900-11-2222","uuid":"550e8400-e29b-41d4-a716-446655440000"}'
    ).encode("utf-8")

    report = PayloadInspector().inspect(clean_payload)
    assert report.has_leaks is False
    assert report.findings == ()


def test_pii_catches_real_formats_and_masks_pan_safely():
    payload = "call +1-415-555-2671 or ssn 123-45-6789 pan ABCDE1234F aadhaar 2345 6789 0124"
    findings = scan_pii(payload)
    descs = {f.description for f in findings}
    assert "Phone Number" in descs
    assert "US Social Security Number (SSN)" in descs
    assert "Indian PAN Identifier" in descs
    assert "Indian Aadhaar Number" in descs
    for f in findings:
        assert "123-45-6789" not in f.matched_sample
        assert "ABCDE1234F" not in f.matched_sample
        assert "6789" not in f.matched_sample or f.matched_sample.startswith("***") or "..." in f.matched_sample


def test_inspector_respects_bounds_and_policy_and_unicode():
    policy = InspectionPolicy(
        scan_pii=False,
        max_inspect_bytes=256,
        max_findings=2,
    )
    inspector = PayloadInspector(policy=policy)
    dummy_gh = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    dummy_aws = "AKIA" + "1234567890ABCDEF"
    dummy_google = "AIza" + "1234567890abcdef1234567890abcdef123"
    text = f"email a@b.com {dummy_gh} {dummy_aws} {dummy_google} " + ("🚀" * 200)
    report = inspector.inspect(text.encode("utf-8"))
    assert report.inspection_truncated is True
    assert len(report.findings) <= 2
    assert all(f.category == FindingCategory.SECRET_LEAK for f in report.findings)


def test_secrets_catches_extended_patterns():
    dummy_sts = "ASIA" + "1234567890ABCDEF"
    dummy_pat = "github_pat_" + "1234567890abcdef12345678"
    findings = scan_secrets(f"sts={dummy_sts} pat={dummy_pat}")
    assert len(findings) == 2



def test_comma_separated_counts_are_not_phone_numbers():
    report = PayloadInspector().inspect(b"[415,555,1234]")
    assert not any(f.description == "Phone Number" for f in report.findings)


def test_dedup_repeat_finding_does_not_mark_inspection_truncated():
    report = PayloadInspector().inspect(b'{"a":"ops@x.io","b":"ops@x.io"}')
    assert len(report.findings) == 1
    assert report.inspection_truncated is False

    tok = "sk_live_" + "000000000000000000000001"
    escaped = PayloadInspector().inspect(f'{{"a":"{tok}","b":"{tok}\\n"}}'.encode("utf-8"))
    assert len(escaped.findings) == 1
    assert escaped.findings[0].category == FindingCategory.SECRET_LEAK
    assert escaped.inspection_truncated is False


def test_scanners_tighten_publishable_keys_aadhaar_verhoeff_and_hex_ids():
    pub_live = "pk" + "_live_51AbCdEfGhIjKlMnOpQrStUvWx"
    pub_test = "pk" + "_test_51AbCdEfGhIjKlMnOpQrStUvWx"
    rest_live = "rk" + "_live_51AbCdEfGhIjKlMnOpQrStUvWx"
    assert scan_secrets(f"pub={pub_live} test={pub_test}") == []
    rk_hits = scan_secrets(f"rk={rest_live}")
    assert len(rk_hits) == 1

    # Invalid Verhoeff checksums (random 12-digit IDs / dates) must not trigger Aadhaar PII leaks
    assert not any(f.description == "Indian Aadhaar Number" for f in scan_pii("order=202601011234 bad=2345 6789 0123"))
    assert any(f.description == "Indian Aadhaar Number" for f in scan_pii("aadhaar=2345 6789 0124"))

    # Standard 32-char lowercase hex OTel trace_id / MD5 must not trigger High-Entropy Hex Secret,
    # while a 64-char high-entropy HMAC hex key is still detected.
    assert scan_high_entropy('{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}') == []
    hmac_hex = "9f8e7d6c5b4a39281706f5e4d3c2b1a09876543210fedcba9876543210fedcba"
    hex_hits = scan_high_entropy(f'{{"hmac_key":"{hmac_hex}"}}')
    assert len(hex_hits) == 1
    assert hex_hits[0].description == "High-Entropy Hex Secret"


def test_wave2_bfs_escapes_urldecode_modern_rules_entropy_fp_and_schema_cap():
    import base64

    # 1. BFS JSON traversal + truncated JSON \uXXXX escape fallback
    pad = ",".join(f'"p{i}"' for i in range(1200))
    bfs_json = '{"k":"\\u0073k' + '_live_bfs_escaped_00000000001","pad":[' + pad + ']}'
    bfs_report = PayloadInspector().inspect(bfs_json.encode("utf-8"))
    assert any("Stripe" in f.description for f in bfs_report.findings)

    trunc_esc = '{"k":"\\u0073k' + '_live_trunc_escaped_0000001","bad":'
    trunc_report = PayloadInspector().inspect(trunc_esc.encode("utf-8"))
    assert any("Stripe" in f.description for f in trunc_report.findings)

    # 2. URL-encoded form/payload scanning
    url_payload = b"email=alice%40example.com&tok=%73k" + b"_live_url_encoded_0000000001"
    url_report = PayloadInspector().inspect(url_payload)
    assert any(f.description == "Email Address" for f in url_report.findings)
    assert any("Stripe" in f.description for f in url_report.findings)

    # 3. Modern secret rules & IBAN / toll-free phones
    secrets_blob = " ".join(
        [
            "sk" + "-ant-api03-AbCdEf1234567890AbCdEf12",
            "sk" + "-proj-AbCdEf1234567890AbCdEf12",
            "hf_" + "AbCdEf1234567890AbCdEf1234",
            "npm_" + "AbCdEf1234567890AbCdEf123456789012",
            "pypi-" + "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTAxMjM0NTY",
            "SG." + "abcdefghijklmnop.qrstuvwxyz0123456789",
            "SK" + "0123456789abcdef0123456789abcdef",
            "AccountKey=dGhpcyBpcyBhIHNhbXBsZSBhY2NvdW50IGtleSBmb3IgdGVzdHM=",
            "Authorization: Basic dXNlcjpzZWNyZXRwYXNzd29yZA==",
            "jdbc:postgresql://localhost:5432/app?user=svc&password=sup3rSecretPass!",
        ]
    )
    sec_descs = {f.description for f in scan_secrets(secrets_blob)}
    assert len(sec_descs) >= 9
    pii_descs = {f.description for f in scan_pii("iban=DE89370400440532013000 phone=1-800-555-0199")}
    assert "IBAN" in " | ".join(pii_descs)
    assert "Phone Number" in pii_descs

    # 4. Entropy false-positive suppression: sha256 digest & plain English base64 prose
    sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    prose_b64 = base64.b64encode(b"Hello world, this is a normal non-secret payload!").decode("ascii")
    assert scan_high_entropy(f"sha256: {sha} data={prose_b64}") == []

    # 5. Capped >100 findings must NOT wipe valid inferred JSON schema
    many_emails = {f"u{i}": f"user{i}@example.com" for i in range(110)}
    import json
    cap_report = PayloadInspector().inspect(json.dumps(many_emails).encode("utf-8"))
    assert cap_report.inferred_schema.get("type") == "object"
    assert cap_report.findings_suppressed > 0


def test_version_strings_and_metadata_headers_do_not_false_positive_as_phone() -> None:
    from argus_python.collector import CollectorState

    # Dotted build/version chains must not match as Phone Number, while real phones still do.
    assert [f for f in scan_pii("WindowsPowerShell/5.1.26100.28945 2.555.123.4567 26100.28948") if f.description == "Phone Number"] == []
    assert any(f.description == "Phone Number" for f in scan_pii("Call 555-123-4567."))

    # Metadata headers must not emit LOW Phone Number alerts, but still catch secrets/high-confidence PII.
    state = CollectorState()
    clean_findings = state._inspect_headers(
        {
            "User-Agent": "Mozilla/5.0 (Windows NT; Windows NT 10.0) WindowsPowerShell/5.1.26100.28945 555-123-4567",
            "Server": "proxy/555.123.4567",
        }
    )
    assert not any(f.description == "Phone Number" for f in clean_findings)

    secret_findings = state._inspect_headers(
        {"User-Agent": "sk" + "_live_header_secret_0000000001"}
    )
    assert any("Stripe" in f.description for f in secret_findings)
