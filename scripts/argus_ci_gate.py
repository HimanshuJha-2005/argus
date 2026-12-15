"""Argus CI/CD Contract & Leak Gate.

Queries the local Argus Collector (127.0.0.1:4319) after integration tests run,
optionally loads a committed OpenAPI contract, and exits non-zero (1) if any
Secret/PII leaks, Shadow Endpoints, or Contract Drift are detected.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any


def evaluate_gate(
    *,
    topology: dict[str, Any],
    alerts: list[dict[str, Any]],
    fail_on_shadow: bool = True,
    fail_on_drift: bool = True,
) -> int:
    """Returns 0 if clean, 1 if any security or contract violation is present."""
    kpis = topology.get("kpis") or {}
    shadow_count = int(kpis.get("shadow_endpoints") or 0)
    endpoints = topology.get("endpoints") or []
    drift_count = sum(1 for ep in endpoints if ep.get("has_drift"))

    failures: list[str] = []
    if alerts:
        failures.append(f"{len(alerts)} secret/PII leak alert(s) detected")
    if fail_on_shadow and shadow_count > 0:
        failures.append(f"{shadow_count} undocumented shadow endpoint(s) detected")
    if fail_on_drift and drift_count > 0:
        failures.append(f"{drift_count} endpoint(s) with OpenAPI contract drift")
        for ep in endpoints:
            if ep.get("has_drift"):
                reasons = ep.get("drift_reasons") or []
                detail = "; ".join(str(r) for r in reasons[:5]) if reasons else "schema/status drift"
                failures.append(f"  {ep.get('endpoint', '<unknown>')}: {detail}")

    if failures:
        print("[ARGUS CI GATE] FAILED:")
        for reason in failures:
            print(f"  - {reason}")
        return 1

    print(
        f"[ARGUS CI GATE] PASSED: {len(endpoints)} endpoint(s) verified, "
        "0 leaks, 0 shadow endpoints, 0 contract drift."
    )
    return 0


def _http_json(url: str, *, method: str = "GET", body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Argus CI/CD Contract & Secret Leak Gate")
    parser.add_argument("--collector-url", default="http://127.0.0.1:4319", help="Local Collector base URL")
    parser.add_argument("--contract", type=Path, default=None, help="Path to committed openapi.json")
    parser.add_argument("--allow-shadow", action="store_true", help="Do not fail on shadow endpoints")
    parser.add_argument("--allow-drift", action="store_true", help="Do not fail on contract drift")
    args = parser.parse_args(argv)

    base = args.collector_url.rstrip("/")
    if args.contract is not None:
        contract_data = json.loads(args.contract.read_text(encoding="utf-8"))
        _http_json(f"{base}/v1/contract", method="POST", body=contract_data)

    topology = _http_json(f"{base}/v1/topology")
    alerts = _http_json(f"{base}/v1/alerts").get("alerts") or []

    return evaluate_gate(
        topology=topology,
        alerts=alerts,
        fail_on_shadow=not args.allow_shadow,
        fail_on_drift=not args.allow_drift,
    )


if __name__ == "__main__":
    sys.exit(main())
