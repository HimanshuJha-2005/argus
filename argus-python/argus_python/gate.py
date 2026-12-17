"""Shared CI/CD contract & secret leak gate logic for Argus CLI and scripts."""

from __future__ import annotations

import fnmatch
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _use_color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _use_color() else text


def http_json(url: str, *, method: str = "GET", body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def service_query(service: str | None) -> str:
    return f"?service={urllib.parse.quote(service)}" if service else ""


def load_policy(policy_path: Path | None, *, min_severity: str | None = None) -> dict[str, Any]:
    policy: dict[str, Any] = {}
    if policy_path is not None:
        raw = json.loads(policy_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Policy file must contain a JSON object")
        policy = dict(raw)
    if min_severity is not None:
        policy["min_severity"] = min_severity.upper()
    return policy


def _rule_matches(alert: dict[str, Any], rule: dict[str, Any]) -> bool:
    ep = str(alert.get("endpoint") or "")
    if rule.get("endpoint") and not fnmatch.fnmatch(ep, str(rule["endpoint"])):
        return False
    if rule.get("category") and str(alert.get("category") or "") != str(rule["category"]):
        return False
    if rule.get("severity") and str(alert.get("severity") or "").upper() != str(rule["severity"]).upper():
        return False
    needle = rule.get("description_contains")
    if needle and str(needle).lower() not in str(alert.get("description") or "").lower():
        return False
    return True


def filter_alerts(alerts: list[dict[str, Any]], policy: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    if not policy:
        return list(alerts)
    min_sev = str(policy.get("min_severity") or "LOW").upper()
    min_rank = _SEVERITY_RANK.get(min_sev, 0)
    ignore_categories = {str(c) for c in (policy.get("ignore_categories") or [])}
    ignore_routes = [str(r) for r in (policy.get("ignore_routes") or [])]
    ignore_rules = [r for r in (policy.get("ignore_alerts") or []) if isinstance(r, dict)]

    kept: list[dict[str, Any]] = []
    for alert in alerts:
        sev = str(alert.get("severity") or "LOW").upper()
        if _SEVERITY_RANK.get(sev, 0) < min_rank:
            continue
        if str(alert.get("category") or "") in ignore_categories:
            continue
        ep = str(alert.get("endpoint") or "")
        if any(fnmatch.fnmatch(ep, pat) for pat in ignore_routes):
            continue
        if any(_rule_matches(alert, rule) for rule in ignore_rules):
            continue
        kept.append(alert)
    return kept


def evaluate_gate(
    *,
    topology: dict[str, Any],
    alerts: list[dict[str, Any]],
    fail_on_shadow: bool = True,
    fail_on_drift: bool = True,
    policy: dict[str, Any] | None = None,
) -> int:
    """Returns 0 if clean, 1 if any security or contract violation is present."""
    kpis = topology.get("kpis") or {}
    shadow_count = int(kpis.get("shadow_endpoints") or 0)
    endpoints = topology.get("endpoints") or []
    drift_count = sum(1 for ep in endpoints if ep.get("has_drift"))
    filtered_alerts = filter_alerts(alerts, policy)
    suppressed_count = len(alerts) - len(filtered_alerts)

    failures: list[str] = []
    if filtered_alerts:
        failures.append(f"{len(filtered_alerts)} secret/PII leak alert(s) detected")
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
        print(_c("1;31", "[ARGUS CI GATE] FAILED:"))
        for reason in failures:
            print(f"  - {reason}")
        if suppressed_count > 0:
            print(f"  (suppressed {suppressed_count} alert(s) by policy)")
        return 1

    suffix = f" ({suppressed_count} alert(s) suppressed by policy)" if suppressed_count > 0 else ""
    print(
        _c(
            "1;32",
            f"[ARGUS CI GATE] PASSED: {len(endpoints)} endpoint(s) verified, "
            f"0 leaks, 0 shadow endpoints, 0 contract drift.{suffix}",
        )
    )
    return 0


def run_gate(
    *,
    collector_url: str = "http://127.0.0.1:4319",
    contract: Path | None = None,
    allow_shadow: bool = False,
    allow_drift: bool = False,
    service: str | None = None,
    reset: bool = False,
    min_severity: str | None = None,
    policy_path: Path | None = None,
) -> int:
    base = collector_url.rstrip("/")
    if reset:
        http_json(f"{base}/v1/reset", method="POST", body={})
    if contract is not None:
        contract_data = json.loads(contract.read_text(encoding="utf-8"))
        http_json(f"{base}/v1/contract", method="POST", body=contract_data)

    qs = service_query(service)
    topology = http_json(f"{base}/v1/topology{qs}")
    alerts = http_json(f"{base}/v1/alerts{qs}").get("alerts") or []
    policy = load_policy(policy_path, min_severity=min_severity)
    return evaluate_gate(
        topology=topology,
        alerts=alerts,
        fail_on_shadow=not allow_shadow,
        fail_on_drift=not allow_drift,
        policy=policy,
    )
