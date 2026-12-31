"""Shared CI/CD contract & secret leak gate logic for Argus CLI and scripts."""

from __future__ import annotations

import fnmatch
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from argus_python.config import is_loopback_url

_SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_ALLOWED_POLICY_KEYS = frozenset({"min_severity", "ignore_categories", "ignore_routes", "ignore_alerts"})
_ALLOWED_RULE_KEYS = frozenset({"endpoint", "category", "severity", "description_contains"})
_CONTRACT_DOC_KEYS = frozenset({"description", "summary", "externalDocs", "tags", "example", "examples"})


def _compact_openapi_contract(node: Any, *, in_properties: bool = False) -> Any:
    """Strips OpenAPI doc/example bloat before upload while keeping schema property names."""
    if isinstance(node, dict):
        compacted: dict[str, Any] = {}
        for k, v in node.items():
            if not in_properties and (k in _CONTRACT_DOC_KEYS or str(k).startswith("x-")):
                continue
            compacted[k] = _compact_openapi_contract(v, in_properties=(not in_properties and k == "properties"))
        return compacted
    if isinstance(node, list):
        return [_compact_openapi_contract(item, in_properties=False) for item in node]
    return node


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirects disabled for gate requests ({newurl})", headers, fp)


def _use_color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _use_color() else text


def http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
    allow_remote: bool = False,
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported collector URL scheme: {parsed.scheme!r}")
    if not allow_remote and not is_loopback_url(url):
        raise ValueError(f"collector_url must target loopback: {url!r}")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers: dict[str, str] = {"Content-Type": "application/json"} if data is not None else {}
    resolved_token = (token if token is not None else (os.environ.get("ARGUS_COLLECTOR_TOKEN") or "")).strip()
    if resolved_token:
        headers["Authorization"] = f"Bearer {resolved_token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler)
    with opener.open(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def service_query(service: str | None) -> str:
    return f"?service={urllib.parse.quote(service)}" if service else ""


def _validate_policy(policy: dict[str, Any]) -> None:
    if not isinstance(policy, dict):
        raise ValueError("Policy must be a JSON object")
    unknown_top = set(policy) - _ALLOWED_POLICY_KEYS
    if unknown_top:
        raise ValueError(f"Unsupported policy key(s): {sorted(unknown_top)}")

    min_sev = policy.get("min_severity")
    if min_sev is not None:
        if not isinstance(min_sev, str) or min_sev.upper() not in _SEVERITY_RANK:
            raise ValueError(f"Invalid min_severity {min_sev!r}; expected one of {sorted(_SEVERITY_RANK)}")

    for list_key in ("ignore_categories", "ignore_routes"):
        vals = policy.get(list_key)
        if vals is None:
            continue
        if not isinstance(vals, list) or any(not isinstance(v, str) or not v.strip() for v in vals):
            raise ValueError(f"Policy '{list_key}' must be a list of non-empty strings")

    rules = policy.get("ignore_alerts")
    if rules is not None:
        if not isinstance(rules, list):
            raise ValueError("Policy 'ignore_alerts' must be a list of rule objects")
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                raise ValueError(f"ignore_alerts[{idx}] must be a JSON object")
            unknown_rule = set(rule) - _ALLOWED_RULE_KEYS
            if unknown_rule:
                raise ValueError(f"ignore_alerts[{idx}] has unsupported key(s): {sorted(unknown_rule)}")
            has_clause = False
            for k, v in rule.items():
                if v is None:
                    continue
                if not isinstance(v, str) or not v.strip():
                    raise ValueError(f"ignore_alerts[{idx}].{k} must be a non-empty string")
                if k == "severity" and v.upper() not in _SEVERITY_RANK:
                    raise ValueError(f"ignore_alerts[{idx}].severity {v!r} is invalid")
                has_clause = True
            if not has_clause:
                raise ValueError(f"ignore_alerts[{idx}] must specify at least one matching predicate")


def load_policy(policy_path: Path | None, *, min_severity: str | None = None) -> dict[str, Any]:
    policy: dict[str, Any] = {}
    if policy_path is not None:
        raw = json.loads(policy_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Policy file must contain a JSON object")
        policy = dict(raw)
    if min_severity is not None:
        policy["min_severity"] = min_severity.upper()
    if policy:
        _validate_policy(policy)
    return policy


def _rule_matches(alert: dict[str, Any], rule: dict[str, Any]) -> bool:
    matched_any = False
    ep = str(alert.get("endpoint") or "")
    if rule.get("endpoint"):
        matched_any = True
        if not fnmatch.fnmatch(ep, str(rule["endpoint"])):
            return False
    if rule.get("category"):
        matched_any = True
        if str(alert.get("category") or "") != str(rule["category"]):
            return False
    if rule.get("severity"):
        matched_any = True
        if str(alert.get("severity") or "").upper() != str(rule["severity"]).upper():
            return False
    needle = rule.get("description_contains")
    if needle:
        matched_any = True
        if str(needle).lower() not in str(alert.get("description") or "").lower():
            return False
    return matched_any


def filter_alerts(alerts: list[dict[str, Any]], policy: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    if not policy:
        return list(alerts)
    _validate_policy(policy)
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
        ep_route = ep.split(" ", 1)[1] if " " in ep else ""
        if any(
            fnmatch.fnmatch(ep, pat) or (ep_route and fnmatch.fnmatch(ep_route, pat))
            for pat in ignore_routes
        ):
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
    fail_on_incomplete: bool = True,
    fail_on_truncated: bool = False,
    min_endpoints: int = 0,
    policy: dict[str, Any] | None = None,
) -> int:
    """Returns 0 if clean, 1 if any security or contract violation is present."""
    kpis = topology.get("kpis") or {}
    shadow_count = int(kpis.get("shadow_endpoints") or 0)
    dropped_count = int(kpis.get("dropped_events_total") or 0)
    export_failed_count = int(kpis.get("export_failed_events_total") or 0)
    incomplete_count = int(kpis.get("incomplete_inspections_total") or 0)
    endpoint_drops_count = int(kpis.get("endpoint_table_drops_total") or 0)
    endpoints = topology.get("endpoints") or []
    drift_count = sum(1 for ep in endpoints if ep.get("has_drift"))
    filtered_alerts = filter_alerts(alerts, policy)
    suppressed_count = len(alerts) - len(filtered_alerts)

    failures: list[str] = []
    warnings: list[str] = []
    if len(endpoints) == 0:
        warnings.append(
            "0 endpoints observed; verify --service name and that traffic reached the app before trusting a pass"
        )
    if min_endpoints > 0 and len(endpoints) < min_endpoints:
        failures.append(f"expected at least {min_endpoints} observed endpoint(s), got {len(endpoints)}")
    if filtered_alerts:
        failures.append(f"{len(filtered_alerts)} secret/PII leak alert(s) detected")
    if fail_on_shadow and shadow_count > 0:
        failures.append(f"{shadow_count} undocumented shadow endpoint(s) detected")
    if fail_on_incomplete:
        if dropped_count > 0:
            failures.append(f"{dropped_count} telemetry event(s) dropped in sensor ring buffer")
        if export_failed_count > 0:
            failures.append(f"{export_failed_count} telemetry event(s) failed export to Collector")
        if endpoint_drops_count > 0:
            failures.append(f"{endpoint_drops_count} event(s) dropped due to Collector endpoint table cap")
    if incomplete_count > 0:
        if fail_on_incomplete and fail_on_truncated:
            failures.append(f"{incomplete_count} payload inspection(s) were truncated or incomplete")
        else:
            warnings.append(
                f"{incomplete_count} payload inspection(s) exceeded 2 MB capture cap "
                "(scanned prefix only; pass --strict-incomplete to fail)"
            )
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
        for warning in warnings:
            print(_c("33", f"  - [WARNING] {warning}"))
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
    for warning in warnings:
        print(_c("33", f"  - [WARNING] {warning}"))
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
    strict_incomplete: bool = False,
    min_endpoints: int = 0,
    token: str | None = None,
) -> int:
    base = collector_url.rstrip("/")

    def _call_json(url: str, *, method: str = "GET", body: dict[str, Any] | None = None) -> dict[str, Any]:
        if token is not None:
            return http_json(url, method=method, body=body, token=token)
        if body is not None or method != "GET":
            return http_json(url, method=method, body=body)
        return http_json(url)

    if reset:
        _call_json(f"{base}/v1/reset", method="POST", body={})
    if contract is not None:
        contract_data = _compact_openapi_contract(json.loads(contract.read_text(encoding="utf-8")))
        _call_json(f"{base}/v1/contract", method="POST", body=contract_data)

    qs = service_query(service)
    topology = _call_json(f"{base}/v1/topology{qs}")
    alerts = _call_json(f"{base}/v1/alerts{qs}").get("alerts") or []
    policy = load_policy(policy_path, min_severity=min_severity)
    return evaluate_gate(
        topology=topology,
        alerts=alerts,
        fail_on_shadow=not allow_shadow,
        fail_on_drift=not allow_drift,
        fail_on_truncated=strict_incomplete,
        min_endpoints=min_endpoints,
        policy=policy,
    )
