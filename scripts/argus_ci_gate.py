"""Argus CI/CD Contract & Leak Gate.

Queries the local Argus Collector (127.0.0.1:4319) after integration tests run,
optionally loads a committed OpenAPI contract, and exits non-zero (1) if any
Secret/PII leaks, Shadow Endpoints, or Contract Drift are detected.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_ARGUS_PYTHON_DIR = Path(__file__).resolve().parents[1] / "argus-python"
if str(_ARGUS_PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(_ARGUS_PYTHON_DIR))

from argus_python.gate import evaluate_gate, filter_alerts, http_json, run_gate  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Argus CI/CD Contract & Secret Leak Gate")
    parser.add_argument("--collector-url", default="http://127.0.0.1:4319", help="Local Collector base URL")
    parser.add_argument("--contract", type=Path, default=None, help="Path to committed openapi.json")
    parser.add_argument("--service", default=None, help="Filter topology and alerts by service name")
    parser.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--policy", type=Path, default=None, help="Path to JSON suppression policy file")
    parser.add_argument("--reset", action="store_true", help="Reset Collector state before running gate")
    parser.add_argument("--allow-shadow", action="store_true", help="Do not fail on shadow endpoints")
    parser.add_argument("--allow-drift", action="store_true", help="Do not fail on contract drift")
    parser.add_argument("--strict-incomplete", action="store_true", help="Fail gate if any payload exceeded the 64 KB inspection cap")
    args = parser.parse_args(argv)

    return run_gate(
        collector_url=args.collector_url,
        contract=args.contract,
        allow_shadow=args.allow_shadow,
        allow_drift=args.allow_drift,
        service=args.service,
        reset=args.reset,
        min_severity=args.min_severity,
        policy_path=args.policy,
        strict_incomplete=args.strict_incomplete,
    )


__all__ = ["evaluate_gate", "filter_alerts", "http_json", "main", "run_gate"]


if __name__ == "__main__":
    sys.exit(main())
