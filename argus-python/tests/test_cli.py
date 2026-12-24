import sys
from pathlib import Path
from types import ModuleType

from fastapi import FastAPI

from argus_python import ArgusASGIMiddleware


def test_cli_help_lists_subcommands(capsys):
    from argus_python.cli import main

    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    out = capsys.readouterr().out
    for cmd in ("collector", "gate", "run", "status"):
        assert cmd in out


def test_cli_gate_exits_zero_when_clean_and_one_on_drift(monkeypatch, capsys):
    from argus_python.cli import main

    clean_topo = {
        "kpis": {
            "active_endpoints": 2,
            "shadow_endpoints": 0,
            "active_leaks": 0,
            "dropped_events_total": 0,
            "p50_ms": 1.2,
            "steady_p99_ms": 4.5,
        },
        "endpoints": [
            {"endpoint": "GET /api/orders/{id}", "has_drift": False, "is_shadow": False, "drift_reasons": []}
        ],
    }

    def fake_http_json(url: str, *, method: str = "GET", body=None):
        if url.endswith("/v1/topology"):
            return clean_topo
        if url.endswith("/v1/alerts"):
            return {"alerts": []}
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr("argus_python.gate.http_json", fake_http_json)
    assert main(["gate"]) == 0
    assert "PASSED" in capsys.readouterr().out

    drifted_topo = {
        "kpis": {"active_endpoints": 1, "shadow_endpoints": 1, "active_leaks": 0},
        "endpoints": [
            {
                "endpoint": "POST /api/owners",
                "has_drift": True,
                "is_shadow": False,
                "drift_reasons": ["HTTP 400: undeclared media type 'application/problem+json'"],
            }
        ],
    }

    def fake_drift_json(url: str, *, method: str = "GET", body=None):
        if url.endswith("/v1/topology"):
            return drifted_topo
        return {"alerts": [{"severity": "CRITICAL", "description": "Stripe key"}]}

    monkeypatch.setattr("argus_python.gate.http_json", fake_drift_json)
    assert main(["gate"]) == 1
    out = capsys.readouterr().out
    assert "FAILED" in out
    assert "application/problem+json" in out


def test_cli_status_renders_kpis_and_endpoints(monkeypatch, capsys):
    from argus_python.cli import main

    monkeypatch.setattr(
        "argus_python.gate.http_json",
        lambda url, **kw: {
            "kpis": {
                "active_endpoints": 2,
                "shadow_endpoints": 1,
                "active_leaks": 1,
                "dropped_events_total": 0,
                "p50_ms": 12.3,
                "steady_p99_ms": 45.6,
            },
            "endpoints": [
                {
                    "endpoint": "GET /api/owners",
                    "status_codes": [200],
                    "p50_ms": 12.3,
                    "p99_ms": 45.6,
                    "is_shadow": False,
                    "has_drift": False,
                    "leak_count": 0,
                },
                {
                    "endpoint": "GET /actuator/health",
                    "status_codes": [200],
                    "p50_ms": 3.1,
                    "p99_ms": 3.1,
                    "is_shadow": True,
                    "has_drift": False,
                    "leak_count": 0,
                },
            ],
        },
    )

    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert "GET /api/owners" in out
    assert "GET /actuator/health" in out
    assert "SHADOW" in out


def test_cli_run_java_attaches_agent_jar(tmp_path: Path, monkeypatch):
    from argus_python.cli import main

    fake_app_jar = tmp_path / "app.jar"
    fake_app_jar.write_bytes(b"jar")
    fake_agent_jar = tmp_path / "argus-agent.jar"
    fake_agent_jar.write_bytes(b"agent")

    launched: list[list[str]] = []

    class FakeProc:
        returncode = 0

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            pass

    def fake_run(cmd, **kw):
        launched.append(list(cmd))
        return FakeProc()

    monkeypatch.setattr("argus_python.cli._is_collector_up", lambda url: True)
    monkeypatch.setattr("subprocess.run", fake_run)

    code = main(["run", "--jar", str(fake_app_jar), "--agent", str(fake_agent_jar), "--", "--server.port=9090"])
    assert code == 0
    assert len(launched) == 1
    cmd = launched[0]
    assert cmd[0] == "java"
    assert f"-javaagent:{fake_agent_jar}" in cmd
    assert "-jar" in cmd
    assert str(fake_app_jar) in cmd
    assert "--server.port=9090" in cmd


def test_cli_run_asgi_wraps_target_app_with_argus_middleware(monkeypatch):
    from argus_python.cli import main

    target = FastAPI()
    mod = ModuleType("_argus_dummy_asgi_mod")
    mod.app = target  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "_argus_dummy_asgi_mod", mod)

    captured = {}

    def fake_uvicorn_run(app_obj, *, host, port, **kw):
        captured["app"] = app_obj
        captured["host"] = host
        captured["port"] = port

    monkeypatch.setattr("argus_python.cli._is_collector_up", lambda url: True)
    monkeypatch.setattr("uvicorn.run", fake_uvicorn_run)

    code = main(["run", "--asgi", "_argus_dummy_asgi_mod:app", "--service", "demo-py", "--port", "8099"])
    assert code == 0
    assert isinstance(captured["app"], ArgusASGIMiddleware)
    assert captured["app"].config.service_name == "demo-py"
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 8099


def test_cli_gate_supports_service_scope_reset_and_min_severity(monkeypatch):
    from argus_python.cli import main

    calls: list[str] = []

    def fake_http_json(url: str, *, method: str = "GET", body=None):
        calls.append(f"{method} {url}")
        if url.endswith("/v1/reset"):
            return {"status": "reset"}
        if "/v1/topology" in url:
            return {"kpis": {"shadow_endpoints": 0}, "endpoints": []}
        if "/v1/alerts" in url:
            return {
                "alerts": [
                    {
                        "endpoint": "GET /api/owners",
                        "category": "PII_LEAK",
                        "severity": "LOW",
                        "description": "Phone Number (response)",
                    }
                ]
            }
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr("argus_python.gate.http_json", fake_http_json)
    code = main(["gate", "--service", "petclinic", "--reset", "--min-severity", "HIGH"])
    assert code == 0
    assert any(c == "POST http://127.0.0.1:4319/v1/reset" for c in calls)
    assert any("service=petclinic" in c and "/v1/topology" in c for c in calls)
    assert any("service=petclinic" in c and "/v1/alerts" in c for c in calls)


def test_resolve_agent_jar_uses_bundled_asset(tmp_path: Path, monkeypatch):
    from argus_python import cli

    fake_pkg_dir = tmp_path / "site-packages" / "argus_python"
    fake_assets = fake_pkg_dir / "assets"
    fake_assets.mkdir(parents=True)
    bundled_jar = fake_assets / "argus-agent-0.1.0.jar"
    bundled_jar.write_bytes(b"jar")
    fake_cli = fake_pkg_dir / "cli.py"
    fake_cli.write_text("", encoding="utf-8")

    monkeypatch.delenv("ARGUS_AGENT_JAR", raising=False)
    monkeypatch.setattr(cli, "__file__", str(fake_cli))

    resolved = cli._resolve_agent_jar(None)
    assert resolved == bundled_jar
