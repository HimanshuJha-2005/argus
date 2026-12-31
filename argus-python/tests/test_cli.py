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


def test_cli_reports_http_error_without_saying_unreachable(monkeypatch, capsys):
    import io
    import urllib.error
    from argus_python.cli import main

    def raise_413(url: str, *, method: str = "GET", body=None):
        raise urllib.error.HTTPError(
            url,
            413,
            "Payload Too Large",
            {},
            io.BytesIO(b'{"detail":"Payload Too Large"}'),
        )

    monkeypatch.setattr("argus_python.gate.http_json", raise_413)
    assert main(["gate"]) == 2
    err = capsys.readouterr().err
    assert "413" in err
    assert "Payload Too Large" in err
    assert "unreachable" not in err.lower()

    assert main(["status"]) == 2
    err_status = capsys.readouterr().err
    assert "413" in err_status
    assert "unreachable" not in err_status.lower()


def test_cli_run_asgi_factory_invokes_factory_function(monkeypatch):
    from argus_python.cli import main

    def make_app() -> FastAPI:
        return FastAPI()

    mod = ModuleType("_argus_dummy_factory_mod")
    mod.create_app = make_app  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "_argus_dummy_factory_mod", mod)

    captured = {}

    def fake_uvicorn_run(app_obj, *, host, port, **kw):
        captured["app"] = app_obj

    monkeypatch.setattr("argus_python.cli._is_collector_up", lambda url: True)
    monkeypatch.setattr("uvicorn.run", fake_uvicorn_run)

    code = main(["run", "--asgi", "_argus_dummy_factory_mod:create_app", "--factory", "--service", "factory-py"])
    assert code == 0
    assert isinstance(captured["app"], ArgusASGIMiddleware)
    assert isinstance(captured["app"].app, FastAPI)
    assert captured["app"].config.service_name == "factory-py"


def test_cli_gate_warns_on_truncated_payloads_unless_strict_incomplete(monkeypatch, capsys):
    from argus_python.cli import main

    trunc_topo = {
        "kpis": {
            "active_endpoints": 1,
            "shadow_endpoints": 0,
            "active_leaks": 0,
            "incomplete_inspections_total": 1,
        },
        "endpoints": [
            {"endpoint": "GET /v1/models", "has_drift": False, "is_shadow": False, "drift_reasons": []}
        ],
    }

    def fake_http_json(url: str, *, method: str = "GET", body=None):
        if "/v1/topology" in url:
            return trunc_topo
        if "/v1/alerts" in url:
            return {"alerts": []}
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr("argus_python.gate.http_json", fake_http_json)
    assert main(["gate"]) == 0
    out = capsys.readouterr().out
    assert "PASSED" in out
    assert "--strict-incomplete" in out

    assert main(["gate", "--strict-incomplete"]) == 1
    fail_out = capsys.readouterr().out
    assert "FAILED" in fail_out


def test_cli_run_java_does_not_leak_collector_token_in_argv(tmp_path: Path, monkeypatch):
    from argus_python.cli import main

    fake_app_jar = tmp_path / "app.jar"
    fake_app_jar.write_bytes(b"jar")
    fake_agent_jar = tmp_path / "argus-agent.jar"
    fake_agent_jar.write_bytes(b"agent")

    launched: list[list[str]] = []

    class FakeProc:
        returncode = 0

    def fake_run(cmd, **kw):
        launched.append(list(cmd))
        return FakeProc()

    monkeypatch.setenv("ARGUS_COLLECTOR_TOKEN", "super-secret-token-xyz")
    monkeypatch.setattr("argus_python.cli._is_collector_up", lambda url: True)
    monkeypatch.setattr("subprocess.run", fake_run)

    assert main(["run", "--jar", str(fake_app_jar), "--agent", str(fake_agent_jar)]) == 0
    assert len(launched) == 1
    assert all("super-secret-token-xyz" not in arg and "-Dargus.collector.token" not in arg for arg in launched[0])


def test_cli_run_enforces_contract_gate_after_keyboard_interrupt(tmp_path: Path, monkeypatch):
    import json
    from argus_python.cli import main

    contract_file = tmp_path / "spec.json"
    contract_file.write_text(json.dumps({"openapi": "3.1.0", "paths": {}}), encoding="utf-8")

    target = FastAPI()
    mod = ModuleType("_argus_dummy_sigint_mod")
    mod.app = target  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "_argus_dummy_sigint_mod", mod)
    monkeypatch.setattr("argus_python.cli._is_collector_up", lambda url: True)
    monkeypatch.setattr("uvicorn.run", lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt()))

    gate_calls: list[Path | None] = []

    def fake_run_gate(**kw):
        gate_calls.append(kw.get("contract"))
        return 1

    monkeypatch.setattr("argus_python.gate.run_gate", fake_run_gate)
    code = main(["run", "--asgi", "_argus_dummy_sigint_mod:app", "--contract", str(contract_file)])
    assert code == 1
    assert gate_calls == [contract_file]


def test_cli_gate_exits_two_on_invalid_policy(tmp_path: Path, monkeypatch, capsys):
    import json
    from argus_python.cli import main

    policy_file = tmp_path / "bad_policy.json"
    policy_file.write_text(json.dumps({"ignore_alerts": [{}]}), encoding="utf-8")

    monkeypatch.setattr(
        "argus_python.gate.http_json",
        lambda url, **kw: {"kpis": {}, "endpoints": []} if "/topology" in url else {"alerts": []},
    )
    code = main(["gate", "--policy", str(policy_file)])
    assert code == 2
    assert "Invalid" in capsys.readouterr().err


def test_cli_gate_min_endpoints_and_warns_on_empty_topology(monkeypatch, capsys):
    from argus_python.cli import main

    monkeypatch.setattr(
        "argus_python.gate.http_json",
        lambda url, **kw: {"kpis": {}, "endpoints": []} if "/topology" in url else {"alerts": []},
    )
    assert main(["gate"]) == 0
    assert "0 endpoints observed" in capsys.readouterr().out.lower()

    assert main(["gate", "--min-endpoints", "1"]) == 1
    assert "FAILED" in capsys.readouterr().out


def test_cli_run_generates_ephemeral_collector_token_when_spawning(monkeypatch):
    from argus_python import cli
    from argus_python.cli import main

    spawned_env: list[dict[str, str]] = []
    captured_gate_tokens: list[str | None] = []

    class FakeCollectorProc:
        _handle = None

        def poll(self):
            return None

        def terminate(self):
            pass

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    def fake_start_bg(host, port, *, collector_token=""):
        spawned_env.append({"token": collector_token})
        return FakeCollectorProc()

    target = FastAPI()
    mod = ModuleType("_argus_dummy_tok_mod")
    mod.app = target  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "_argus_dummy_tok_mod", mod)
    monkeypatch.delenv("ARGUS_COLLECTOR_TOKEN", raising=False)
    monkeypatch.setattr(cli, "_is_collector_up", lambda url: False)
    monkeypatch.setattr(cli, "_start_background_collector", fake_start_bg)

    captured_mw = {}

    def fake_uvicorn_run(app_obj, *, host, port, **kw):
        captured_mw["mw"] = app_obj

    monkeypatch.setattr("uvicorn.run", fake_uvicorn_run)
    code = main(["run", "--asgi", "_argus_dummy_tok_mod:app", "--service", "tok-svc"])
    assert code == 0
    assert len(spawned_env) == 1
    assert len(spawned_env[0]["token"]) >= 16
    assert captured_mw["mw"].config.collector_token == spawned_env[0]["token"]
