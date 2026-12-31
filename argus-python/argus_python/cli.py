"""Unified Argus CLI for Java (-javaagent) and Python (ASGI) runtime verification."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import secrets
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from argus_python import gate as argus_gate
from argus_python.config import SensorConfig, is_loopback_url
from argus_python.middleware import ArgusASGIMiddleware

DEFAULT_COLLECTOR_URL = "http://127.0.0.1:4319"


def _use_color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _style(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _use_color() else text


def _print_banner(subtitle: str) -> None:
    print(_style("1;36", "ARGUS") + _style("90", f" · {subtitle}"))


def _is_collector_up(collector_url: str) -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{collector_url.rstrip('/')}/health", timeout=1.5) as resp:
            return resp.status == 200
    except Exception:
        return False


def _attach_windows_kill_job(proc: subprocess.Popen[Any]) -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return

        class _BasicLimitInfo(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _IoCounters(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _ExtendedLimitInfo(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BasicLimitInfo),
                ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = _ExtendedLimitInfo()
        info.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        if ok and kernel32.AssignProcessToJobObject(job, int(proc._handle)):
            proc._argus_job_handle = job  # type: ignore[attr-defined]
        else:
            kernel32.CloseHandle(job)
    except Exception:
        pass


def _start_background_collector(
    host: str,
    port: int,
    *,
    collector_token: str = "",
) -> subprocess.Popen[bytes]:
    kwargs: dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    env = os.environ.copy()
    if collector_token:
        env["ARGUS_COLLECTOR_TOKEN"] = collector_token
    kwargs["env"] = env
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "argus_python.collector:app", "--host", host, "--port", str(port)],
        **kwargs,
    )
    _attach_windows_kill_job(proc)
    deadline = time.time() + 12.0
    url = f"http://{host}:{port}"
    while time.time() < deadline:
        if _is_collector_up(url):
            return proc
        time.sleep(0.25)
    return proc


def _terminate_process(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        job = getattr(proc, "_argus_job_handle", None)
        if job and os.name == "nt":
            try:
                import ctypes

                ctypes.windll.kernel32.CloseHandle(job)
            except Exception:
                pass


def _resolve_agent_jar(explicit_agent: Path | None) -> Path:
    if explicit_agent is not None:
        if not explicit_agent.is_file():
            raise FileNotFoundError(f"Agent JAR not found: {explicit_agent}")
        return explicit_agent
    env_jar = (os.environ.get("ARGUS_AGENT_JAR") or "").strip()
    if env_jar and Path(env_jar).is_file():
        return Path(env_jar)
    bundled_dir = Path(__file__).resolve().parent / "assets"
    if bundled_dir.is_dir():
        bundled = sorted(bundled_dir.glob("argus-agent-*.jar"))
        bundled = [c for c in bundled if "original-" not in c.name]
        if bundled:
            return bundled[0]
    repo_root = Path(__file__).resolve().parents[2]
    candidates = sorted((repo_root / "argus-agent" / "target").glob("argus-agent-*.jar"))
    candidates = [c for c in candidates if "original-" not in c.name]
    if candidates:
        return candidates[0]
    raise FileNotFoundError(
        "Could not locate argus-agent JAR. Pass --agent <path> or set ARGUS_AGENT_JAR."
    )


def _load_asgi_target(target_spec: str, *, factory: bool = False) -> Any:
    if ":" not in target_spec:
        raise ValueError(f"Expected module:attribute for --asgi, got {target_spec!r}")
    mod_name, attr_name = target_spec.split(":", 1)
    if "." not in sys.path and "" not in sys.path:
        sys.path.insert(0, "")
    module = importlib.import_module(mod_name)
    obj = module
    for part in attr_name.split("."):
        obj = getattr(obj, part)
    if factory:
        if not callable(obj):
            raise TypeError(f"Expected callable factory for --factory, got {target_spec!r}")
        return obj()
    return obj


def _report_collector_error(collector_url: str, exc: Exception) -> int:
    if isinstance(exc, urllib.error.HTTPError):
        detail = str(exc.reason or "")
        try:
            raw = exc.read().decode("utf-8", errors="replace").strip()
            if raw:
                parsed = json.loads(raw)
                detail = str(parsed.get("detail") or raw) if isinstance(parsed, dict) else raw
        except Exception:
            pass
        suffix = f": {detail}" if detail else ""
        print(
            _style("1;31", f"[ARGUS] Collector rejected request at {collector_url} (HTTP {exc.code}){suffix}"),
            file=sys.stderr,
        )
        return 2
    print(_style("1;31", f"[ARGUS] Collector unreachable at {collector_url}: {exc}"), file=sys.stderr)
    return 2


def _cmd_collector(args: argparse.Namespace) -> int:
    import uvicorn

    if not is_loopback_url(f"http://{args.host}:{args.port}"):
        print(_style("1;31", f"[ARGUS] Collector --host must stay loopback: {args.host}"), file=sys.stderr)
        return 2
    _print_banner(f"Local Collector on http://{args.host}:{args.port}")
    uvicorn.run("argus_python.collector:app", host=args.host, port=args.port)
    return 0


def _cmd_gate(args: argparse.Namespace) -> int:
    try:
        return argus_gate.run_gate(
            collector_url=args.collector_url,
            contract=args.contract,
            allow_shadow=args.allow_shadow,
            allow_drift=args.allow_drift,
            service=args.service,
            reset=args.reset,
            min_severity=args.min_severity,
            policy_path=args.policy,
            strict_incomplete=args.strict_incomplete,
            min_endpoints=args.min_endpoints,
        )
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        return _report_collector_error(args.collector_url, exc)
    except (ValueError, json.JSONDecodeError) as exc:
        print(_style("1;31", f"[ARGUS] Invalid policy or contract: {exc}"), file=sys.stderr)
        return 2


def _cmd_status(args: argparse.Namespace) -> int:
    base = args.collector_url.rstrip("/")
    qs = argus_gate.service_query(args.service)
    try:
        topo = argus_gate.http_json(f"{base}/v1/topology{qs}")
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        return _report_collector_error(base, exc)

    kpis = topo.get("kpis") or {}
    label = f"{base} · service={args.service}" if args.service else base
    _print_banner(f"Status ({label})")
    print(
        f"  Endpoints: {kpis.get('active_endpoints', 0)}   "
        f"Shadow: {kpis.get('shadow_endpoints', 0)}   "
        f"Alerts: {kpis.get('active_leaks', 0)}   "
        f"Dropped: {kpis.get('dropped_events_total', 0)}   "
        f"p50: {kpis.get('p50_ms', 0)}ms   "
        f"steady_p99: {kpis.get('steady_p99_ms', kpis.get('p99_ms', 0))}ms"
    )
    endpoints = topo.get("endpoints") or []
    if not endpoints:
        print("  (no endpoints captured yet)")
        return 0
    print()
    print(f"  {'ENDPOINT':<34} {'STATUS':<14} {'p50':>8} {'p99':>8}  FLAGS")
    print("  " + "-" * 76)
    for ep in endpoints:
        flags: list[str] = []
        if ep.get("is_shadow"):
            flags.append(_style("33", "SHADOW"))
        if ep.get("has_drift"):
            flags.append(_style("31", "DRIFT"))
        if (ep.get("leak_count") or 0) > 0:
            flags.append(_style("31", f"LEAK({ep['leak_count']})"))
        flag_str = " ".join(flags) if flags else _style("32", "OK")
        codes = ",".join(str(c) for c in (ep.get("status_codes") or []))
        print(
            f"  {str(ep.get('endpoint', '')):<34} {codes:<14} "
            f"{str(ep.get('p50_ms', 0)) + 'ms':>8} {str(ep.get('p99_ms', 0)) + 'ms':>8}  {flag_str}"
        )
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    collector_url = f"http://{args.collector_host}:{args.collector_port}"
    if not is_loopback_url(collector_url):
        print(_style("1;31", f"[ARGUS] Collector host must stay loopback: {args.collector_host}"), file=sys.stderr)
        return 2
    spawned_collector: subprocess.Popen[bytes] | None = None

    collector_token = (os.environ.get("ARGUS_COLLECTOR_TOKEN") or "").strip()
    if not _is_collector_up(collector_url):
        if not collector_token:
            collector_token = secrets.token_urlsafe(24)
        _print_banner(f"Starting local Collector on {collector_url} ...")
        spawned_collector = _start_background_collector(
            args.collector_host,
            args.collector_port,
            collector_token=collector_token,
        )
    elif args.reset:
        argus_gate.http_json(f"{collector_url}/v1/reset", method="POST", body={}, token=collector_token or None)

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *_a: sys.exit(0))

    exit_code = 0
    interrupted = False
    service_name = args.service
    try:
        if args.jar is not None:
            agent_jar = _resolve_agent_jar(args.agent)
            service_name = service_name or args.jar.stem
            _print_banner(f"Attaching Java Runtime Sensor ({agent_jar.name}) -> {args.jar.name}")
            extra = list(args.extra_args or [])
            if extra and extra[0] == "--":
                extra = extra[1:]
            cmd = [
                "java",
                f"-javaagent:{agent_jar}",
                f"-Dargus.service.name={service_name}",
                f"-Dargus.collector.url={collector_url}/v1/telemetry",
                "-jar",
                str(args.jar),
                *extra,
            ]
            try:
                child_env = os.environ.copy()
                if collector_token:
                    child_env["ARGUS_COLLECTOR_TOKEN"] = collector_token
                proc = subprocess.run(cmd, env=child_env)
                exit_code = int(proc.returncode or 0)
            except KeyboardInterrupt:
                interrupted = True
        elif args.asgi is not None:
            import uvicorn

            target_app = _load_asgi_target(args.asgi, factory=args.factory)
            service_name = service_name or args.asgi.split(":", 1)[0]
            _print_banner(f"Wrapping ASGI app '{args.asgi}' on http://{args.host}:{args.port}")
            wrapped = ArgusASGIMiddleware(
                target_app,
                config=SensorConfig(
                    service_name=service_name,
                    collector_url=f"{collector_url}/v1/telemetry",
                    collector_token=collector_token,
                ),
            )
            try:
                uvicorn.run(wrapped, host=args.host, port=args.port)
            except KeyboardInterrupt:
                interrupted = True
        else:
            print("Specify either --jar <app.jar> or --asgi <module:app>", file=sys.stderr)
            return 2

        if args.contract is not None:
            try:
                gate_code = argus_gate.run_gate(
                    collector_url=collector_url,
                    contract=args.contract,
                    allow_shadow=args.allow_shadow,
                    allow_drift=args.allow_drift,
                    service=service_name,
                    min_severity=args.min_severity,
                    policy_path=args.policy,
                    strict_incomplete=args.strict_incomplete,
                    min_endpoints=args.min_endpoints,
                    token=collector_token or None,
                )
            except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
                return _report_collector_error(collector_url, exc)
            except (ValueError, json.JSONDecodeError) as exc:
                print(_style("1;31", f"[ARGUS] Invalid policy or contract: {exc}"), file=sys.stderr)
                return 2
            if gate_code != 0:
                return gate_code
        return 0 if interrupted else exit_code
    except KeyboardInterrupt:
        return 0
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        _terminate_process(spawned_collector)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Argus — Local-first, in-process runtime API security & OpenAPI 3.1 sentinel.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_col = sub.add_parser("collector", help="Start the local Argus Collector (:4319)")
    p_col.add_argument("--host", default="127.0.0.1")
    p_col.add_argument("--port", type=int, default=4319)
    p_col.set_defaults(func=_cmd_collector)

    p_gate = sub.add_parser("gate", help="Enforce secret leak, shadow endpoint, and contract drift gate")
    p_gate.add_argument("--collector-url", default=DEFAULT_COLLECTOR_URL)
    p_gate.add_argument("--contract", type=Path, default=None)
    p_gate.add_argument("--service", default=None, help="Filter endpoints & alerts by service name")
    p_gate.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    p_gate.add_argument("--policy", type=Path, default=None, help="Path to JSON alert policy file")
    p_gate.add_argument("--reset", action="store_true", help="Reset Collector state before running gate")
    p_gate.add_argument("--allow-shadow", action="store_true")
    p_gate.add_argument("--allow-drift", action="store_true")
    p_gate.add_argument("--strict-incomplete", action="store_true", help="Fail gate if any payload exceeded the 2 MB capture cap")
    p_gate.add_argument("--min-endpoints", type=int, default=0, help="Require at least N observed endpoints to pass")
    p_gate.set_defaults(func=_cmd_gate)

    p_status = sub.add_parser("status", help="Inspect live Collector KPIs and observed endpoints")
    p_status.add_argument("--collector-url", default=DEFAULT_COLLECTOR_URL)
    p_status.add_argument("--service", default=None, help="Filter status by service name")
    p_status.set_defaults(func=_cmd_status)

    p_run = sub.add_parser("run", help="Launch a Java fat-JAR (-javaagent) or Python ASGI app with Argus")
    target = p_run.add_mutually_exclusive_group(required=True)
    target.add_argument("--jar", type=Path, help="Spring Boot / JVM fat-JAR to instrument with -javaagent")
    target.add_argument("--asgi", help="Python ASGI target (e.g. app.main:app) to wrap with ArgusASGIMiddleware")
    p_run.add_argument("--factory", action="store_true", help="Treat --asgi target as a 0-arg app factory")
    p_run.add_argument("--agent", type=Path, default=None, help="Path to argus-agent.jar")
    p_run.add_argument("--service", default=None, help="Service name label for telemetry")
    p_run.add_argument("--host", default="127.0.0.1", help="ASGI bind host")
    p_run.add_argument("--port", type=int, default=8000, help="ASGI bind port")
    p_run.add_argument("--collector-host", default="127.0.0.1")
    p_run.add_argument("--collector-port", type=int, default=4319)
    p_run.add_argument("--contract", type=Path, default=None, help="Run CI gate against contract on exit")
    p_run.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    p_run.add_argument("--policy", type=Path, default=None, help="Path to JSON alert policy file")
    p_run.add_argument("--reset", action="store_true", help="Reset running Collector state before starting")
    p_run.add_argument("--allow-shadow", action="store_true")
    p_run.add_argument("--allow-drift", action="store_true")
    p_run.add_argument("--strict-incomplete", action="store_true", help="Fail gate if any payload exceeded the 2 MB capture cap")
    p_run.add_argument("--min-endpoints", type=int, default=0, help="Require at least N observed endpoints to pass")
    p_run.add_argument("extra_args", nargs=argparse.REMAINDER)
    p_run.set_defaults(func=_cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
