"""Diagnostic profiler breaking down CPU cost across request path, export, buffer, and inspection."""

from __future__ import annotations

import asyncio
import base64
import cProfile
import gc
import io
import json
import pstats
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argus_python import (  # noqa: E402
    ArgusASGIMiddleware,
    LoopbackExporter,
    PayloadInspector,
    PrivacyPolicy,
    SchemaAccumulator,
    TelemetryBuffer,
    TelemetryEvent,
)
from argus_python.middleware import _extract_auth_context, _extract_route_template  # noqa: E402
from argus_python.privacy import extract_content_type, has_content_encoding, mask_principal_id  # noqa: E402
from argus_python.scanners.entropy import scan_high_entropy  # noqa: E402
from argus_python.scanners.pii import scan_pii  # noqa: E402
from argus_python.scanners.secrets import scan_secrets  # noqa: E402
from argus_python.schema import infer_schema_observation, merge_json_schemas  # noqa: E402
from argus_python.telemetry import truncate_payload  # noqa: E402


def _bench_us(fn, reps: int = 10_000) -> float:
    for _ in range(min(200, reps)):
        fn()
    t0 = time.perf_counter_ns()
    for _ in range(reps):
        fn()
    return round(((time.perf_counter_ns() - t0) / reps) / 1000.0, 3)


async def profile_async_paths() -> dict[str, Any]:
    raw_headers = [
        (b"host", b"127.0.0.1:8000"),
        (b"accept", b"application/json"),
        (b"content-type", b"application/json"),
        (b"authorization", b"Bearer synthetic-jwt-header-token-value"),
        (b"cookie", b"sid=synthetic-session"),
        (b"x-principal-id", b"usr_42"),
        (b"x-principal-roles", b"USER,ADMIN"),
        (b"user-agent", b"python-httpx/0.29.0"),
    ]
    resp_headers = [
        (b"content-type", b"application/json"),
        (b"content-length", b"72"),
        (b"set-cookie", b"refresh=synthetic-cookie"),
    ]
    req_body = b'{"orderId":"ord_123","quantity":2,"note":"standard synthetic payload"}'
    resp_body = b'{"orderId":"ord_123","status":"CONFIRMED","total":99.5}'

    class FakeRoute:
        path = "/api/v1/orders/{order_id}"
        path_format = "/api/v1/orders/{order_id}"

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/orders/ord_123",
        "root_path": "",
        "headers": raw_headers,
        "route": FakeRoute(),
    }

    std_privacy = PrivacyPolicy.standard()
    min_privacy = PrivacyPolicy.minimal()
    buf = TelemetryBuffer(capacity=16_384)
    sample_event = TelemetryEvent.create(
        http_method="POST",
        route_template="/api/v1/orders/{order_id}",
        path="/api/v1/orders/ord_123",
        response_status=200,
        duration_nanos=150_000,
        principal_id="usr_42",
        roles=("USER", "ADMIN"),
        request_headers={"content-type": "application/json", "authorization": "[REDACTED]"},
        response_headers={"content-type": "application/json"},
        request_payload=req_body,
        response_payload=resp_body,
    )

    request_path_us = {
        "timestamp_ns_and_ms": _bench_us(lambda: (time.perf_counter_ns(), time.time_ns() // 1_000_000)),
        "uuid4_generation": _bench_us(lambda: str(uuid.uuid4())),
        "extract_content_type": _bench_us(lambda: extract_content_type(raw_headers)),
        "has_content_encoding": _bench_us(lambda: has_content_encoding(raw_headers)),
        "sanitize_headers_standard": _bench_us(lambda: std_privacy.sanitize_headers(raw_headers)),
        "sanitize_headers_minimal": _bench_us(lambda: min_privacy.sanitize_headers(raw_headers)),
        "extract_route_template": _bench_us(lambda: _extract_route_template(scope)),
        "extract_auth_context_raw": _bench_us(lambda: _extract_auth_context(scope, raw_headers)),
        "mask_principal_id": _bench_us(lambda: mask_principal_id("usr_42")),
        "truncate_payload_small": _bench_us(lambda: truncate_payload(req_body)),
        "bytearray_copy_to_bytes": _bench_us(lambda: bytes(bytearray(req_body))),
        "telemetry_event_create": _bench_us(
            lambda: TelemetryEvent.create(
                http_method="POST",
                route_template="/api/v1/orders/{order_id}",
                path="/api/v1/orders/ord_123",
                response_status=200,
                duration_nanos=150_000,
                principal_id="usr_42",
                roles=("USER", "ADMIN"),
                request_headers={"content-type": "application/json"},
                response_headers={"content-type": "application/json"},
                request_payload=req_body,
                response_payload=resp_body,
            )
        ),
        "buffer_offer_and_drain": _bench_us(
            lambda: (buf.offer(sample_event), buf.drain_to(1)),
            reps=10_000,
        ),
    }

    # Profile full raw ASGI middleware call
    async def noop_asgi(sc, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": resp_headers})
        await send({"type": "http.response.body", "body": resp_body})

    async def recv():
        return {"type": "http.request", "body": req_body, "more_body": False}

    async def send(msg):
        return None

    std_sensor = ArgusASGIMiddleware(noop_asgi, enable_exporter=False, privacy=std_privacy)
    min_sensor = ArgusASGIMiddleware(noop_asgi, enable_exporter=False, privacy=min_privacy)

    for _ in range(200):
        await noop_asgi(scope, recv, send)
        await std_sensor(scope, recv, send)
        await min_sensor(scope, recv, send)
    std_sensor.buffer.clear()
    min_sensor.buffer.clear()

    reps = 3000
    t0 = time.perf_counter_ns()
    for _ in range(reps):
        await noop_asgi(scope, recv, send)
    bare_us = ((time.perf_counter_ns() - t0) / reps) / 1000.0

    t0 = time.perf_counter_ns()
    for _ in range(reps):
        await std_sensor(scope, recv, send)
    std_us = ((time.perf_counter_ns() - t0) / reps) / 1000.0

    t0 = time.perf_counter_ns()
    for _ in range(reps):
        await min_sensor(scope, recv, send)
    min_us = ((time.perf_counter_ns() - t0) / reps) / 1000.0

    # cProfile on 2000 standard middleware invocations
    std_sensor.buffer.clear()
    pr = cProfile.Profile()
    pr.enable()
    for _ in range(2000):
        await std_sensor(scope, recv, send)
    pr.disable()
    sio = io.StringIO()
    pstats.Stats(pr, stream=sio).sort_stats("tottime").print_stats(15)

    # Exporter & serialization micro-breakdown
    batch_100 = [sample_event] * 100
    export_us = {
        "base64_encode_pair": _bench_us(
            lambda: (
                base64.b64encode(req_body).decode("ascii"),
                base64.b64encode(resp_body).decode("ascii"),
            )
        ),
        "to_wire_dict_single": _bench_us(lambda: sample_event.to_wire_dict()),
        "json_dumps_100_events_us": _bench_us(
            lambda: json.dumps(
                {
                    "service": "bench",
                    "runtime": "python-asgi",
                    "dropped_events_total": 0,
                    "events": [e.to_wire_dict() for e in batch_100],
                },
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8"),
            reps=500,
        ),
    }

    # Measure MockTransport HTTP post overhead for 100-event batch vs 5-event batch
    for bsz in (5, 100):
        ebuf = TelemetryBuffer(capacity=16_384)
        exp = LoopbackExporter(
            ebuf,
            batch_size=bsz,
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ingested": bsz})),
        )
        for _ in range(bsz * 50):
            ebuf.offer(sample_event)
        t0 = time.perf_counter_ns()
        while ebuf.size() > 0:
            await exp.flush_once()
        dt_us = ((time.perf_counter_ns() - t0) / 50) / 1000.0
        export_us[f"flush_once_batch_{bsz}_us"] = round(dt_us, 3)
        export_us[f"flush_once_batch_{bsz}_per_event_us"] = round(dt_us / bsz, 3)
        await exp.stop()

    # Empty buffer loop wakeup overhead
    empty_buf = TelemetryBuffer(capacity=16)
    empty_exp = LoopbackExporter(empty_buf, flush_interval_seconds=0.05)
    t0 = time.perf_counter_ns()
    for _ in range(2000):
        await empty_exp.flush_once()
    export_us["empty_flush_once_us"] = round(((time.perf_counter_ns() - t0) / 2000) / 1000.0, 3)

    # GC timing check during 10k buffer fill/drain cycles
    gc_before = gc.get_count()
    t0 = time.perf_counter_ns()
    for _ in range(100):
        for _ in range(100):
            buf.offer(sample_event)
        buf.drain_to(100)
    gc_after = gc.get_count()
    gc_cycle_us = round(((time.perf_counter_ns() - t0) / 10_000) / 1000.0, 3)

    # Inspection & schema profiling
    inspector = PayloadInspector()
    small = b'{"id":1,"status":"OK"}'
    medium = ('{"user":"u_1","email":"a@b.io","items":[' + ",".join(['{"k":"v"}'] * 40) + "]}").encode("utf-8")
    max_64k = ('{"items":[' + ",".join(['{"id":1,"name":"widget"}'] * 2000) + "]}").encode("utf-8")[:65_536]
    nested_20 = '{"a":' * 20 + "1" + "}" * 20
    multi_leak = (
        '{"s1":"sk' + '_live_dummy_test_sample_token_998124","email":"u@test.io","pan":"ABCDE1234F","card":"4532-0151-1283-0366"}'
    ).encode("utf-8")
    s1 = infer_schema_observation(small).schema
    s2 = infer_schema_observation(medium).schema
    acc = SchemaAccumulator()

    inspection_us = {
        "inspect_empty": _bench_us(lambda: inspector.inspect(b""), reps=2000),
        "inspect_small_22b": _bench_us(lambda: inspector.inspect(small), reps=1000),
        "inspect_medium_600b": _bench_us(lambda: inspector.inspect(medium), reps=500),
        "inspect_64kb_truncated": _bench_us(lambda: inspector.inspect(max_64k), reps=100),
        "inspect_nested_20": _bench_us(lambda: inspector.inspect(nested_20), reps=1000),
        "inspect_multi_leak": _bench_us(lambda: inspector.inspect(multi_leak), reps=500),
        "scan_secrets_medium": _bench_us(lambda: scan_secrets(medium.decode()), reps=1000),
        "scan_pii_medium": _bench_us(lambda: scan_pii(medium.decode()), reps=1000),
        "scan_entropy_medium": _bench_us(lambda: scan_high_entropy(medium.decode()), reps=1000),
        "schema_infer_medium": _bench_us(lambda: infer_schema_observation(medium), reps=1000),
        "schema_merge": _bench_us(lambda: merge_json_schemas(s1, s2), reps=1000),
        "schema_accumulator_observe": _bench_us(lambda: acc.observe(medium), reps=1000),
    }

    return {
        "raw_asgi_call_us": {
            "bare_app_us": round(bare_us, 3),
            "standard_sensor_us": round(std_us, 3),
            "standard_added_us": round(std_us - bare_us, 3),
            "minimal_sensor_us": round(min_us, 3),
            "minimal_added_us": round(min_us - bare_us, 3),
        },
        "request_path_primitives_us": request_path_us,
        "exporter_and_gc_us": {
            **export_us,
            "buffer_10k_cycle_per_event_us": gc_cycle_us,
            "gc_counts_before_after": [list(gc_before), list(gc_after)],
        },
        "inspection_and_schema_us": inspection_us,
        "cprofile_top15_middleware": sio.getvalue(),
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(profile_async_paths()), indent=2))
