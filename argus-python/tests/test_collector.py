import base64
from fastapi.testclient import TestClient

from argus_python.collector import CollectorState, create_collector_app
from argus_python.telemetry import TelemetryEvent


def test_collector_ingests_detects_leaks_and_synthesizes_openapi():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    dummy_stripe = "sk" + "_live_dummy_test_sample_token_998124"
    clean_event = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/orders/{order_id}",
        path="/api/v1/orders/ord_100",
        response_status=200,
        duration_nanos=220_000,
        principal_id="usr_alice",
        roles=["USER"],
        request_headers={"x-tool-caller": "Claude Tool Caller"},
        response_payload=b'{"orderId":"ord_100","status":"CONFIRMED"}',
    )
    leaky_event = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/internal/dump",
        path="/api/v1/internal/dump",
        response_status=200,
        duration_nanos=310_000,
        response_payload=('{"stripeKey":"' + dummy_stripe + '","email":"ops@startup.io"}').encode("utf-8"),
    )

    res = client.post(
        "/v1/telemetry",
        json={
            "service": "orders-python-service",
            "runtime": "python-asgi",
            "events": [clean_event.to_wire_dict(), leaky_event.to_wire_dict()],
        },
    )
    assert res.status_code == 200
    assert res.json()["ingested"] == 2

    # Upload contract missing /api/v1/internal/dump to trigger Shadow Endpoint detection
    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "paths": {
                "/api/v1/orders/{order_id}": {
                    "get": {"responses": {"200": {"description": "OK"}}}
                }
            },
        },
    )

    topo = client.get("/v1/topology").json()
    assert topo["kpis"]["active_endpoints"] == 2
    assert topo["kpis"]["shadow_endpoints"] == 1
    assert topo["kpis"]["active_leaks"] >= 2
    assert topo["tool_callers"] == ["Claude Tool Caller"]

    alerts = client.get("/v1/alerts").json()["alerts"]
    assert any(a["category"] == "SECRET_LEAK" for a in alerts)
    assert any(a["category"] == "PII_LEAK" for a in alerts)
    assert all(dummy_stripe not in a["matched_sample"] for a in alerts)

    spec = client.get("/v1/openapi.json").json()
    assert spec["openapi"] == "3.1.0"
    assert "/api/v1/orders/{order_id}" in spec["paths"]


def test_collector_merges_optional_fields_partitions_by_status_and_ignores_truncated_payloads():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    e1 = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/items/{id}",
        path="/api/v1/items/1",
        response_status=200,
        duration_nanos=100_000,
        response_payload=b'{"id": 1, "note": "alpha"}',
    )
    e2 = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/items/{id}",
        path="/api/v1/items/2",
        response_status=200,
        duration_nanos=100_000,
        response_payload=b'{"id": 2, "discount": 5.5}',
    )
    e3_err = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/items/{id}",
        path="/api/v1/items/999",
        response_status=404,
        duration_nanos=80_000,
        response_payload=b'{"error": "NOT_FOUND", "code": 404}',
    )
    e4_trunc = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/items/{id}",
        path="/api/v1/items/3",
        response_status=200,
        duration_nanos=120_000,
        response_payload=b'{"id": 3, "partial":',
        payload_truncated=True,
    )

    client.post(
        "/v1/telemetry",
        json={
            "service": "catalog-svc",
            "runtime": "python-asgi",
            "events": [e.to_wire_dict() for e in (e1, e2, e3_err, e4_trunc)],
        },
    )

    spec = client.get("/v1/openapi.json").json()
    responses = spec["paths"]["/api/v1/items/{id}"]["get"]["responses"]

    schema_200 = responses["200"]["content"]["application/json"]["schema"]
    assert set(schema_200["properties"].keys()) == {"id", "note", "discount"}
    assert schema_200["required"] == ["id"]

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    assert set(schema_404["properties"].keys()) == {"error", "code"}


def test_collector_aggregates_drops_additively_per_producer():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    client.post(
        "/v1/telemetry",
        json={
            "service": "orders-svc",
            "runtime": "python-asgi",
            "producer_id": "worker-1",
            "dropped_events_total": 3,
            "export_failed_events_total": 1,
            "events": [],
        },
    )
    client.post(
        "/v1/telemetry",
        json={
            "service": "orders-svc",
            "runtime": "python-asgi",
            "producer_id": "worker-2",
            "dropped_events_total": 5,
            "export_failed_events_total": 2,
            "events": [],
        },
    )

    topo = client.get("/v1/topology").json()
    assert topo["kpis"]["dropped_events_total"] == 8
    assert topo["kpis"]["export_failed_events_total"] == 3


def test_collector_surfaces_inspection_truncation_and_suppression_on_alerts():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    huge_prefix = "x" * 2_200_000
    dummy_stripe = "sk" + "_live_dummy_test_sample_token_998124"
    payload = (dummy_stripe + " " + huge_prefix).encode("utf-8")

    res = client.post(
        "/v1/telemetry",
        json={
            "service": "orders-svc",
            "runtime": "python-asgi",
            "events": [
                {
                    "event_id": "evt-trunc-1",
                    "timestamp_epoch_ms": 1_700_000_000_000,
                    "duration_nanos": 150_000,
                    "http_method": "GET",
                    "route_template": "/api/v1/huge",
                    "path": "/api/v1/huge",
                    "response_status": 200,
                    "response_payload": base64.b64encode(payload).decode("ascii"),
                }
            ],
        },
    )
    assert res.status_code == 200

    alerts = client.get("/v1/alerts").json()["alerts"]
    assert len(alerts) >= 1
    assert alerts[0]["inspection_truncated"] is True
    assert "findings_suppressed" in alerts[0]


def test_collector_normalizes_openapi_server_and_context_base_paths():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    ev_api = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/owners/{ownerId}",
        path="/api/owners/1",
        response_status=200,
        duration_nanos=2_000_000,
        response_payload=b'{"id": 1, "firstName": "George"}',
    )
    ev_prefixed = TelemetryEvent.create(
        http_method="GET",
        route_template="/petclinic/api/owners/{ownerId}",
        path="/petclinic/api/owners/2",
        response_status=200,
        duration_nanos=2_000_000,
        response_payload=b'{"id": 2, "firstName": "Betty"}',
    )
    ev_shadow = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/internal/unlisted",
        path="/api/internal/unlisted",
        response_status=200,
        duration_nanos=1_000_000,
        response_payload=b'{"ok": true}',
    )

    client.post(
        "/v1/telemetry",
        json={
            "service": "petclinic",
            "runtime": "java-bytebuddy",
            "events": [ev_api.to_wire_dict(), ev_prefixed.to_wire_dict(), ev_shadow.to_wire_dict()],
        },
    )
    client.post(
        "/v1/contract",
        json={
            "openapi": "3.0.3",
            "servers": [{"url": "http://localhost:9966/petclinic/api"}],
            "paths": {
                "/owners/{ownerId}": {
                    "get": {"responses": {"200": {"description": "OK"}}}
                }
            },
        },
    )

    topo = client.get("/v1/topology").json()
    by_route = {ep["route_template"]: ep for ep in topo["endpoints"]}
    assert by_route["/api/owners/{ownerId}"]["is_shadow"] is False
    assert by_route["/api/owners/{ownerId}"]["has_drift"] is False
    assert by_route["/petclinic/api/owners/{ownerId}"]["is_shadow"] is False
    assert by_route["/api/internal/unlisted"]["is_shadow"] is True


def test_collector_detects_field_level_and_media_type_schema_drift():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    client.post(
        "/v1/contract",
        json={
            "openapi": "3.0.3",
            "components": {
                "schemas": {
                    "Owner": {
                        "type": "object",
                        "required": ["id", "firstName"],
                        "properties": {
                            "id": {"type": "integer"},
                            "firstName": {"type": "string"},
                        },
                    },
                    "SimpleError": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}},
                    },
                }
            },
            "paths": {
                "/api/owners": {
                    "post": {
                        "responses": {
                            "201": {
                                "description": "Created",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/Owner"}
                                    }
                                },
                            },
                            "400": {
                                "description": "Bad Request",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/SimpleError"}
                                    }
                                },
                            },
                        }
                    }
                }
            },
        },
    )

    # Undocumented field ("debugToken"), type mismatch ("id" is string), and undeclared problem+json on 400
    ev_201 = TelemetryEvent.create(
        http_method="POST",
        route_template="/api/owners",
        path="/api/owners",
        response_status=201,
        duration_nanos=2_000_000,
        response_headers={"content-type": "application/json"},
        response_payload=b'{"id": "usr_1", "firstName": "Alice", "debugToken": "internal_only"}',
    )
    ev_400 = TelemetryEvent.create(
        http_method="POST",
        route_template="/api/owners",
        path="/api/owners",
        response_status=400,
        duration_nanos=2_000_000,
        response_headers={"content-type": "application/problem+json"},
        response_payload=b'{"title": "Bad Request", "schemaValidationErrors": []}',
    )

    client.post(
        "/v1/telemetry",
        json={
            "service": "petclinic",
            "runtime": "java-bytebuddy",
            "events": [ev_201.to_wire_dict(), ev_400.to_wire_dict()],
        },
    )

    topo = client.get("/v1/topology").json()
    ep = topo["endpoints"][0]
    assert ep["is_shadow"] is False
    assert ep["has_drift"] is True
    reasons = " | ".join(ep.get("drift_reasons") or [])
    assert "debugToken" in reasons
    assert "application/problem+json" in reasons


def test_collector_separates_cold_start_spike_from_steady_state_p99():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    events = [
        TelemetryEvent.create(
            http_method="GET",
            route_template="/api/owners",
            path="/api/owners",
            response_status=200,
            duration_nanos=4_800_000_000,  # 4.8s cold start first hit
            response_payload=b"[]",
        )
    ]
    for _ in range(10):
        events.append(
            TelemetryEvent.create(
                http_method="GET",
                route_template="/api/owners",
                path="/api/owners",
                response_status=200,
                duration_nanos=2_000_000,  # 2ms steady state
                response_payload=b"[]",
            )
        )

    client.post(
        "/v1/telemetry",
        json={
            "service": "petclinic",
            "runtime": "java-bytebuddy",
            "events": [e.to_wire_dict() for e in events],
        },
    )

    kpis = client.get("/v1/topology").json()["kpis"]
    assert kpis["p50_ms"] == 2.0
    assert kpis["steady_p99_ms"] == 2.0
    assert kpis["p99_ms"] == 4800.0


def test_collector_scopes_topology_and_alerts_by_service():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    ev_java = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/owners",
        path="/api/owners",
        response_status=200,
        duration_nanos=1_000_000,
        response_payload=b'{"email":"owner@petclinic.org"}',
    )
    ev_py = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/articles",
        path="/api/articles",
        response_status=200,
        duration_nanos=2_000_000,
        response_payload=b'{"email":"alice@conduit.dev"}',
    )
    client.post("/v1/telemetry", json={"service": "petclinic", "runtime": "java", "events": [ev_java.to_wire_dict()]})
    client.post("/v1/telemetry", json={"service": "conduit", "runtime": "python", "events": [ev_py.to_wire_dict()]})

    py_topo = client.get("/v1/topology", params={"service": "conduit"}).json()
    assert py_topo["kpis"]["active_endpoints"] == 1
    assert py_topo["kpis"]["active_leaks"] == 1
    assert [e["route_template"] for e in py_topo["endpoints"]] == ["/api/articles"]

    py_alerts = client.get("/v1/alerts", params={"service": "conduit"}).json()["alerts"]
    assert len(py_alerts) == 1
    assert py_alerts[0]["service"] == "conduit"


def test_collector_detects_request_body_schema_drift():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "paths": {
                "/api/items": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name"],
                                        "properties": {"name": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "Created"}},
                    }
                }
            },
        },
    )

    ev = TelemetryEvent.create(
        http_method="POST",
        route_template="/api/items",
        path="/api/items",
        response_status=201,
        duration_nanos=1_000_000,
        request_headers={"content-type": "application/json"},
        request_payload=b'{"unexpectedField": 42}',
    )
    client.post("/v1/telemetry", json={"service": "catalog", "runtime": "python", "events": [ev.to_wire_dict()]})

    ep = client.get("/v1/topology").json()["endpoints"][0]
    assert ep["has_drift"] is True
    reasons = " | ".join(ep.get("drift_reasons") or [])
    assert "requestBody" in reasons
    assert "unexpectedField" in reasons


def test_collector_openapi_anyof_ref_oneof_allof_nullable_and_status_ranges():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "components": {
                "schemas": {
                    "Addr": {
                        "type": "object",
                        "required": ["city"],
                        "properties": {"city": {"type": "string"}},
                    }
                },
                "responses": {
                    "OkAddr": {
                        "description": "OK",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "addr": {"anyOf": [{"$ref": "#/components/schemas/Addr"}, {"type": "null"}]},
                                        "optRef": {"$ref": "#/components/schemas/Addr", "nullable": True},
                                        "code": {"oneOf": [{"type": "string"}, {"type": "integer"}]},
                                        "base": {
                                            "allOf": [
                                                {
                                                    "type": "object",
                                                    "required": ["x"],
                                                    "properties": {"x": {"type": "integer"}},
                                                }
                                            ]
                                        },
                                    },
                                }
                            }
                        },
                    }
                },
            },
            "paths": {
                "/api/v1/orders/{id}": {
                    "get": {
                        "responses": {
                            "2XX": {"$ref": "#/components/responses/OkAddr"},
                        }
                    }
                }
            },
        },
    )

    # Valid Optional[$ref] (object + null), nullable $ref sibling, oneOf str, valid allOf, 2XX status, param rename
    ev_valid = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/orders/{orderId}",
        path="/api/v1/orders/ord_1",
        response_status=200,
        duration_nanos=1_000_000,
        response_headers={"content-type": "application/json"},
        response_payload=b'{"addr":{"city":"NY"},"optRef":null,"code":"ok","base":{"x":7}}',
    )
    client.post("/v1/telemetry", json={"service": "orders", "runtime": "python", "events": [ev_valid.to_wire_dict()]})
    ep_clean = client.get("/v1/topology?service=orders").json()["endpoints"][0]
    assert ep_clean["is_shadow"] is False
    assert ep_clean["has_drift"] is False, ep_clean["drift_reasons"]

    # Invalid oneOf boolean and invalid allOf string must flag drift
    ev_bad = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/orders/{orderId}",
        path="/api/v1/orders/ord_2",
        response_status=201,
        duration_nanos=1_000_000,
        response_headers={"content-type": "application/json"},
        response_payload=b'{"addr":{"city":"NY"},"optRef":null,"code":true,"base":{"x":"wrong"}}',
    )
    client.post("/v1/telemetry", json={"service": "orders", "runtime": "python", "events": [ev_bad.to_wire_dict()]})
    ep_bad = client.get("/v1/topology?service=orders").json()["endpoints"][0]
    assert ep_bad["has_drift"] is True
    reasons = " | ".join(ep_bad["drift_reasons"])
    assert "code" in reasons
    assert "base.x" in reasons


def test_collector_scans_headers_and_isolates_alerts_and_drops_by_service():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    # Header leak with empty body must trigger alert
    hdr_ev = TelemetryEvent.create(
        http_method="GET",
        route_template="/svc-b/ping",
        path="/svc-b/ping",
        response_status=200,
        duration_nanos=100_000,
        response_headers={"x-debug-leak": "sk_live_" + "000000000000000000000001"},
    )
    client.post("/v1/telemetry", json={"service": "svc-b", "runtime": "python", "events": [hdr_ev.to_wire_dict()]})

    # Flood svc-a with 205 alerts + dropped events
    crit_a = TelemetryEvent.create(
        http_method="GET",
        route_template="/svc-a/leak",
        path="/svc-a/leak",
        response_status=200,
        duration_nanos=100_000,
        response_payload=("sk_live_" + "000000000000000000000002").encode("utf-8"),
    )
    client.post(
        "/v1/telemetry",
        json={
            "service": "svc-a",
            "runtime": "python",
            "producer_id": "prod-a",
            "dropped_events_total": 12,
            "events": [crit_a.to_wire_dict()] * 205,
        },
    )

    topo_b = client.get("/v1/topology?service=svc-b").json()
    assert topo_b["kpis"]["dropped_events_total"] == 0
    alerts_b = client.get("/v1/alerts?service=svc-b").json()["alerts"]
    assert len(alerts_b) == 1
    assert alerts_b[0]["severity"] == "CRITICAL"


def test_collector_recursive_ref_multi_hop_and_cross_site_get_and_global_alert_cap():
    from argus_python.collector import MAX_TOTAL_ALERTS

    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    # 1. Cross-site GET to /v1/alerts must be blocked
    cross_get = client.get("/v1/alerts", headers={"Sec-Fetch-Site": "cross-site"})
    assert cross_get.status_code == 403

    # 2. Recursive schema Node -> next -> Node must validate beyond hop 1
    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "components": {
                "schemas": {
                    "Node": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": {"type": "integer"},
                            "next": {"$ref": "#/components/schemas/Node"},
                        },
                    }
                }
            },
            "paths": {
                "/tree": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "OK",
                                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Node"}}},
                            }
                        }
                    }
                }
            },
        },
    )
    bad_tree = TelemetryEvent.create(
        http_method="GET",
        route_template="/tree",
        path="/tree",
        response_status=200,
        duration_nanos=100_000,
        response_headers={"content-type": "application/json"},
        response_payload=b'{"id":1,"next":{"id":2,"next":{"id":"WRONG"}}}',
    )
    client.post("/v1/telemetry", json={"service": "tree-svc", "runtime": "python", "events": [bad_tree.to_wire_dict()]})
    tree_ep = client.get("/v1/topology?service=tree-svc").json()["endpoints"][0]
    assert tree_ep["has_drift"] is True
    assert "next.next.id" in " | ".join(tree_ep["drift_reasons"])

    # 3. Global alert cap across many services prevents unbounded memory growth
    for svc_idx in range(25):
        ev = TelemetryEvent.create(
            http_method="GET",
            route_template="/leak",
            path="/leak",
            response_status=200,
            duration_nanos=10_000,
            response_payload=("sk_live_" + "000000000000000000000003").encode("utf-8"),
        )
        client.post(
            "/v1/telemetry",
            json={"service": f"noisy-{svc_idx}", "runtime": "python", "events": [ev.to_wire_dict()] * 150},
        )
    assert len(state.list_alerts()) <= MAX_TOTAL_ALERTS


def test_collector_scans_query_params_and_handles_client_disconnect():
    import asyncio
    from starlette.requests import ClientDisconnect

    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    ev_q = TelemetryEvent.create(
        http_method="GET",
        route_template="/search",
        path="/search?api_key=sk_live_" + "000000000000000000000004",
        response_status=200,
        duration_nanos=10_000,
    )
    client.post("/v1/telemetry", json={"service": "q-svc", "runtime": "python", "events": [ev_q.to_wire_dict()]})
    alerts_q = client.get("/v1/alerts?service=q-svc").json()["alerts"]
    assert any("Stripe API Key" in a["description"] for a in alerts_q)

    async def disconnected_send(msg):
        return None

    async def disconnected_recv():
        raise ClientDisconnect()

    async def call_guard_disconnect():
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/v1/telemetry",
            "raw_path": b"/v1/telemetry",
            "query_string": b"",
            "headers": [(b"host", b"127.0.0.1:4319"), (b"content-type", b"application/json")],
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 4319),
        }
        messages = []

        async def send(msg):
            messages.append(msg)

        await app(scope, disconnected_recv, send)
        return messages

    msgs = asyncio.run(call_guard_disconnect())
    assert msgs and msgs[0]["status"] == 499


def test_collector_wave2_openapi31_constraints_form_schema_nan_and_multi_service_spec():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    # 1. NaN JSON rejected cleanly with 422 (never dropped silently with 200)
    nan_res = client.post(
        "/v1/telemetry",
        content='{"service":"s","events":[{"http_method":"GET","route_template":"/x","duration_nanos":NaN}]}',
        headers={"Content-Type": "application/json"},
    )
    assert nan_res.status_code == 422

    # 2. OpenAPI 3.1 enum, const, prefixItems, patternProperties, required parameters, and form-urlencoded requestBody
    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "paths": {
                "/submit": {
                    "post": {
                        "parameters": [
                            {"name": "x-api-version", "in": "header", "required": True, "schema": {"type": "string"}},
                        ],
                        "requestBody": {
                            "content": {
                                "application/x-www-form-urlencoded": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["grant_type"],
                                        "properties": {"grant_type": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "OK",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "mode": {"enum": ["fast", "safe"]},
                                                "ver": {"const": 2},
                                                "pair": {"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}]},
                                                "metrics": {"type": "object", "patternProperties": {"^x_": {"type": "integer"}}},
                                            },
                                        }
                                    }
                                },
                            }
                        },
                    }
                }
            },
        },
    )

    # Clean form-urlencoded request + valid enum/const/prefixItems/patternProperties + required header -> NO drift
    ev_clean = TelemetryEvent.create(
        http_method="POST",
        route_template="/submit",
        path="/submit",
        response_status=200,
        duration_nanos=10_000,
        request_headers={"content-type": "application/x-www-form-urlencoded", "x-api-version": "2026-01"},
        response_headers={"content-type": "application/json"},
        request_payload=b"grant_type=client_credentials",
        response_payload=b'{"mode":"fast","ver":2,"pair":["ok",7],"metrics":{"x_hits":3}}',
    )
    client.post("/v1/telemetry", json={"service": "form-svc", "runtime": "python", "events": [ev_clean.to_wire_dict()]})
    ep_ok = client.get("/v1/topology?service=form-svc").json()["endpoints"][0]
    assert ep_ok["has_drift"] is False, ep_ok["drift_reasons"]

    # Violate missing required header + bad prefixItems/patternProperties/type
    ev_bad = TelemetryEvent.create(
        http_method="POST",
        route_template="/submit",
        path="/submit",
        response_status=200,
        duration_nanos=10_000,
        request_headers={"content-type": "application/x-www-form-urlencoded"},
        response_headers={"content-type": "application/json"},
        request_payload=b"grant_type=client_credentials",
        response_payload=b'{"mode":123,"ver":"wrong","pair":[99,"oops"],"metrics":{"x_hits":"bad"}}',
    )
    client.post("/v1/telemetry", json={"service": "form-bad", "runtime": "python", "events": [ev_bad.to_wire_dict()]})
    ep_bad = client.get("/v1/topology?service=form-bad").json()["endpoints"][0]
    assert ep_bad["has_drift"] is True
    reasons = " | ".join(ep_bad["drift_reasons"])
    assert "x-api-version" in reasons
    assert "metrics.x_hits" in reasons

    # 3. build_openapi() without ?service= preserves statuses across colliding services on same path
    client.post(
        "/v1/telemetry",
        json={
            "service": "svc-a",
            "events": [TelemetryEvent.create(http_method="GET", route_template="/ping", path="/ping", response_status=200, duration_nanos=1).to_wire_dict()],
        },
    )
    client.post(
        "/v1/telemetry",
        json={
            "service": "svc-b",
            "events": [TelemetryEvent.create(http_method="GET", route_template="/ping", path="/ping", response_status=201, duration_nanos=1).to_wire_dict()],
        },
    )
    merged_spec = client.get("/v1/openapi.json").json()
    assert "200" in merged_spec["paths"]["/ping"]["get"]["responses"]
    assert "201" in merged_spec["paths"]["/ping"]["get"]["responses"]
