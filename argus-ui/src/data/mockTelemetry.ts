import type { SecurityAlert, TopologyResponse } from '../types/argus'

export const MOCK_TOPOLOGY: TopologyResponse = {
  kpis: {
    active_endpoints: 3,
    shadow_endpoints: 1,
    active_leaks: 2,
    dropped_events_total: 0,
    p99_ms: 0.24,
  },
  services: [{ id: 'orders-python-service', request_count: 148 }],
  tool_callers: ['Claude Tool Caller'],
  endpoints: [
    {
      id: 'orders-python-service:GET /api/v1/orders/{order_id}',
      service: 'orders-python-service',
      runtime: 'python-asgi',
      http_method: 'GET',
      route_template: '/api/v1/orders/{order_id}',
      endpoint: 'GET /api/v1/orders/{order_id}',
      request_count: 92,
      p50_ms: 0.14,
      p99_ms: 0.22,
      status_codes: [200],
      principals: ['usr_alice', 'usr_bob'],
      roles: ['USER', 'BUYER'],
      tool_callers: ['Claude Tool Caller'],
      sample_paths: ['/api/v1/orders/ord_998124', '/api/v1/orders/ord_441209'],
      request_schema: {},
      response_schema: {
        type: 'object',
        properties: {
          orderId: { type: 'string' },
          item: { type: 'string' },
          price: { type: 'number' },
          status: { type: 'string' },
        },
      },
      leak_count: 0,
      is_shadow: false,
      has_drift: false,
    },
    {
      id: 'orders-python-service:GET /api/v1/internal/dump',
      service: 'orders-python-service',
      runtime: 'python-asgi',
      http_method: 'GET',
      route_template: '/api/v1/internal/dump',
      endpoint: 'GET /api/v1/internal/dump',
      request_count: 12,
      p50_ms: 0.18,
      p99_ms: 0.24,
      status_codes: [200],
      principals: [],
      roles: [],
      tool_callers: [],
      sample_paths: ['/api/v1/internal/dump'],
      request_schema: {},
      response_schema: {
        type: 'object',
        properties: {
          service: { type: 'string' },
          stripeKey: { type: 'string' },
          adminEmail: { type: 'string' },
        },
      },
      leak_count: 2,
      is_shadow: true,
      has_drift: false,
    },
    {
      id: 'orders-python-service:POST /api/v1/users/{user_id}',
      service: 'orders-python-service',
      runtime: 'python-asgi',
      http_method: 'POST',
      route_template: '/api/v1/users/{user_id}',
      endpoint: 'POST /api/v1/users/{user_id}',
      request_count: 44,
      p50_ms: 0.16,
      p99_ms: 0.21,
      status_codes: [201],
      principals: ['svc_provisioner'],
      roles: ['ADMIN'],
      tool_callers: ['Claude Tool Caller'],
      sample_paths: ['/api/v1/users/usr_456'],
      request_schema: {
        type: 'object',
        properties: {
          name: { type: 'string' },
          role: { type: 'string' },
        },
      },
      response_schema: {
        type: 'object',
        properties: {
          userId: { type: 'string' },
          status: { type: 'string' },
        },
      },
      leak_count: 0,
      is_shadow: false,
      has_drift: false,
    },
  ],
}

export const MOCK_ALERTS: SecurityAlert[] = [
  {
    id: 'demo-alert-1',
    timestamp_epoch_ms: Date.now() - 12_000,
    service: 'orders-python-service',
    endpoint: 'GET /api/v1/internal/dump',
    category: 'SECRET_LEAK',
    severity: 'CRITICAL',
    description: 'Stripe API Key (response)',
    matched_sample: 'sk_liv...8124',
  },
  {
    id: 'demo-alert-2',
    timestamp_epoch_ms: Date.now() - 12_000,
    service: 'orders-python-service',
    endpoint: 'GET /api/v1/internal/dump',
    category: 'PII_LEAK',
    severity: 'MEDIUM',
    description: 'Email Address (response)',
    matched_sample: 'op...l.dev',
  },
]

export const MOCK_OPENAPI: Record<string, unknown> = {
  openapi: '3.1.0',
  info: {
    title: 'Argus Living Contract (Demo)',
    version: '0.1.0',
  },
  paths: {
    '/api/v1/orders/{order_id}': {
      get: {
        summary: 'GET /api/v1/orders/{order_id}',
        responses: { '200': { description: 'Observed HTTP 200' } },
      },
    },
    '/api/v1/users/{user_id}': {
      post: {
        summary: 'POST /api/v1/users/{user_id}',
        responses: { '201': { description: 'Observed HTTP 201' } },
      },
    },
  },
}
