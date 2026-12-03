"""Sample FastAPI microservice demonstrating the Argus Runtime Sensor."""

from fastapi import FastAPI, Header

from argus_python import ArgusASGIMiddleware

app = FastAPI(title="Argus Sample Python Service")
app.add_middleware(
    ArgusASGIMiddleware,
    service_name="orders-python-service",
    collector_url="http://127.0.0.1:4319/v1/telemetry",
)


@app.get("/api/v1/orders/{order_id}")
async def get_order(order_id: str, x_principal_id: str | None = Header(default=None)):
    return {
        "orderId": order_id,
        "item": "Enterprise Runtime License",
        "price": 499.0,
        "status": "CONFIRMED",
        "requestedBy": x_principal_id or "anonymous",
    }


@app.get("/api/v1/internal/dump")
async def internal_dump():
    # Intentionally leaky Shadow Endpoint for verification & demo
    dummy_stripe_key = "sk" + "_live_dummy_test_sample_token_998124"
    return {
        "service": "billing-vault",
        "stripeKey": dummy_stripe_key,
        "adminEmail": "ops-admin@argus-local.dev",
        "environment": "production",
    }


@app.post("/api/v1/users/{user_id}", status_code=201)
async def create_user(user_id: str, payload: dict):
    return {
        "userId": user_id,
        "status": "PROVISIONED",
        "receivedFields": list(payload.keys()),
    }
