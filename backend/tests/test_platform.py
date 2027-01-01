from datetime import datetime, timedelta, timezone
from uuid import uuid4

from jose import jwt


def register(client, username):
    response = client.post(
        "/api/auth/register",
        json={"username": username, "password": "customer-password-123"},
    )
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_admin_dashboard_requires_jwt_and_inventory_uses_observed_routes(client, admin_headers):
    assert client.get("/api/dashboard/summary").status_code == 401

    preflight = client.options(
        "/api/products",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight.status_code == 200
    assert client.get("/api/products").status_code == 200
    assert client.get("/api/orders/17").status_code == 401
    assert client.get("/api/debug/health-detail").status_code == 200
    assert client.get("/api/users/unknown-user-123").status_code == 404
    assert client.put("/api/products").status_code == 405
    assert client.get("/api/internal/catalog-snapshot").status_code == 401
    assert client.get(
        "/api/internal/catalog-snapshot", headers=admin_headers
    ).status_code == 200
    assert client.get("/api/v1/products").status_code == 200
    assert client.get("/api/products?category=Home").status_code == 200
    customer_headers = register(client, "inventory-customer")
    assert client.get("/api/orders", headers=customer_headers).status_code == 200
    assert client.post(
        "/api/orders",
        headers=customer_headers,
        json={"product_id": 1, "quantity": 2},
    ).status_code == 201
    assert client.get("/api/users/me", headers=customer_headers).status_code == 200
    order_payment = client.post(
        "/api/payments",
        headers=customer_headers,
        json={"order_id": 1, "payment_method": "card_demo"},
    )
    assert order_payment.status_code == 201
    assert order_payment.json()["status"] == "authorized_demo"

    inventory = client.get("/api/dashboard/inventory", headers=admin_headers)
    assert inventory.status_code == 200
    rows = {(row["method"], row["path"]): row for row in inventory.json()}
    assert not any(method == "OPTIONS" for method, _ in rows)
    assert ("GET", "/api/products") in rows
    assert rows[("GET", "/api/products")]["documented"] is True
    assert rows[("GET", "/api/products")]["parameter_names"] == ["category"]
    assert rows[("GET", "/api/users/me")]["auth_type"] == "JWT"
    assert rows[("POST", "/api/payments")]["auth_type"] == "JWT"
    assert rows[("GET", "/api/debug/health-detail")]["documented"] is False
    assert rows[("GET", "/api/internal/catalog-snapshot")]["documented"] is False
    deprecated = rows[("GET", "/api/v1/products")]
    assert deprecated["deprecated"] is True
    assert deprecated["lifecycle"] == "deprecated"
    assert rows[("GET", "/api/orders/{order_id}")]["request_count"] == 1
    assert rows[("GET", "/api/orders")]["request_count"] == 1
    assert rows[("POST", "/api/orders")]["request_count"] == 1
    assert ("PUT", "/api/products") not in rows
    assert not any("unknown-user-123" in row["path"] for row in inventory.json())
    shadow_risk = rows[("GET", "/api/debug/health-detail")]["risk"]
    assert shadow_risk["score"] == 60
    assert shadow_risk["level"] == "High"

    schema = client.get("/openapi.json").json()
    assert "/api/debug/health-detail" not in schema["paths"]
    assert "/api/internal/catalog-snapshot" not in schema["paths"]


def test_bola_attempt_is_denied_and_investigable(client, admin_headers):
    alice_headers = register(client, "alice")
    bob_headers = register(client, "bob")
    created = client.post(
        "/api/orders",
        headers=alice_headers,
        json={"product_id": 1, "quantity": 1},
    )
    assert created.status_code == 201

    denied = client.get(f"/api/orders/{created.json()['id']}", headers=bob_headers)
    assert denied.status_code == 403

    alerts = client.get("/api/dashboard/alerts", headers=admin_headers).json()
    bola = next(alert for alert in alerts if alert["category"] == "BOLA attempt")
    assert bola["severity"] == "critical"
    detail = client.get(
        f"/api/dashboard/alerts/{bola['id']}", headers=admin_headers
    ).json()
    assert detail["evidence"]["access_granted"] is False
    assert detail["request_logs"][0]["status_code"] == 403


def test_invalid_token_and_scraping_generate_explainable_alerts(client, admin_headers):
    invalid = client.get(
        "/api/orders",
        headers={"Authorization": "Bearer definitely-not-a-token"},
    )
    assert invalid.status_code == 401
    for _ in range(32):
        assert client.get("/api/products").status_code == 200

    alerts = client.get("/api/dashboard/alerts?limit=100", headers=admin_headers).json()
    categories = {alert["category"] for alert in alerts}
    assert "Token misuse" in categories
    assert "Data scraping" in categories
    scraping = next(alert for alert in alerts if alert["category"] == "Data scraping")
    assert scraping["evidence"]["requests_per_minute"] > 30
    assert scraping["explanation"]
    spike = next(alert for alert in alerts if alert["category"] == "Traffic spike")
    assert spike["evidence"]["threshold"] >= 20
    assert "baseline" in spike["explanation"]


def test_revoked_token_reuse_is_detected(client):
    token = client.post(
        "/api/auth/login",
        json={"username": "test-admin", "password": "test-admin-password"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/auth/logout", headers=headers).status_code == 204
    assert client.get("/api/admin/ping", headers=headers).status_code == 401

    new_token = client.post(
        "/api/auth/login",
        json={"username": "test-admin", "password": "test-admin-password"},
    ).json()["access_token"]
    alerts = client.get(
        "/api/dashboard/alerts",
        headers={"Authorization": f"Bearer {new_token}"},
    ).json()
    misuse = next(alert for alert in alerts if alert["category"] == "Token misuse")
    assert misuse["evidence"]["auth_status"] == "revoked"

    expired = jwt.encode(
        {
            "sub": "1",
            "jti": str(uuid4()),
            "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
        },
        "test-only-secret-that-is-at-least-32-characters-long",
        algorithm="HS256",
    )
    assert client.get(
        "/api/admin/ping",
        headers={"Authorization": f"Bearer {expired}"},
    ).status_code == 401
    alerts = client.get(
        "/api/dashboard/alerts",
        headers={"Authorization": f"Bearer {new_token}"},
    ).json()
    assert any(
        alert["category"] == "Token misuse"
        and alert["evidence"]["auth_status"] == "expired"
        for alert in alerts
    )
