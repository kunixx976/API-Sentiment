import argparse
import ipaddress
import json
import os
from collections import defaultdict
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from dotenv import load_dotenv

load_dotenv()


def local_base_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise argparse.ArgumentTypeError("Provide an absolute HTTP(S) URL.")
    try:
        is_loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        is_loopback = parsed.hostname.lower() == "localhost"
    if not is_loopback:
        raise argparse.ArgumentTypeError(
            "For safety, the simulator can target loopback hosts only."
        )
    return value.rstrip("/")


def run_request(client, method, path, *, scenario, label, **kwargs):
    response = client.request(method, path, **kwargs)
    request_id = response.headers.get("x-request-id")
    return {
        "scenario": scenario,
        "label": label,
        "request_id": request_id,
        "status": response.status_code,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Generate labelled demo traffic against a local API Sentinel instance."
    )
    parser.add_argument(
        "--base-url", type=local_base_url, default="http://localhost:8000",
        help="Loopback API Sentinel URL only (default: http://localhost:8000)",
    )
    args = parser.parse_args()
    base = args.base_url
    events = []

    with httpx.Client(base_url=base, timeout=10) as client:
        admin_response = client.post(
            "/api/auth/login",
            json={
                "username": os.environ.get("ADMIN_USERNAME", "admin"),
                "password": os.environ.get("ADMIN_PASSWORD", ""),
            },
        )
        if admin_response.status_code != 200:
            raise SystemExit(
                "Admin login failed. Configure ADMIN_USERNAME and ADMIN_PASSWORD for this shell."
            )
        admin_token = admin_response.json()["access_token"]
        admin_headers = {"Authorization": f"Bearer {admin_token}"}

        for _ in range(5):
            events.append(run_request(
                client, "GET", "/api/products", scenario="normal_browse",
                label="normal",
            ))
        events.append(run_request(
            client, "GET", "/api/products?category=Home",
            scenario="normal_browse", label="normal",
        ))
        events.append(run_request(
            client, "GET", "/api/v1/products",
            scenario="deprecated_route", label="normal",
        ))

        suffix = uuid4().hex[:8]
        first_username = f"sim-a-{suffix}"
        second_username = f"sim-b-{suffix}"
        first = client.post(
            "/api/auth/register",
            json={"username": first_username, "password": "safe-demo-password-1"},
        )
        second = client.post(
            "/api/auth/register",
            json={"username": second_username, "password": "safe-demo-password-2"},
        )
        if first.status_code != 201 or second.status_code != 201:
            raise SystemExit("Could not create local demo users.")
        first_headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
        second_headers = {"Authorization": f"Bearer {second.json()['access_token']}"}
        events.append(run_request(
            client, "GET", "/api/users/me", scenario="normal_profile",
            label="normal", headers=first_headers,
        ))

        created_order = client.post(
            "/api/orders", headers=first_headers,
            json={"product_id": 1, "quantity": 1},
        )
        if created_order.status_code != 201:
            raise SystemExit("Could not create a local demo order.")
        payment = client.post(
            "/api/payments",
            headers=first_headers,
            json={"order_id": created_order.json()["id"], "payment_method": "card_demo"},
        )
        if payment.status_code != 201:
            raise SystemExit("Could not create a safe demo payment.")
        events.append({
            "scenario": "normal_payment",
            "label": "normal",
            "request_id": payment.headers.get("x-request-id"),
            "status": payment.status_code,
        })
        events.append(run_request(
            client, "GET", f"/api/orders/{created_order.json()['id']}",
            scenario="normal_order", label="normal", headers=first_headers,
        ))
        events.append(run_request(
            client, "GET", "/api/internal/catalog-snapshot",
            scenario="shadow_discovery", label="normal", headers=admin_headers,
        ))
        events.append(run_request(
            client, "GET", "/api/debug/health-detail",
            scenario="shadow_discovery", label="normal",
        ))

        for _ in range(4):
            events.append(run_request(
                client, "POST", "/api/auth/login", scenario="invalid_login",
                label="abusive", json={"username": "not-a-user", "password": "wrong"},
            ))

        # Token reuse from separate loopback source addresses exercises replay detection.
        events.append(run_request(
            client, "GET", "/api/orders", scenario="token_replay",
            label="normal", headers=first_headers,
        ))
        try:
            second_source = httpx.Client(
                base_url=base,
                timeout=10,
                transport=httpx.HTTPTransport(local_address="127.0.0.2"),
            )
            with second_source:
                events.append(run_request(
                    second_source, "GET", "/api/orders", scenario="token_replay",
                    label="abusive", headers=first_headers,
                ))
        except (OSError, httpx.HTTPError) as exc:
            print(f"Token replay source-IP scenario skipped: {exc}")
            events.append({
                "scenario": "token_replay", "label": "abusive",
                "request_id": None, "status": "not_generated",
            })

        for _ in range(35):
            events.append(run_request(
                client, "GET", "/api/products", scenario="data_scraping",
                label="abusive",
            ))
        for _ in range(24):
            events.append(run_request(
                client, "GET", "/api/admin/ping", scenario="traffic_spike",
                label="abusive", headers=admin_headers,
            ))
        events.append(run_request(
            client, "GET", f"/api/orders/{created_order.json()['id']}",
            scenario="bola_attempt", label="abusive", headers=second_headers,
        ))
        events.append(run_request(
            client, "GET", "/api/orders",
            scenario="invalid_token", label="abusive",
            headers={"Authorization": "Bearer invalid-demo-token"},
        ))

        revoked_login = client.post(
            "/api/auth/login",
            json={
                "username": os.environ.get("ADMIN_USERNAME", "admin"),
                "password": os.environ.get("ADMIN_PASSWORD", ""),
            },
        )
        revoked_headers = {"Authorization": f"Bearer {revoked_login.json()['access_token']}"}
        events.append(run_request(
            client, "POST", "/api/auth/logout", scenario="token_revocation",
            label="normal", headers=revoked_headers,
        ))
        events.append(run_request(
            client, "GET", "/api/admin/ping", scenario="token_revocation",
            label="abusive", headers=revoked_headers,
        ))

        final_admin = client.post(
            "/api/auth/login",
            json={
                "username": os.environ.get("ADMIN_USERNAME", "admin"),
                "password": os.environ.get("ADMIN_PASSWORD", ""),
            },
        )
        final_headers = {"Authorization": f"Bearer {final_admin.json()['access_token']}"}
        alerts = client.get(
            "/api/dashboard/alerts?limit=500", headers=final_headers
        ).json()
        inventory = client.get(
            "/api/dashboard/inventory", headers=final_headers
        ).json()
        schema = client.get("/openapi.json").json()

    detected_ids = {alert["request_id"] for alert in alerts if alert.get("request_id")}
    usable = [event for event in events if event["request_id"]]
    true_positive = sum(
        event["label"] == "abusive" and event["request_id"] in detected_ids
        for event in usable
    )
    false_negative = sum(
        event["label"] == "abusive" and event["request_id"] not in detected_ids
        for event in usable
    )
    false_positive = sum(
        event["label"] == "normal" and event["request_id"] in detected_ids
        for event in usable
    )
    true_negative = sum(
        event["label"] == "normal" and event["request_id"] not in detected_ids
        for event in usable
    )
    attack_scenarios = sorted({event["scenario"] for event in usable if event["label"] == "abusive"})
    detected_scenarios = {
        event["scenario"] for event in usable
        if event["label"] == "abusive" and event["request_id"] in detected_ids
    }
    per_scenario = defaultdict(lambda: {"generated": 0, "detected": 0})
    for event in usable:
        if event["label"] == "abusive":
            per_scenario[event["scenario"]]["generated"] += 1
            per_scenario[event["scenario"]]["detected"] += int(event["request_id"] in detected_ids)

    request_precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0
    request_recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0
    request_fpr = false_positive / (false_positive + true_negative) if false_positive + true_negative else 0
    scenario_rate = len(detected_scenarios) / len(attack_scenarios) if attack_scenarios else 0
    expected_routes = {
        ("POST", "/api/auth/login"),
        ("GET", "/api/products"),
        ("GET", "/api/users/me"),
        ("POST", "/api/auth/register"),
        ("POST", "/api/orders"),
        ("GET", "/api/orders/{order_id}"),
        ("GET", "/api/internal/catalog-snapshot"),
        ("GET", "/api/debug/health-detail"),
        ("GET", "/api/v1/products"),
        ("GET", "/api/admin/ping"),
        ("GET", "/api/orders"),
        ("POST", "/api/auth/logout"),
        ("POST", "/api/payments"),
    }
    expected_shadow_routes = {
        ("GET", "/api/debug/health-detail"),
        ("GET", "/api/internal/catalog-snapshot"),
    }
    observed = {(item["method"], item["path"]): item for item in inventory}
    found_expected = expected_routes.intersection(observed)
    discovery_completeness = len(found_expected) / len(expected_routes)
    assessed = expected_routes.intersection(observed)
    shadow_true_positive = sum(
        route in expected_shadow_routes and not observed[route]["managed"]
        for route in assessed
    )
    shadow_false_positive = sum(
        route not in expected_shadow_routes and not observed[route]["managed"]
        for route in assessed
    )
    shadow_false_negative = sum(
        route in expected_shadow_routes and observed[route]["managed"]
        for route in assessed
    ) + len(expected_shadow_routes.difference(assessed))
    shadow_true_negative = sum(
        route not in expected_shadow_routes and observed[route]["managed"]
        for route in assessed
    )
    shadow_precision = (
        shadow_true_positive / (shadow_true_positive + shadow_false_positive)
        if shadow_true_positive + shadow_false_positive else 0
    )
    shadow_recall = (
        shadow_true_positive / (shadow_true_positive + shadow_false_negative)
        if shadow_true_positive + shadow_false_negative else 0
    )
    shadow_accuracy = (
        (shadow_true_positive + shadow_true_negative) / len(assessed)
        if assessed else 0
    )
    documented_contract_routes = {
        (method.upper(), path)
        for path, operations in schema.get("paths", {}).items()
        for method in operations
        if method.lower() in {"get", "post", "put", "patch", "delete"}
    }
    unexpected_documented = sorted(
        [list(route) for route in found_expected - expected_shadow_routes
         if route not in documented_contract_routes]
    )
    normal_scenarios = {
        event["scenario"] for event in usable if event["label"] == "normal"
    }
    false_positive_scenarios = {
        event["scenario"] for event in usable
        if event["label"] == "normal" and event["request_id"] in detected_ids
    }
    scenario_false_positive_rate = (
        len(false_positive_scenarios) / len(normal_scenarios)
        if normal_scenarios else 0
    )
    output = {
        "discovery_metrics": {
            "stimulated_routes": len(expected_routes),
            "discovered_stimulated_routes": len(found_expected),
            "completeness": round(discovery_completeness, 4),
            "missing_routes": [list(route) for route in sorted(expected_routes - found_expected)],
        },
        "shadow_detection_metrics": {
            "assessed_stimulated_routes": len(assessed),
            "expected_shadow_routes": len(expected_shadow_routes),
            "true_positive": shadow_true_positive,
            "false_positive": shadow_false_positive,
            "false_negative": shadow_false_negative,
            "true_negative": shadow_true_negative,
            "accuracy": round(shadow_accuracy, 4),
            "precision": round(shadow_precision, 4),
            "recall": round(shadow_recall, 4),
            "documented_contract_mismatches": unexpected_documented,
        },
        "request_level_metrics": {
            "labelled_requests": len(usable),
            "true_positive": true_positive,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "true_negative": true_negative,
            "precision": round(request_precision, 4),
            "recall": round(request_recall, 4),
            "false_positive_rate": round(request_fpr, 4),
        },
        "attack_scenario_level_metrics": {
            "attack_scenarios": len(attack_scenarios),
            "detected_scenarios": len(detected_scenarios),
            "detection_rate": round(scenario_rate, 4),
            "normal_scenarios": len(normal_scenarios),
            "false_positive_scenarios": len(false_positive_scenarios),
            "false_positive_rate": round(scenario_false_positive_rate, 4),
            "scenarios": dict(per_scenario),
        },
        "generated_requests": len(events),
        "security_alerts_observed": len(alerts),
        "note": "Request-level alert matching is not a proxy for scenario-level detection; repeated events may be deduplicated.",
    }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
