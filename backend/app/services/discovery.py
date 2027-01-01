import json
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import APIEndpoint, RequestLog, SecurityAlert, utc_now

def sensitivity_for(path: str) -> str:
    lowered = path.lower()
    if any(part in lowered for part in ("users", "orders", "payments", "admin", "debug")):
        return "high"
    if any(part in lowered for part in ("auth", "internal")):
        return "medium"
    return "low"


def auth_type_for(path: str) -> str:
    protected_prefixes = (
        "/api/admin",
        "/api/internal",
        "/api/orders",
        "/api/payments",
        "/api/users",
    )
    return "JWT" if path.startswith(protected_prefixes) else "Public"


def record_request(
    db: Session,
    *,
    request_id: str,
    endpoint: str,
    method: str,
    status_code: int,
    duration_ms: float,
    payload_bytes: int,
    caller_ip: str,
    user_agent: str,
    user_id: int | None,
    token_fingerprint: str | None,
    auth_status: str,
    parameter_names: list[str],
    documented: bool,
    deprecated: bool,
    discoverable: bool,
) -> RequestLog:
    now = utc_now()
    if discoverable:
        inventory = db.scalar(
            select(APIEndpoint).where(
                APIEndpoint.path == endpoint,
                APIEndpoint.method == method,
            )
        )
        if inventory is None:
            inventory = APIEndpoint(
                path=endpoint,
                method=method,
                documented=documented,
                deprecated=deprecated,
                auth_type=auth_type_for(endpoint),
                sensitivity=sensitivity_for(endpoint),
                parameter_names="[]",
                request_count=0,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(inventory)
        inventory.documented = documented
        inventory.deprecated = deprecated
        inventory.method = method
        existing_parameters = set(json.loads(inventory.parameter_names or "[]"))
        inventory.parameter_names = json.dumps(
            sorted(existing_parameters.union(parameter_names)),
            separators=(",", ":"),
        )
        inventory.request_count += 1
        inventory.last_seen_at = now

    event = RequestLog(
        request_id=request_id,
        endpoint=endpoint,
        method=method,
        status_code=status_code,
        duration_ms=duration_ms,
        payload_bytes=payload_bytes,
        caller_ip=caller_ip,
        user_agent=user_agent[:255],
        user_id=user_id,
        token_fingerprint=token_fingerprint,
        auth_status=auth_status,
        parameter_names=json.dumps(sorted(set(parameter_names)), separators=(",", ":")),
        event_time=now,
    )
    db.add(event)
    db.flush()
    detect_abuse(db, event)
    db.commit()
    return event


def _already_alerted(
    db: Session, category: str, endpoint: str, identifier: str, now
) -> bool:
    since = now - timedelta(minutes=1)
    return db.scalar(
        select(SecurityAlert.id)
        .where(
            SecurityAlert.category == category,
            SecurityAlert.endpoint == endpoint,
            SecurityAlert.user_identifier == identifier,
            SecurityAlert.created_at >= since,
        )
        .limit(1)
    ) is not None


def _alert(
    db: Session,
    event: RequestLog,
    *,
    category: str,
    severity: str,
    explanation: str,
    identifier: str,
    evidence: dict,
) -> None:
    now = utc_now()
    if _already_alerted(db, category, event.endpoint, identifier, now):
        return
    db.add(
        SecurityAlert(
            category=category,
            severity=severity,
            endpoint=event.endpoint,
            method=event.method,
            explanation=explanation,
            evidence=json.dumps(evidence, separators=(",", ":")),
            request_id=event.request_id,
            user_identifier=identifier,
            created_at=now,
        )
    )


def detect_abuse(db: Session, event: RequestLog) -> None:
    now = event.event_time
    identifier = str(event.user_id) if event.user_id is not None else event.caller_ip
    evidence = {
        "request_id": event.request_id,
        "status_code": event.status_code,
        "caller_ip": event.caller_ip,
        "user_id": event.user_id,
        "auth_status": event.auth_status,
    }

    if (
        event.auth_status in {"invalid", "expired", "revoked"}
        and not (event.endpoint == "/api/auth/logout" and event.status_code == 204)
    ):
        _alert(
            db, event, category="Token misuse", severity="high",
            explanation=f"A {event.auth_status} bearer token was presented to this API.",
            identifier=event.token_fingerprint[:12] if event.token_fingerprint else identifier,
            evidence={
                **evidence,
                "token_fingerprint": event.token_fingerprint,
            },
        )
    elif event.endpoint == "/api/auth/login" and event.status_code == 401:
        recent_failures = db.scalars(
            select(RequestLog.id)
            .where(
                RequestLog.endpoint == event.endpoint,
                RequestLog.caller_ip == event.caller_ip,
                RequestLog.status_code == 401,
                RequestLog.event_time >= now - timedelta(minutes=5),
            )
            .limit(3)
        ).all()
        if len(recent_failures) >= 3:
            _alert(
                db, event, category="Authentication abuse", severity="medium",
                explanation="Repeated login failures from this caller were observed within five minutes.",
                identifier=identifier, evidence={**evidence, "window": "5 minutes"},
            )

    if event.token_fingerprint:
        other_ip = db.scalar(
            select(RequestLog.id)
            .where(
                RequestLog.token_fingerprint == event.token_fingerprint,
                RequestLog.caller_ip != event.caller_ip,
                RequestLog.event_time >= now - timedelta(minutes=10),
                RequestLog.id != event.id,
            )
            .limit(1)
        )
        if other_ip:
            _alert(
                db, event, category="Token replay", severity="high",
                explanation="The same bearer token fingerprint was used from multiple caller IPs within ten minutes.",
                identifier=event.token_fingerprint[:12],
                evidence={**evidence, "token_fingerprint": event.token_fingerprint},
            )

    recent_count = db.scalar(
        select(func.count(RequestLog.id)).where(
            RequestLog.endpoint == event.endpoint,
            RequestLog.caller_ip == event.caller_ip,
            RequestLog.event_time >= now - timedelta(minutes=1),
        )
    ) or 0
    if recent_count > 30:
        _alert(
            db, event, category="Data scraping", severity="high",
            explanation=f"This caller made {recent_count} requests to the same endpoint in one minute (threshold: 30).",
            identifier=identifier,
            evidence={**evidence, "requests_per_minute": recent_count, "threshold": 30},
        )

    minute_start = now.replace(second=0, microsecond=0)
    endpoint_requests_this_minute = db.scalar(
        select(func.count(RequestLog.id)).where(
            RequestLog.endpoint == event.endpoint,
            RequestLog.event_time >= minute_start,
        )
    ) or 0
    previous_hour_count = db.scalar(
        select(func.count(RequestLog.id)).where(
            RequestLog.endpoint == event.endpoint,
            RequestLog.event_time >= minute_start - timedelta(minutes=60),
            RequestLog.event_time < minute_start,
        )
    ) or 0
    baseline_per_minute = previous_hour_count / 60
    spike_threshold = max(20, baseline_per_minute * 3)
    if endpoint_requests_this_minute > spike_threshold:
        _alert(
            db, event, category="Traffic spike", severity="medium",
            explanation=(
                f"Endpoint traffic reached {endpoint_requests_this_minute} requests in the current minute, "
                f"above the baseline-adjusted threshold of {spike_threshold:.1f} "
                f"(prior-hour baseline: {baseline_per_minute:.2f}/minute)."
            ),
            identifier=f"aggregate:{event.endpoint}",
            evidence={
                **evidence,
                "endpoint_requests_per_minute": endpoint_requests_this_minute,
                "baseline_requests_per_minute": round(baseline_per_minute, 2),
                "threshold": round(spike_threshold, 2),
            },
        )
