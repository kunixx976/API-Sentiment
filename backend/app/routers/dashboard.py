import csv
import io
import json
from collections import Counter
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import APIEndpoint, RequestLog, SecurityAlert, User, utc_now
from app.routers.auth import require_admin
from app.services.risk import score_endpoint

router = APIRouter(prefix="/api/dashboard", tags=["Security dashboard"])


def _inventory(db: Session) -> list[dict]:
    rows = db.scalars(select(APIEndpoint).order_by(APIEndpoint.path)).all()
    now = utc_now()
    results = []
    for row in rows:
        risk = score_endpoint(db, row)
        age = now - row.last_seen_at
        lifecycle = (
            "deprecated" if row.deprecated else
            "inactive" if age > timedelta(days=7) else
            "new" if now - row.first_seen_at <= timedelta(hours=24) else "active"
        )
        results.append(
            {
                "path": row.path,
                "method": row.method,
                "documented": row.documented,
                "deprecated": row.deprecated,
                "managed": row.documented,
                "documentation_status": (
                    "deprecated" if row.deprecated else
                    "documented" if row.documented else
                    "undocumented"
                ),
                "auth_type": row.auth_type,
                "sensitivity": row.sensitivity,
                "parameter_names": json.loads(row.parameter_names or "[]"),
                "request_count": row.request_count,
                "first_seen_at": row.first_seen_at,
                "last_seen_at": row.last_seen_at,
                "lifecycle": lifecycle,
                "risk": risk,
            }
        )
    return results


def _alert_json(alert: SecurityAlert) -> dict:
    try:
        evidence = json.loads(alert.evidence)
    except json.JSONDecodeError:
        evidence = {"unparsed_evidence": alert.evidence}
    return {
        "id": alert.id,
        "category": alert.category,
        "severity": alert.severity,
        "endpoint": alert.endpoint,
        "method": alert.method,
        "explanation": alert.explanation,
        "evidence": evidence,
        "request_id": alert.request_id,
        "user_identifier": alert.user_identifier,
        "created_at": alert.created_at,
    }


@router.get("/summary")
def summary(
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    inventory = _inventory(db)
    alerts = db.scalars(
        select(SecurityAlert).order_by(SecurityAlert.created_at.desc()).limit(8)
    ).all()
    now = utc_now()
    minute_ago = now - timedelta(minutes=1)
    recent_requests = db.scalar(
        select(func.count(RequestLog.id)).where(RequestLog.event_time >= minute_ago)
    ) or 0
    total_alerts = db.scalar(select(func.count(SecurityAlert.id))) or 0
    shadow_count = sum(not item["documented"] for item in inventory)
    high_risk_count = sum(item["risk"]["level"] in {"High", "Critical"} for item in inventory)
    critical_alerts = db.scalar(
        select(func.count(SecurityAlert.id)).where(SecurityAlert.severity == "critical")
    ) or 0
    posture = (
        "Not assessed" if not inventory else
        "Critical" if critical_alerts else
        "Needs attention" if high_risk_count or shadow_count else
        "Healthy"
    )
    return {
        "metrics": {
            "total_apis": len(inventory),
            "documented_apis": sum(item["documented"] for item in inventory),
            "shadow_apis": shadow_count,
            "high_risk_apis": high_risk_count,
            "total_alerts": total_alerts,
            "requests_per_minute": recent_requests,
            "security_posture": posture,
        },
        "recent_alerts": [_alert_json(alert) for alert in alerts],
        "traffic": _traffic_data(db, now),
    }


def _traffic_data(db: Session, now) -> dict:
    start = now - timedelta(minutes=59)
    rows = db.scalars(
        select(RequestLog).where(RequestLog.event_time >= start).order_by(RequestLog.event_time)
    ).all()
    suspicious_request_ids = set(
        db.scalars(
            select(SecurityAlert.request_id).where(
                SecurityAlert.request_id.is_not(None),
                SecurityAlert.created_at >= start,
            )
        ).all()
    )
    bins: Counter = Counter()
    suspicious_bins: Counter = Counter()
    callers: Counter = Counter()
    for row in rows:
        minute = row.event_time.replace(second=0, microsecond=0)
        bins[minute] += 1
        if row.request_id in suspicious_request_ids:
            suspicious_bins[minute] += 1
        callers[str(row.user_id) if row.user_id is not None else row.caller_ip] += 1
    start_minute = start.replace(second=0, microsecond=0)
    chart = []
    for offset in range(60):
        minute = start_minute + timedelta(minutes=offset)
        chart.append(
            {
                "time": minute.strftime("%H:%M"),
                "requests": bins[minute],
                "normal_requests": bins[minute] - suspicious_bins[minute],
                "suspicious_requests": suspicious_bins[minute],
            }
        )
    return {
        "series": chart,
        "unique_callers": len(callers),
        "callers": [
            {"caller": caller, "requests": count}
            for caller, count in callers.most_common(8)
        ],
    }


@router.get("/inventory")
def inventory(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    return _inventory(db)


@router.get("/alerts")
def alerts(
    limit: int = 100,
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500.")
    rows = db.scalars(
        select(SecurityAlert).order_by(SecurityAlert.created_at.desc()).limit(limit)
    ).all()
    return [_alert_json(row) for row in rows]


@router.get("/alerts/{alert_id}")
def alert_detail(
    alert_id: int,
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    result = _alert_json(alert)
    if alert.request_id:
        logs = db.scalars(
            select(RequestLog).where(RequestLog.request_id == alert.request_id)
        ).all()
    else:
        logs = db.scalars(
            select(RequestLog)
            .where(RequestLog.endpoint == alert.endpoint)
            .order_by(RequestLog.event_time.desc())
            .limit(10)
        ).all()
    result["detection_rule"] = {
        "category": alert.category,
        "description": alert.explanation,
        "evidence": result["evidence"],
    }
    result["request_logs"] = [
        {
            "request_id": log.request_id,
            "endpoint": log.endpoint,
            "method": log.method,
            "status_code": log.status_code,
            "duration_ms": log.duration_ms,
            "payload_bytes": log.payload_bytes,
            "caller_ip": log.caller_ip,
            "user_agent": log.user_agent,
            "user_id": log.user_id,
            "auth_status": log.auth_status,
            "parameter_names": json.loads(log.parameter_names or "[]"),
            "event_time": log.event_time,
        }
        for log in logs
    ]
    return result


@router.get("/traffic")
def traffic(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    return _traffic_data(db, utc_now())


@router.get("/health-report")
def health_report(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    inventory = _inventory(db)
    alerts_total = db.scalar(select(func.count(SecurityAlert.id))) or 0
    shadow = [item for item in inventory if not item["documented"]]
    deprecated = [item for item in inventory if item["deprecated"]]
    high_risk = [item for item in inventory if item["risk"]["level"] in {"High", "Critical"}]
    recommendations = []
    if shadow:
        recommendations.append(
            f"Review and document or retire {len(shadow)} observed shadow API route(s)."
        )
    if high_risk:
        recommendations.append(
            f"Prioritize remediation for {len(high_risk)} high/critical-risk route(s), beginning with the highest scores."
        )
    if deprecated:
        recommendations.append(
            f"Plan migration and retirement for {len(deprecated)} deprecated API route(s)."
        )
    if alerts_total:
        recommendations.append(f"Investigate the {alerts_total} persisted security alert(s) and close verified incidents.")
    if not recommendations:
        recommendations.append("Continue monitoring traffic and keep the API contract current.")
    return {
        "generated_at": utc_now(),
        "observed_api_count": len(inventory),
        "shadow_api_count": len(shadow),
        "deprecated_api_count": len(deprecated),
        "high_risk_api_count": len(high_risk),
        "alert_count": alerts_total,
        "recommendations": recommendations,
        "highest_risk_apis": sorted(
            inventory, key=lambda item: item["risk"]["score"], reverse=True
        )[:5],
    }


@router.get("/report.csv")
def export_report(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["method", "endpoint", "documentation", "authentication", "sensitivity",
         "requests", "risk_score", "risk_level", "risk_factors", "lifecycle"]
    )
    for item in _inventory(db):
        writer.writerow(
            [
                item["method"], item["path"], item["documentation_status"],
                item["auth_type"], item["sensitivity"], item["request_count"],
                item["risk"]["score"], item["risk"]["level"],
                "; ".join(item["risk"]["factors"]), item["lifecycle"],
            ]
        )
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="api-sentinel-report.csv"'},
    )
