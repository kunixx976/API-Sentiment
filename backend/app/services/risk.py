from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import APIEndpoint, SecurityAlert


def score_endpoint(db: Session, endpoint: APIEndpoint) -> dict:
    score = 0
    factors = []
    recommendations = []

    if endpoint.auth_type == "Public":
        score += 10
        factors.append("Publicly accessible route (+10)")
        recommendations.append("Require authentication if this route exposes non-public data.")
    elif endpoint.auth_type == "unknown":
        score += 15
        factors.append("Authentication requirement is not yet established (+15)")
        recommendations.append("Verify and document the route's authentication policy.")

    if endpoint.sensitivity == "high":
        score += 25
        factors.append("Handles high-sensitivity data (+25)")
        recommendations.append("Minimize returned fields and enforce object-level authorization.")
    elif endpoint.sensitivity == "medium":
        score += 12
        factors.append("Handles medium-sensitivity data (+12)")
        recommendations.append("Review data classification and response minimization.")

    if not endpoint.documented:
        score += 25
        factors.append("Missing from the generated OpenAPI contract (+25)")
        recommendations.append("Add the route to the reviewed API specification or retire it.")

    if endpoint.deprecated:
        score += 10
        factors.append("Route is marked deprecated in OpenAPI (+10)")
        recommendations.append("Migrate remaining consumers and remove the deprecated route on schedule.")

    alert_count = db.scalar(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.endpoint == endpoint.path,
            SecurityAlert.method == endpoint.method,
        )
    ) or 0
    if alert_count:
        event_points = min(20, alert_count * 5)
        score += event_points
        factors.append(f"{alert_count} associated security alert(s) (+{event_points})")
        recommendations.append("Investigate associated alerts and tune or remediate the triggering behavior.")

    score = min(score, 100)
    level = (
        "Critical" if score >= 75 else
        "High" if score >= 50 else
        "Medium" if score >= 25 else
        "Low"
    )
    if not factors:
        factors.append("No elevated risk factors observed in captured traffic.")
    return {
        "score": score,
        "level": level,
        "factors": factors,
        "recommendations": recommendations,
        "alert_count": alert_count,
    }
