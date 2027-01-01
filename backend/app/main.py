import json
import logging
import time
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import User
from app.routers import auth, dashboard, shop
from app.security import hash_password, get_bearer_token, inspect_token
from app.services.discovery import record_request

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("api_sentinel")


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.validate()
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        existing_admin = db.scalar(
            select(User).where(User.username == settings.admin_username)
        )
        if existing_admin is None:
            db.add(
                User(
                    username=settings.admin_username,
                    password_hash=hash_password(settings.admin_password),
                    role="admin",
                )
            )
            db.commit()
    finally:
        db.close()
    yield


app = FastAPI(
    title="API Sentinel",
    description="Local API discovery, traffic monitoring, and abuse-prevention demo.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(auth.router)
app.include_router(shop.router)
app.include_router(dashboard.router)


@app.get("/health", tags=["System"])
def health():
    return {"status": "ok"}


@app.middleware("http")
async def observe_api_traffic(request: Request, call_next):
    if request.method == "OPTIONS" or not request.url.path.startswith("/api/"):
        return await call_next(request)

    request_id = str(uuid4())
    request.state.request_id = request_id
    started = time.perf_counter()
    status_code = 500
    response = None
    failure = None
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    except Exception as exc:
        failure = exc
        raise
    finally:
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        route = request.scope.get("route")
        route_path = getattr(route, "path", None)
        route_methods = getattr(route, "methods", set())
        discoverable = bool(route_path and request.method in route_methods)
        endpoint = route_path or "/api/{unmatched}"
        documented = bool(discoverable and getattr(route, "include_in_schema", False))
        deprecated = bool(discoverable and getattr(route, "deprecated", False))
        token = get_bearer_token(request.headers.get("authorization"))
        db = SessionLocal()
        try:
            auth_state = inspect_token(token, db)
            content_length = request.headers.get("content-length", "0")
            payload_bytes = int(content_length) if content_length.isdecimal() else 0
            caller_ip = request.client.host if request.client else "unknown"
            record_request(
                db,
                request_id=request_id,
                endpoint=endpoint,
                method=request.method,
                status_code=status_code,
                duration_ms=duration_ms,
                payload_bytes=payload_bytes,
                caller_ip=caller_ip,
                user_agent=request.headers.get("user-agent", ""),
                user_id=auth_state["user_id"],
                token_fingerprint=auth_state["fingerprint"],
                auth_status=auth_state["status"],
                parameter_names=sorted(
                    set(request.path_params).union(request.query_params.keys())
                ),
                documented=documented,
                deprecated=deprecated,
                discoverable=discoverable,
            )
        except Exception:
            logger.exception("request_observation_failed request_id=%s", request_id)
            raise
        finally:
            db.close()
        logger.info(
            json.dumps(
                {
                    "event": "http_request",
                    "request_id": request_id,
                    "method": request.method,
                    "endpoint": endpoint,
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                    "payload_bytes": payload_bytes,
                    "caller_ip": caller_ip,
                    "auth_status": auth_state["status"],
                    "error": type(failure).__name__ if failure else None,
                },
                separators=(",", ":"),
            )
        )
        if response is not None:
            response.headers["X-Request-ID"] = request_id
