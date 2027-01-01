import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.config import settings
from app.models import RevokedToken, User

ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 310_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected = stored_hash.split("$", 1)
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 310_000).hex()
    return hmac.compare_digest(digest, expected)


def create_access_token(user: User) -> tuple[str, str, datetime]:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.jwt_expire_minutes)
    jti = str(uuid4())
    token = jwt.encode(
        {"sub": str(user.id), "role": user.role, "jti": jti, "iat": now, "exp": expires},
        settings.jwt_secret,
        algorithm=ALGORITHM,
    )
    return token, jti, expires


def inspect_token(token: str | None, db: Session) -> dict:
    if not token:
        return {"status": "none", "user_id": None, "jti": None, "fingerprint": None}
    fingerprint = hashlib.sha256(token.encode()).hexdigest()[:16]
    try:
        claims = jwt.decode(token, settings.jwt_secret, algorithms=[ALGORITHM])
    except JWTError:
        try:
            claims = jwt.decode(
                token, settings.jwt_secret, algorithms=[ALGORITHM],
                options={"verify_exp": False},
            )
        except JWTError:
            return {"status": "invalid", "user_id": None, "jti": None, "fingerprint": fingerprint}
        return {
            "status": "expired",
            "user_id": _int_claim(claims.get("sub")),
            "jti": claims.get("jti"),
            "fingerprint": fingerprint,
        }
    jti = claims.get("jti")
    if not jti or db.get(RevokedToken, jti):
        return {
            "status": "revoked",
            "user_id": _int_claim(claims.get("sub")),
            "jti": jti,
            "fingerprint": fingerprint,
        }
    return {
        "status": "valid",
        "user_id": _int_claim(claims.get("sub")),
        "jti": jti,
        "fingerprint": fingerprint,
    }


def _int_claim(value: object) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def get_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, separator, value = authorization.partition(" ")
    if separator and scheme.lower() == "bearer" and value.strip():
        return value.strip()
    return None
