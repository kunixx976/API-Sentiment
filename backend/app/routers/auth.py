from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, status
from jose import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.config import settings
from app.models import RevokedToken, User
from app.schemas import Credentials, Registration, TokenResponse
from app.security import (
    ALGORITHM,
    create_access_token,
    get_bearer_token,
    hash_password,
    inspect_token,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def get_current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    token = get_bearer_token(authorization)
    state = inspect_token(token, db)
    if state["status"] != "valid" or state["user_id"] is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = db.get(User, state["user_id"])
    if user is None:
        raise HTTPException(status_code=401, detail="Token subject no longer exists.")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access is required.")
    return user


@router.post("/register", response_model=TokenResponse, status_code=201)
def register(payload: Registration, db: Session = Depends(get_db)):
    username = payload.username.strip()
    if not username:
        raise HTTPException(status_code=422, detail="Username must not be blank.")
    if db.scalar(select(User.id).where(User.username == username)):
        raise HTTPException(status_code=409, detail="Username is already registered.")
    user = User(username=username, password_hash=hash_password(payload.password), role="customer")
    db.add(user)
    db.commit()
    db.refresh(user)
    token, _, _ = create_access_token(user)
    return TokenResponse(access_token=token, role=user.role)


@router.post("/login", response_model=TokenResponse)
def login(payload: Credentials, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == payload.username.strip()))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    token, _, _ = create_access_token(user)
    return TokenResponse(access_token=token, role=user.role)


@router.post("/logout", status_code=204)
def logout(
    authorization: str | None = Header(default=None),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    state = inspect_token(get_bearer_token(authorization), db)
    if state["status"] != "valid" or not state["jti"]:
        raise HTTPException(status_code=401, detail="A valid bearer token is required.")
    token = get_bearer_token(authorization)
    claims = jwt.decode(token, settings.jwt_secret, algorithms=[ALGORITHM])
    expires = datetime.fromtimestamp(claims["exp"], timezone.utc)
    db.add(RevokedToken(jti=state["jti"], expires_at=expires))
    db.commit()
    return None
