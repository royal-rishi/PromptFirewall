"""FastAPI dependencies for the platform layer.

Sessions ride in an HttpOnly cookie (`pf_session`) signed with the app
secret; `Authorization: Bearer <token>` is also accepted for API
clients. API-key auth for /api/v1 derives org/app from the key only.
"""

from __future__ import annotations

from fastapi import Request

from app.platform import services
from app.platform.models import User
from app.platform.security import SESSION_TTL_SECONDS, sign_token, verify_token

SESSION_COOKIE = "pf_session"


def issue_session(secret: str, user: User) -> str:
    return sign_token(secret, {"sub": user.id, "email": user.email}, SESSION_TTL_SECONDS)


def current_user(request: Request) -> User:
    platform = request.app.state.platform
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
    if not token:
        raise services.PlatformError(401, "Authentication required.")
    payload = verify_token(platform.secret_key, token)
    if payload is None:
        raise services.PlatformError(401, "Session expired or invalid. Sign in again.")
    with platform.session() as session:
        user = session.get(User, payload.get("sub", ""))
        if user is None or not user.is_active:
            raise services.PlatformError(401, "Session expired or invalid. Sign in again.")
        session.expunge(user)
        return user


def optional_user(request: Request) -> User | None:
    try:
        return current_user(request)
    except services.PlatformError:
        return None


def api_key_context(request: Request):
    """Authenticate an /api/v1 machine request by API key."""
    platform = request.app.state.platform
    presented = request.headers.get("x-api-key", "").strip()
    if not presented:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            presented = auth[7:].strip()
    with platform.session() as session:
        key, app, org = services.authenticate_api_key(session, platform.secret_key, presented)
        session.commit()
        session.expunge_all()
        return key, app, org
