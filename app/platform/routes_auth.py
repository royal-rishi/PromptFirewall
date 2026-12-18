"""Authentication routes: register, login, logout, reset, profile."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from app.platform import services
from app.platform.deps import SESSION_COOKIE, current_user, issue_session, optional_user
from app.platform.models import User
from app.platform.security import SESSION_TTL_SECONDS

router = APIRouter(prefix="/api/platform/auth", tags=["platform-auth"])


def user_dict(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "is_platform_admin": user.is_platform_admin,
        "email_verified": user.email_verified,
    }


def _session_response(request: Request, user: User, status: int = 200) -> JSONResponse:
    platform = request.app.state.platform
    token = issue_session(platform.secret_key, user)
    response = JSONResponse(status_code=status, content={"user": user_dict(user)})
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return response


@router.post("/register")
def register(request: Request, body: dict):
    platform = request.app.state.platform
    with platform.session() as session:
        user = services.register_user(
            session,
            email=str(body.get("email", "")),
            password=str(body.get("password", "")),
            full_name=str(body.get("full_name", "")),
        )
        session.commit()
        session.refresh(user)
        return _session_response(request, user, status=201)


@router.post("/login")
def login(request: Request, body: dict):
    platform = request.app.state.platform
    limiter = request.app.state.rate_limiter
    client = request.client.host if request.client else "unknown"
    if not limiter.allow(f"login:{client}"):
        raise services.PlatformError(429, "Too many sign-in attempts. Try again shortly.")
    with platform.session() as session:
        user = services.authenticate_user(
            session,
            email=str(body.get("email", "")),
            password=str(body.get("password", "")),
        )
        session.expunge(user)
        return _session_response(request, user)


@router.post("/logout")
def logout():
    response = JSONResponse(content={"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@router.get("/me")
def me(user: User = Depends(current_user)):
    return {"user": user_dict(user)}


@router.post("/forgot-password")
def forgot_password(request: Request, body: dict):
    platform = request.app.state.platform
    settings = request.app.state.settings
    with platform.session() as session:
        token = services.start_password_reset(
            session, platform.secret_key, str(body.get("email", ""))
        )
        session.commit()
    # Always 200: never reveal whether the account exists. In local
    # demo mode the token is returned so the flow is testable without
    # a mail server; production (PF_DEMO_MODE=0) must email it instead.
    content = {"ok": True, "message": "If the account exists, a reset link has been issued."}
    if settings.demo_mode and token:
        content["demo_reset_token"] = token
    return content


@router.post("/reset-password")
def reset_password(request: Request, body: dict):
    platform = request.app.state.platform
    with platform.session() as session:
        services.complete_password_reset(
            session,
            platform.secret_key,
            token=str(body.get("token", "")),
            new_password=str(body.get("new_password", "")),
        )
        session.commit()
    return {"ok": True}


@router.post("/change-password")
def change_password(request: Request, body: dict, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        db_user = session.get(User, user.id)
        services.change_password(
            session, db_user,
            current=str(body.get("current_password", "")),
            new=str(body.get("new_password", "")),
        )
        session.commit()
    return {"ok": True}


@router.patch("/profile")
def update_profile(request: Request, body: dict, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        db_user = session.get(User, user.id)
        if "full_name" in body:
            db_user.full_name = str(body.get("full_name", ""))[:200]
        session.commit()
        session.refresh(db_user)
        return {"user": user_dict(db_user)}


@router.get("/session")
def session_status(user: User | None = Depends(optional_user)):
    settings_note = {"authenticated": user is not None}
    if user is not None:
        settings_note["user"] = user_dict(user)
    return settings_note
