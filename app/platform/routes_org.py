"""Organization-scoped management routes (session-authenticated).

Every handler resolves the organization through require_membership, so
tenant isolation is enforced in the service layer, not the UI.
"""

from __future__ import annotations

import csv
import io
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select

from app.platform import services
from app.platform.deps import current_user
from app.platform.models import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_DEVELOPER,
    ROLE_OWNER,
    ROLE_VIEWER,
    ApiKey,
    Application,
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    Plan,
    PolicyVersion,
    SecurityEvent,
    SecurityPolicy,
    UsageRecord,
    User,
)
from app.platform.scan_service import POLICY_PRESETS, scan_with_policy

router = APIRouter(prefix="/api/platform", tags=["platform-org"])


def _iso(dt) -> str | None:
    return services.aware(dt).isoformat() if dt else None


@router.get("/public/plans")
def public_plans_catalogue(request: Request):
    """Plan catalogue for the public landing page (v4.1.0).

    Read-only product configuration (names and limits only) so the
    marketing page shows real numbers without an account. No tenant
    data is exposed; payments remain disabled in this edition.
    """
    platform = request.app.state.platform
    with platform.session() as session:
        rows = session.scalars(select(Plan).order_by(Plan.monthly_scan_limit)).all()
        return {
            "plans": [
                {
                    "code": p.code, "name": p.name,
                    "monthly_scan_limit": p.monthly_scan_limit,
                    "monthly_gateway_limit": p.monthly_gateway_limit,
                    "max_applications": p.max_applications,
                    "max_members": p.max_members,
                }
                for p in rows
            ]
        }


@router.get("/plans")
def plans_catalogue(request: Request, user: User = Depends(current_user)):
    """Plan catalogue for authenticated users (Plans & Limits view).

    Plan limits are product configuration, not secrets. Payments are
    disabled in this edition; plan changes are admin actions.
    """
    platform = request.app.state.platform
    with platform.session() as session:
        rows = session.scalars(select(Plan).order_by(Plan.monthly_scan_limit)).all()
        return {
            "plans": [
                {
                    "code": p.code, "name": p.name,
                    "monthly_scan_limit": p.monthly_scan_limit,
                    "monthly_gateway_limit": p.monthly_gateway_limit,
                    "max_applications": p.max_applications,
                    "max_members": p.max_members,
                }
                for p in rows
            ]
        }


def org_dict(org: Organization, role: str | None = None) -> dict:
    data = {
        "id": org.id, "name": org.name, "slug": org.slug, "status": org.status,
        "default_policy_id": org.default_policy_id, "retention_days": org.retention_days,
        "created_at": _iso(org.created_at),
    }
    if role:
        data["role"] = role
    return data


def app_dict(app: Application, *, scan_count: int = 0, key_count: int = 0,
             last_activity: str | None = None) -> dict:
    return {
        "id": app.id, "organization_id": app.organization_id, "name": app.name,
        "description": app.description, "app_type": app.app_type,
        "environment": app.environment, "website": app.website,
        "integration_mode": app.integration_mode, "status": app.status,
        "policy_id": app.policy_id, "scan_count": scan_count,
        "active_api_keys": key_count, "last_activity": last_activity,
        "created_at": _iso(app.created_at),
    }


def key_dict(key: ApiKey) -> dict:
    return {
        "id": key.id, "name": key.name, "prefix": key.prefix, "scopes": key.scopes,
        "status": key.status, "application_id": key.application_id,
        "expires_at": _iso(key.expires_at), "last_used_at": _iso(key.last_used_at),
        "created_at": _iso(key.created_at),
    }


def policy_dict(session, policy: SecurityPolicy) -> dict:
    config, version = services.current_policy_config(session, policy)
    return {
        "id": policy.id, "name": policy.name, "preset": policy.preset,
        "current_version": version, "config": config,
        "created_at": _iso(policy.created_at),
    }


def event_dict(event: SecurityEvent) -> dict:
    return {
        "id": event.id, "application_id": event.application_id,
        "direction": event.direction, "score": event.score, "severity": event.severity,
        "action": event.action, "categories": event.categories,
        "finding_count": event.finding_count, "sensitive_count": event.sensitive_count,
        "policy_version": event.policy_version, "processing_ms": event.processing_ms,
        "source": event.source, "created_at": _iso(event.created_at),
    }


# --- Organizations -----------------------------------------------------------

@router.get("/organizations")
def list_orgs(request: Request, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        return {"organizations": services.list_user_organizations(session, user)}


@router.post("/organizations", status_code=201)
def create_org(request: Request, body: dict, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        db_user = session.get(User, user.id)
        org = services.create_organization(session, db_user, name=str(body.get("name", "")))
        session.commit()
        session.refresh(org)
        return {"organization": org_dict(org, ROLE_OWNER)}


@router.get("/organizations/{org_id}")
def get_org(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, member = services.require_membership(session, user, org_id)
        plan = services.get_org_plan(session, org)
        return {
            "organization": org_dict(org, member.role),
            "plan": {
                "code": plan.code, "name": plan.name,
                "monthly_scan_limit": plan.monthly_scan_limit,
                "monthly_gateway_limit": plan.monthly_gateway_limit,
                "max_applications": plan.max_applications,
                "max_members": plan.max_members,
            } if plan else None,
        }


@router.patch("/organizations/{org_id}")
def update_org(request: Request, org_id: str, body: dict, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, member = services.require_membership(session, user, org_id, ROLE_ADMIN)
        if "name" in body:
            name = str(body["name"]).strip()
            if not (2 <= len(name) <= 200):
                raise services.PlatformError(422, "Organization name must be 2–200 characters.")
            org.name = name
        if "retention_days" in body:
            try:
                days = int(body["retention_days"])
            except (TypeError, ValueError):
                raise services.PlatformError(422, "retention_days must be an integer.") from None
            if not (1 <= days <= 3650):
                raise services.PlatformError(422, "retention_days must be between 1 and 3650.")
            org.retention_days = days
        if "default_policy_id" in body:
            if body["default_policy_id"]:
                services.get_policy(session, org, str(body["default_policy_id"]))
            org.default_policy_id = body["default_policy_id"] or None
        services.audit(session, actor_id=user.id, org_id=org.id,
                       action="organization.updated", target=org.name)
        session.commit()
        session.refresh(org)
        return {"organization": org_dict(org, member.role)}


# --- Members & invitations ------------------------------------------------------

@router.get("/organizations/{org_id}/members")
def list_members(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        rows = session.execute(
            select(OrganizationMember, User)
            .join(User, User.id == OrganizationMember.user_id)
            .where(OrganizationMember.organization_id == org.id)
            .order_by(OrganizationMember.created_at)
        ).all()
        invites = session.scalars(
            select(OrganizationInvitation).where(
                OrganizationInvitation.organization_id == org.id,
                OrganizationInvitation.status == "pending",
            )
        ).all()
        return {
            "members": [
                {
                    "id": m.id, "user_id": u.id, "email": u.email,
                    "full_name": u.full_name, "role": m.role,
                    "can_manage_keys": m.can_manage_keys, "joined_at": _iso(m.created_at),
                }
                for m, u in rows
            ],
            "pending_invitations": [
                {"id": i.id, "email": i.email, "role": i.role, "expires_at": _iso(i.expires_at)}
                for i in invites
            ],
        }


@router.post("/organizations/{org_id}/invitations", status_code=201)
def invite(request: Request, org_id: str, body: dict, user: User = Depends(current_user)):
    platform = request.app.state.platform
    settings = request.app.state.settings
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id, ROLE_ADMIN)
        db_user = session.get(User, user.id)
        invitation, token = services.invite_member(
            session, platform.secret_key, org, db_user,
            email=str(body.get("email", "")), role=str(body.get("role", ROLE_VIEWER)),
        )
        session.commit()
        content = {
            "invitation": {
                "id": invitation.id, "email": invitation.email, "role": invitation.role,
                "expires_at": _iso(invitation.expires_at),
            }
        }
        if settings.demo_mode:
            content["demo_invite_token"] = token
        return content


@router.post("/invitations/accept")
def accept_invite(request: Request, body: dict, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        db_user = session.get(User, user.id)
        org = services.accept_invitation(
            session, platform.secret_key, db_user, token=str(body.get("token", ""))
        )
        session.commit()
        return {"organization": org_dict(org)}


@router.patch("/organizations/{org_id}/members/{member_id}")
def update_member(request: Request, org_id: str, member_id: str, body: dict,
                  user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, member = services.require_membership(session, user, org_id, ROLE_ADMIN)
        target = services.update_member(
            session, org, member, member_id=member_id,
            role=body.get("role"), can_manage_keys=body.get("can_manage_keys"),
        )
        session.commit()
        return {"member": {"id": target.id, "role": target.role,
                           "can_manage_keys": target.can_manage_keys}}


@router.delete("/organizations/{org_id}/members/{member_id}")
def remove_member(request: Request, org_id: str, member_id: str,
                  user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, member = services.require_membership(session, user, org_id, ROLE_ADMIN)
        services.remove_member(session, org, member, member_id=member_id)
        session.commit()
    return {"ok": True}


# --- Applications ------------------------------------------------------------------

def _app_stats(session, app: Application) -> dict:
    scans = session.scalar(
        select(func.count()).select_from(SecurityEvent).where(
            SecurityEvent.application_id == app.id
        )
    ) or 0
    keys = session.scalar(
        select(func.count()).select_from(ApiKey).where(
            ApiKey.application_id == app.id, ApiKey.status == "active"
        )
    ) or 0
    last = session.scalar(
        select(func.max(SecurityEvent.created_at)).where(
            SecurityEvent.application_id == app.id
        )
    )
    return {"scan_count": scans, "key_count": keys, "last_activity": _iso(last)}


@router.get("/organizations/{org_id}/applications")
def list_apps(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        apps = session.scalars(
            select(Application).where(Application.organization_id == org.id)
            .order_by(Application.created_at)
        ).all()
        return {"applications": [app_dict(a, **_app_stats(session, a)) for a in apps]}


@router.post("/organizations/{org_id}/applications", status_code=201)
def create_app(request: Request, org_id: str, body: dict, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id, ROLE_DEVELOPER)
        db_user = session.get(User, user.id)
        app = services.create_application(
            session, org, db_user,
            name=str(body.get("name", "")),
            description=str(body.get("description", "")),
            app_type=str(body.get("app_type", "chatbot")),
            environment=str(body.get("environment", "development")),
            website=str(body.get("website", "")),
            integration_mode=str(body.get("integration_mode", "api")),
            policy_id=body.get("policy_id") or None,
        )
        session.commit()
        session.refresh(app)
        return {"application": app_dict(app)}


@router.get("/organizations/{org_id}/applications/{app_id}")
def get_app(request: Request, org_id: str, app_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        app = services.get_application(session, org, app_id)
        config, version = services.resolve_app_policy(session, app)
        events = session.scalars(
            select(SecurityEvent).where(SecurityEvent.application_id == app.id)
            .order_by(SecurityEvent.created_at.desc()).limit(10)
        ).all()
        return {
            "application": app_dict(app, **_app_stats(session, app)),
            "effective_policy": {"config": config, "version": version},
            "recent_events": [event_dict(e) for e in events],
        }


@router.patch("/organizations/{org_id}/applications/{app_id}")
def update_app(request: Request, org_id: str, app_id: str, body: dict,
               user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id, ROLE_DEVELOPER)
        app = services.get_application(session, org, app_id)
        db_user = session.get(User, user.id)
        app = services.update_application(session, org, db_user, app, **body)
        session.commit()
        session.refresh(app)
        return {"application": app_dict(app, **_app_stats(session, app))}


# --- API keys ------------------------------------------------------------------------

@router.get("/organizations/{org_id}/api-keys")
def list_keys(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, member = services.require_membership(session, user, org_id, ROLE_DEVELOPER)
        services.require_key_permission(member)
        keys = session.scalars(
            select(ApiKey).where(ApiKey.organization_id == org.id)
            .order_by(ApiKey.created_at.desc())
        ).all()
        apps = {a.id: a.name for a in session.scalars(
            select(Application).where(Application.organization_id == org.id)).all()}
        return {
            "api_keys": [
                {**key_dict(k), "application_name": apps.get(k.application_id, "")}
                for k in keys
            ]
        }


@router.post("/organizations/{org_id}/applications/{app_id}/api-keys", status_code=201)
def create_key(request: Request, org_id: str, app_id: str, body: dict,
               user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, member = services.require_membership(session, user, org_id, ROLE_DEVELOPER)
        services.require_key_permission(member)
        app = services.get_application(session, org, app_id)
        db_user = session.get(User, user.id)
        key, secret = services.create_api_key(
            session, platform.secret_key, org, db_user, app,
            name=str(body.get("name", "")),
            scopes=body.get("scopes"),
            expires_in_days=body.get("expires_in_days"),
        )
        session.commit()
        session.refresh(key)
        return {
            "api_key": key_dict(key),
            "secret": secret,
            "warning": "Copy this key now. It will not be shown again.",
        }


@router.post("/organizations/{org_id}/api-keys/{key_id}/revoke")
def revoke_key(request: Request, org_id: str, key_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, member = services.require_membership(session, user, org_id, ROLE_DEVELOPER)
        services.require_key_permission(member)
        db_user = session.get(User, user.id)
        key = services.revoke_api_key(session, org, db_user, key_id)
        session.commit()
        return {"api_key": key_dict(key)}


@router.post("/organizations/{org_id}/api-keys/{key_id}/rotate")
def rotate_key(request: Request, org_id: str, key_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, member = services.require_membership(session, user, org_id, ROLE_DEVELOPER)
        services.require_key_permission(member)
        db_user = session.get(User, user.id)
        key, secret = services.rotate_api_key(session, platform.secret_key, org, db_user, key_id)
        session.commit()
        session.refresh(key)
        return {
            "api_key": key_dict(key),
            "secret": secret,
            "warning": "Copy this key now. The previous key has been revoked.",
        }


# --- Policies ---------------------------------------------------------------------------

@router.get("/organizations/{org_id}/policies")
def list_policies(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        policies = session.scalars(
            select(SecurityPolicy).where(SecurityPolicy.organization_id == org.id)
            .order_by(SecurityPolicy.created_at)
        ).all()
        return {
            "policies": [policy_dict(session, p) for p in policies],
            "presets": POLICY_PRESETS,
            "default_policy_id": org.default_policy_id,
        }


@router.post("/organizations/{org_id}/policies", status_code=201)
def create_policy(request: Request, org_id: str, body: dict, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id, ROLE_ADMIN)
        db_user = session.get(User, user.id)
        preset = str(body.get("preset", "custom"))
        config = body.get("config") or POLICY_PRESETS.get(preset, {})
        policy = services.create_policy(
            session, org, db_user, name=str(body.get("name", "")),
            preset=preset, config=config, note=str(body.get("note", "")),
        )
        session.commit()
        session.refresh(policy)
        return {"policy": policy_dict(session, policy)}


@router.post("/organizations/{org_id}/policies/{policy_id}/publish")
def publish_policy(request: Request, org_id: str, policy_id: str, body: dict,
                   user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id, ROLE_ADMIN)
        policy = services.get_policy(session, org, policy_id)
        db_user = session.get(User, user.id)
        version = services.publish_policy_version(
            session, org, db_user, policy,
            config=body.get("config") or {}, note=str(body.get("note", "")),
        )
        session.commit()
        return {"policy": policy_dict(session, policy), "version": version.version}


@router.get("/organizations/{org_id}/policies/{policy_id}/versions")
def policy_versions(request: Request, org_id: str, policy_id: str,
                    user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        policy = services.get_policy(session, org, policy_id)
        versions = session.scalars(
            select(PolicyVersion).where(PolicyVersion.policy_id == policy.id)
            .order_by(PolicyVersion.version.desc())
        ).all()
        return {
            "versions": [
                {
                    "version": v.version, "config": v.config, "note": v.note,
                    "created_at": _iso(v.created_at),
                    "is_current": v.version == policy.current_version,
                }
                for v in versions
            ]
        }


@router.post("/organizations/{org_id}/policies/{policy_id}/rollback")
def rollback_policy(request: Request, org_id: str, policy_id: str, body: dict,
                    user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id, ROLE_ADMIN)
        policy = services.get_policy(session, org, policy_id)
        db_user = session.get(User, user.id)
        try:
            to_version = int(body.get("to_version"))
        except (TypeError, ValueError):
            raise services.PlatformError(422, "to_version must be an integer.") from None
        version = services.rollback_policy(session, org, db_user, policy, to_version=to_version)
        session.commit()
        return {"policy": policy_dict(session, policy), "version": version.version}


@router.post("/organizations/{org_id}/policies/test")
def test_policy(request: Request, org_id: str, body: dict, user: User = Depends(current_user)):
    """Preview a policy config against synthetic input (no event recorded)."""
    platform = request.app.state.platform
    with platform.session() as session:
        services.require_membership(session, user, org_id, ROLE_DEVELOPER)
    config = body.get("config") or {}
    text = str(body.get("text", ""))
    direction = str(body.get("direction", "input"))
    if direction not in ("input", "output"):
        raise services.PlatformError(422, "Direction must be input or output.")
    started = time.perf_counter()
    try:
        outcome = scan_with_policy(
            request.app.state.scanner.detector, text, direction=direction, config=config
        )
    except ValueError as exc:
        raise services.PlatformError(422, str(exc)) from None
    result = outcome.result
    return {
        "decision": result.decision.action,
        "risk_score": result.risk.score,
        "risk_level": result.risk.severity,
        "reasons": result.decision.reasons,
        "findings": [f.to_dict() for f in result.findings],
        "sensitive_findings": [s.to_dict() for s in result.sensitive],
        "sanitized_text": result.processed_text,
        "processing_ms": round((time.perf_counter() - started) * 1000, 2),
    }


# --- Events, analytics, usage --------------------------------------------------------------

@router.get("/organizations/{org_id}/events")
def list_events(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    params = request.query_params
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        query = select(SecurityEvent).where(SecurityEvent.organization_id == org.id)
        if params.get("application_id"):
            query = query.where(SecurityEvent.application_id == params["application_id"])
        if params.get("action"):
            query = query.where(SecurityEvent.action == params["action"])
        if params.get("direction"):
            query = query.where(SecurityEvent.direction == params["direction"])
        total = session.scalar(
            select(func.count()).select_from(query.subquery())
        ) or 0
        try:
            page = max(1, int(params.get("page", 1)))
            page_size = min(100, max(1, int(params.get("page_size", 25))))
        except ValueError:
            raise services.PlatformError(422, "page and page_size must be integers.") from None
        events = session.scalars(
            query.order_by(SecurityEvent.created_at.desc())
            .offset((page - 1) * page_size).limit(page_size)
        ).all()
        return {
            "events": [event_dict(e) for e in events],
            "total": total, "page": page, "page_size": page_size,
        }


@router.get("/organizations/{org_id}/events/export")
def export_events(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id, ROLE_ANALYST)
        events = session.scalars(
            select(SecurityEvent).where(SecurityEvent.organization_id == org.id)
            .order_by(SecurityEvent.created_at.desc()).limit(5000)
        ).all()
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["event_id", "timestamp_utc", "application_id", "direction",
                         "score", "severity", "action", "categories", "policy_version"])
        for e in events:
            writer.writerow([e.id, _iso(e.created_at), e.application_id or "", e.direction,
                             e.score, e.severity, e.action, ";".join(e.categories or []),
                             e.policy_version or ""])
        services.audit(session, actor_id=user.id, org_id=org.id,
                       action="events.exported", target=f"{len(events)} rows")
        session.commit()
    return PlainTextResponse(
        buffer.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=promptfirewall-events.csv"},
    )


@router.get("/organizations/{org_id}/analytics")
def analytics(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        try:
            days = min(90, max(1, int(request.query_params.get("days", 7))))
        except ValueError:
            raise services.PlatformError(422, "days must be an integer.") from None
        return services.org_analytics(
            session, org, days=days, app_id=request.query_params.get("application_id")
        )


@router.get("/organizations/{org_id}/usage")
def usage(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        plan = services.get_org_plan(session, org)
        since = services.month_start()
        per_app = session.execute(
            select(UsageRecord.application_id, UsageRecord.kind, func.count())
            .where(UsageRecord.organization_id == org.id, UsageRecord.created_at >= since)
            .group_by(UsageRecord.application_id, UsageRecord.kind)
        ).all()
        apps = {a.id: a.name for a in session.scalars(
            select(Application).where(Application.organization_id == org.id)).all()}
        return {
            "plan": {
                "code": plan.code, "name": plan.name,
                "monthly_scan_limit": plan.monthly_scan_limit,
                "monthly_gateway_limit": plan.monthly_gateway_limit,
                "max_applications": plan.max_applications,
                "max_members": plan.max_members,
            } if plan else None,
            "period_start": since.isoformat(),
            "totals": {
                "scans": services.usage_count(session, org.id, "scan"),
                "gateway": services.usage_count(session, org.id, "gateway"),
                "rate_limited": services.usage_count(session, org.id, "rate_limited"),
                "errors": services.usage_count(session, org.id, "error"),
            },
            "per_application": [
                {"application_id": app_id, "application_name": apps.get(app_id, "—"),
                 "kind": kind, "count": count}
                for app_id, kind, count in per_app
            ],
        }


@router.get("/organizations/{org_id}/overview")
def overview(request: Request, org_id: str, user: User = Depends(current_user)):
    platform = request.app.state.platform
    with platform.session() as session:
        org, _ = services.require_membership(session, user, org_id)
        data = services.org_analytics(session, org, days=7)
        recent = session.scalars(
            select(SecurityEvent).where(SecurityEvent.organization_id == org.id)
            .order_by(SecurityEvent.created_at.desc()).limit(10)
        ).all()
        data["recent_events"] = [event_dict(e) for e in recent]
        data["organization"] = org_dict(org)
        return data
