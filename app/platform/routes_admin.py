"""Super Admin portal routes (platform administrators only).

Aggregate visibility only: organization metadata, usage totals, audit
logs, feature flags and system health. No endpoint here exposes
customer API-key secrets, provider credentials or raw prompts (raw
prompts are never stored in the first place).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select

from app.config import APP_VERSION
from app.platform import services
from app.platform.deps import current_user
from app.platform.models import (
    AdminAuditLog,
    Application,
    FeatureFlag,
    Organization,
    OrganizationSubscription,
    Plan,
    SecurityEvent,
    UsageRecord,
    User,
)

router = APIRouter(prefix="/api/platform/admin", tags=["platform-admin"])


def _admin(user: User) -> None:
    services.require_platform_admin(user)


@router.get("/overview")
def overview(request: Request, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        data = services.platform_overview(session)
    data["system"] = {
        "version": APP_VERSION,
        "platform_db_healthy": platform.health(),
        "gateway_enabled": request.app.state.settings.gateway_enabled,
        "demo_mode": request.app.state.settings.demo_mode,
    }
    return data


@router.get("/organizations")
def organizations(request: Request, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        orgs = session.scalars(select(Organization).order_by(Organization.created_at)).all()
        result = []
        for org in orgs:
            plan = services.get_org_plan(session, org)
            result.append(
                {
                    "id": org.id, "name": org.name, "slug": org.slug, "status": org.status,
                    "plan": plan.code if plan else None,
                    "applications": session.scalar(
                        select(func.count()).select_from(Application).where(
                            Application.organization_id == org.id
                        )
                    ) or 0,
                    "scans_this_month": services.usage_count(session, org.id, "scan"),
                    "created_at": services.aware(org.created_at).isoformat() if org.created_at else None,
                }
            )
        return {"organizations": result}


@router.post("/organizations/{org_id}/status")
def set_status(request: Request, org_id: str, body: dict, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        db_user = session.get(User, user.id)
        org = services.set_org_status(session, db_user, org_id, str(body.get("status", "")))
        session.commit()
        return {"organization": {"id": org.id, "status": org.status}}


@router.post("/organizations/{org_id}/plan")
def set_plan(request: Request, org_id: str, body: dict, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        org = session.get(Organization, org_id)
        if org is None:
            raise services.PlatformError(404, "Organization not found.")
        plan = session.scalar(select(Plan).where(Plan.code == str(body.get("plan_code", ""))))
        if plan is None:
            raise services.PlatformError(422, "Unknown plan code.")
        sub = session.scalar(
            select(OrganizationSubscription).where(
                OrganizationSubscription.organization_id == org.id
            )
        )
        if sub is None:
            session.add(OrganizationSubscription(organization_id=org.id, plan_id=plan.id))
        else:
            sub.plan_id = plan.id
        services.audit(session, actor_id=user.id, org_id=org.id,
                       action="organization.plan_changed", target=plan.code)
        session.commit()
        return {"organization": {"id": org.id, "plan": plan.code}}


@router.get("/users")
def users(request: Request, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        rows = session.scalars(select(User).order_by(User.created_at)).all()
        return {
            "users": [
                {
                    "id": u.id, "email": u.email, "full_name": u.full_name,
                    "is_platform_admin": u.is_platform_admin, "is_active": u.is_active,
                    "created_at": services.aware(u.created_at).isoformat() if u.created_at else None,
                }
                for u in rows
            ]
        }


@router.get("/audit-logs")
def audit_logs(request: Request, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        rows = session.scalars(
            select(AdminAuditLog).order_by(AdminAuditLog.created_at.desc()).limit(200)
        ).all()
        return {
            "audit_logs": [
                {
                    "id": r.id, "actor_user_id": r.actor_user_id,
                    "organization_id": r.organization_id, "action": r.action,
                    "target": r.target, "detail": r.detail,
                    "created_at": services.aware(r.created_at).isoformat() if r.created_at else None,
                }
                for r in rows
            ]
        }


@router.get("/feature-flags")
def feature_flags(request: Request, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        flags = session.scalars(select(FeatureFlag).order_by(FeatureFlag.key)).all()
        return {
            "feature_flags": [
                {"key": f.key, "enabled": f.enabled, "description": f.description}
                for f in flags
            ]
        }


@router.post("/feature-flags/{key}")
def set_flag(request: Request, key: str, body: dict, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        db_user = session.get(User, user.id)
        flag = services.set_feature_flag(session, db_user, key, bool(body.get("enabled")))
        session.commit()
        return {"feature_flag": {"key": flag.key, "enabled": flag.enabled}}


@router.get("/plans")
def plans(request: Request, user: User = Depends(current_user)):
    _admin(user)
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


@router.get("/api-monitoring")
def api_monitoring(request: Request, user: User = Depends(current_user)):
    _admin(user)
    platform = request.app.state.platform
    with platform.session() as session:
        since = services.month_start()
        by_kind = dict(
            session.execute(
                select(UsageRecord.kind, func.count())
                .where(UsageRecord.created_at >= since)
                .group_by(UsageRecord.kind)
            ).all()
        )
        decisions = dict(
            session.execute(
                select(SecurityEvent.action, func.count())
                .where(SecurityEvent.created_at >= since)
                .group_by(SecurityEvent.action)
            ).all()
        )
        return {
            "period_start": since.isoformat(),
            "usage_by_kind": by_kind,
            "decisions": {a: decisions.get(a, 0) for a in ("allow", "mask", "flag", "hold", "block")},
        }
