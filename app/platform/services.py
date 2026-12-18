"""Platform service layer: all business rules + tenant authorization.

Every function that touches an organization-owned resource verifies
membership and role server-side. Cross-tenant access returns the same
404 as a missing resource (no existence oracle).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.platform.models import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_DEVELOPER,
    ROLE_OWNER,
    ROLE_RANK,
    ROLE_VIEWER,
    AdminAuditLog,
    ApiKey,
    Application,
    EventFinding,
    FeatureFlag,
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    OrganizationSubscription,
    Plan,
    PolicyVersion,
    SecurityEvent,
    SecurityPolicy,
    UsageRecord,
    User,
)
from app.platform.scan_service import POLICY_PRESETS, default_policy_config, validate_policy_config
from app.platform.security import (
    INVITE_TTL_SECONDS,
    RESET_TTL_SECONDS,
    generate_api_key,
    hash_api_key,
    hash_opaque_token,
    hash_password,
    new_opaque_token,
    validate_password_strength,
    verify_api_key,
    verify_password,
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SLUG_RE = re.compile(r"[^a-z0-9]+")


class PlatformError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def utcnow() -> datetime:
    return datetime.now(UTC)


def aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


# --- Audit -----------------------------------------------------------------

def audit(session: Session, *, actor_id: str | None, org_id: str | None,
          action: str, target: str = "", detail: str = "") -> None:
    session.add(
        AdminAuditLog(
            actor_user_id=actor_id,
            organization_id=org_id,
            action=action,
            target=target[:200],
            detail=detail[:2000],
        )
    )


# --- Auth ------------------------------------------------------------------

def normalize_email(email: str) -> str:
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 320:
        raise PlatformError(422, "Enter a valid email address.")
    return email


def register_user(session: Session, *, email: str, password: str, full_name: str) -> User:
    email = normalize_email(email)
    problem = validate_password_strength(password)
    if problem:
        raise PlatformError(422, problem)
    if session.scalar(select(User).where(User.email == email)) is not None:
        raise PlatformError(409, "An account with this email already exists.")
    user = User(
        email=email,
        full_name=(full_name or "").strip()[:200],
        password_hash=hash_password(password),
        email_verified=True,  # local mode: no mail server; verified on signup
    )
    session.add(user)
    session.flush()
    audit(session, actor_id=user.id, org_id=None, action="user.registered", target=email)
    return user


def authenticate_user(session: Session, *, email: str, password: str) -> User:
    email = (email or "").strip().lower()
    user = session.scalar(select(User).where(User.email == email))
    # Constant-shape failure: same message for unknown email / bad password.
    if user is None or not verify_password(password, user.password_hash):
        raise PlatformError(401, "Invalid email or password.")
    if not user.is_active:
        raise PlatformError(403, "This account is disabled.")
    return user


def start_password_reset(session: Session, secret: str, email: str) -> str | None:
    """Create a reset token; returns the token only if the user exists.

    Callers must not reveal existence: the route always answers 200 and
    only surfaces the token in local demo mode.
    """
    email = (email or "").strip().lower()
    user = session.scalar(select(User).where(User.email == email))
    if user is None:
        return None
    token = new_opaque_token()
    user.reset_token_hash = hash_opaque_token(secret, token)
    user.reset_token_expires_at = utcnow() + timedelta(seconds=RESET_TTL_SECONDS)
    session.flush()
    return token


def complete_password_reset(session: Session, secret: str, *, token: str, new_password: str) -> None:
    problem = validate_password_strength(new_password)
    if problem:
        raise PlatformError(422, problem)
    digest = hash_opaque_token(secret, token)
    user = session.scalar(select(User).where(User.reset_token_hash == digest))
    expires = aware(user.reset_token_expires_at) if user else None
    if user is None or expires is None or expires < utcnow():
        raise PlatformError(400, "This reset link is invalid or has expired.")
    user.password_hash = hash_password(new_password)
    user.reset_token_hash = None
    user.reset_token_expires_at = None
    audit(session, actor_id=user.id, org_id=None, action="user.password_reset", target=user.email)
    session.flush()


def change_password(session: Session, user: User, *, current: str, new: str) -> None:
    if not verify_password(current, user.password_hash):
        raise PlatformError(401, "Current password is incorrect.")
    problem = validate_password_strength(new)
    if problem:
        raise PlatformError(422, problem)
    user.password_hash = hash_password(new)
    audit(session, actor_id=user.id, org_id=None, action="user.password_changed", target=user.email)
    session.flush()


# --- Organizations & membership ---------------------------------------------

def _unique_slug(session: Session, name: str) -> str:
    base = SLUG_RE.sub("-", name.lower()).strip("-")[:80] or "organization"
    slug = base
    counter = 2
    while session.scalar(select(Organization).where(Organization.slug == slug)) is not None:
        slug = f"{base}-{counter}"
        counter += 1
    return slug


def get_membership(session: Session, user: User, org_id: str) -> OrganizationMember | None:
    return session.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == org_id,
            OrganizationMember.user_id == user.id,
        )
    )


def require_membership(session: Session, user: User, org_id: str,
                       min_role: str = ROLE_VIEWER) -> tuple[Organization, OrganizationMember]:
    """Tenant gate: org must exist, user must be a member with enough rank."""
    org = session.get(Organization, org_id)
    member = get_membership(session, user, org_id) if org else None
    if org is None or member is None:
        raise PlatformError(404, "Organization not found.")
    if ROLE_RANK[member.role] < ROLE_RANK[min_role]:
        raise PlatformError(403, "You do not have permission for this action.")
    return org, member


def create_organization(session: Session, user: User, *, name: str) -> Organization:
    name = (name or "").strip()
    if not (2 <= len(name) <= 200):
        raise PlatformError(422, "Organization name must be 2–200 characters.")
    org = Organization(name=name, slug=_unique_slug(session, name))
    session.add(org)
    session.flush()
    session.add(
        OrganizationMember(
            organization_id=org.id, user_id=user.id, role=ROLE_OWNER, can_manage_keys=True
        )
    )
    free_plan = session.scalar(select(Plan).where(Plan.code == "free"))
    if free_plan is not None:
        session.add(OrganizationSubscription(organization_id=org.id, plan_id=free_plan.id))
    policy = create_policy(
        session, org, user, name="Balanced (default)", preset="balanced",
        config=POLICY_PRESETS["balanced"], note="Default policy created with the organization.",
    )
    org.default_policy_id = policy.id
    audit(session, actor_id=user.id, org_id=org.id, action="organization.created", target=org.name)
    session.flush()
    return org


def list_user_organizations(session: Session, user: User) -> list[dict]:
    rows = session.execute(
        select(Organization, OrganizationMember)
        .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
        .where(OrganizationMember.user_id == user.id)
        .order_by(Organization.created_at)
    ).all()
    return [
        {
            "id": org.id, "name": org.name, "slug": org.slug, "status": org.status,
            "role": member.role, "can_manage_keys": member.can_manage_keys,
            "default_policy_id": org.default_policy_id,
            "created_at": aware(org.created_at).isoformat() if org.created_at else None,
        }
        for org, member in rows
    ]


def invite_member(session: Session, secret: str, org: Organization, actor: User,
                  *, email: str, role: str) -> tuple[OrganizationInvitation, str]:
    email = normalize_email(email)
    if role not in (ROLE_ADMIN, ROLE_DEVELOPER, ROLE_ANALYST, ROLE_VIEWER):
        raise PlatformError(422, "Role must be admin, developer, security_analyst or viewer.")
    existing_user = session.scalar(select(User).where(User.email == email))
    if existing_user is not None and get_membership(session, existing_user, org.id) is not None:
        raise PlatformError(409, "This user is already a member of the organization.")
    token = new_opaque_token()
    invite = OrganizationInvitation(
        organization_id=org.id,
        email=email,
        role=role,
        token_hash=hash_opaque_token(secret, token),
        invited_by=actor.id,
        expires_at=utcnow() + timedelta(seconds=INVITE_TTL_SECONDS),
    )
    session.add(invite)
    audit(session, actor_id=actor.id, org_id=org.id, action="member.invited", target=email)
    session.flush()
    return invite, token


def accept_invitation(session: Session, secret: str, user: User, *, token: str) -> Organization:
    digest = hash_opaque_token(secret, token)
    invite = session.scalar(
        select(OrganizationInvitation).where(OrganizationInvitation.token_hash == digest)
    )
    if (
        invite is None
        or invite.status != "pending"
        or aware(invite.expires_at) < utcnow()
        or invite.email != user.email
    ):
        raise PlatformError(400, "This invitation is invalid, expired, or for another email.")
    if get_membership(session, user, invite.organization_id) is None:
        session.add(
            OrganizationMember(
                organization_id=invite.organization_id,
                user_id=user.id,
                role=invite.role,
                can_manage_keys=invite.role in (ROLE_ADMIN,),
            )
        )
    invite.status = "accepted"
    audit(session, actor_id=user.id, org_id=invite.organization_id,
          action="member.joined", target=user.email)
    session.flush()
    return session.get(Organization, invite.organization_id)


def update_member(session: Session, org: Organization, actor_member: OrganizationMember,
                  *, member_id: str, role: str | None, can_manage_keys: bool | None) -> OrganizationMember:
    target = session.get(OrganizationMember, member_id)
    if target is None or target.organization_id != org.id:
        raise PlatformError(404, "Member not found.")
    if target.role == ROLE_OWNER and actor_member.role != ROLE_OWNER:
        raise PlatformError(403, "Only the owner can modify the owner.")
    if role is not None:
        if role not in (ROLE_ADMIN, ROLE_DEVELOPER, ROLE_ANALYST, ROLE_VIEWER, ROLE_OWNER):
            raise PlatformError(422, "Invalid role.")
        if role == ROLE_OWNER and actor_member.role != ROLE_OWNER:
            raise PlatformError(403, "Only the owner can transfer ownership.")
        if target.role == ROLE_OWNER and role != ROLE_OWNER:
            # Keep at least one owner.
            owners = session.scalar(
                select(func.count()).select_from(OrganizationMember).where(
                    OrganizationMember.organization_id == org.id,
                    OrganizationMember.role == ROLE_OWNER,
                )
            )
            if owners <= 1:
                raise PlatformError(409, "The organization must keep at least one owner.")
        target.role = role
    if can_manage_keys is not None:
        target.can_manage_keys = bool(can_manage_keys)
    audit(session, actor_id=actor_member.user_id, org_id=org.id,
          action="member.updated", target=target.user_id)
    session.flush()
    return target


def remove_member(session: Session, org: Organization, actor_member: OrganizationMember,
                  *, member_id: str) -> None:
    target = session.get(OrganizationMember, member_id)
    if target is None or target.organization_id != org.id:
        raise PlatformError(404, "Member not found.")
    if target.role == ROLE_OWNER:
        owners = session.scalar(
            select(func.count()).select_from(OrganizationMember).where(
                OrganizationMember.organization_id == org.id,
                OrganizationMember.role == ROLE_OWNER,
            )
        )
        if owners <= 1:
            raise PlatformError(409, "The organization must keep at least one owner.")
    audit(session, actor_id=actor_member.user_id, org_id=org.id,
          action="member.removed", target=target.user_id)
    session.delete(target)
    session.flush()


# --- Policies ----------------------------------------------------------------

def create_policy(session: Session, org: Organization, actor: User, *, name: str,
                  preset: str, config: dict, note: str = "") -> SecurityPolicy:
    name = (name or "").strip()
    if not (2 <= len(name) <= 200):
        raise PlatformError(422, "Policy name must be 2–200 characters.")
    if preset not in ("balanced", "strict", "development", "custom"):
        raise PlatformError(422, "Preset must be balanced, strict, development or custom.")
    try:
        normalized = validate_policy_config(config)
    except ValueError as exc:
        raise PlatformError(422, str(exc)) from None
    policy = SecurityPolicy(
        organization_id=org.id, name=name, preset=preset, created_by=actor.id
    )
    session.add(policy)
    session.flush()
    session.add(
        PolicyVersion(policy_id=policy.id, version=1, config=normalized,
                      note=note, created_by=actor.id)
    )
    audit(session, actor_id=actor.id, org_id=org.id, action="policy.created", target=name)
    session.flush()
    return policy


def get_policy(session: Session, org: Organization, policy_id: str) -> SecurityPolicy:
    policy = session.get(SecurityPolicy, policy_id)
    if policy is None or policy.organization_id != org.id:
        raise PlatformError(404, "Policy not found.")
    return policy


def publish_policy_version(session: Session, org: Organization, actor: User,
                           policy: SecurityPolicy, *, config: dict, note: str = "") -> PolicyVersion:
    """Atomic publish: new version row + current_version bump in one txn."""
    try:
        normalized = validate_policy_config(config)
    except ValueError as exc:
        raise PlatformError(422, str(exc)) from None
    new_version = policy.current_version + 1
    version = PolicyVersion(
        policy_id=policy.id, version=new_version, config=normalized,
        note=note, created_by=actor.id,
    )
    session.add(version)
    policy.current_version = new_version
    policy.preset = "custom" if normalized not in POLICY_PRESETS.values() else policy.preset
    audit(session, actor_id=actor.id, org_id=org.id, action="policy.published",
          target=f"{policy.name} v{new_version}")
    session.flush()
    return version


def rollback_policy(session: Session, org: Organization, actor: User,
                    policy: SecurityPolicy, *, to_version: int) -> PolicyVersion:
    target = session.scalar(
        select(PolicyVersion).where(
            PolicyVersion.policy_id == policy.id, PolicyVersion.version == to_version
        )
    )
    if target is None:
        raise PlatformError(404, "Policy version not found.")
    return publish_policy_version(
        session, org, actor, policy, config=dict(target.config),
        note=f"Rollback to version {to_version}.",
    )


def current_policy_config(session: Session, policy: SecurityPolicy) -> tuple[dict, int]:
    version = session.scalar(
        select(PolicyVersion).where(
            PolicyVersion.policy_id == policy.id,
            PolicyVersion.version == policy.current_version,
        )
    )
    if version is None:
        return default_policy_config(), 0
    return dict(version.config), version.version


def resolve_app_policy(session: Session, app: Application) -> tuple[dict, int | None]:
    """App policy → org default policy → built-in default."""
    policy_id = app.policy_id
    if not policy_id:
        org = session.get(Organization, app.organization_id)
        policy_id = org.default_policy_id if org else None
    if policy_id:
        policy = session.get(SecurityPolicy, policy_id)
        if policy is not None and policy.organization_id == app.organization_id:
            config, version = current_policy_config(session, policy)
            return config, version
    return default_policy_config(), None


# --- Applications --------------------------------------------------------------

def create_application(session: Session, org: Organization, actor: User, *, name: str,
                       description: str = "", app_type: str = "chatbot",
                       environment: str = "development", website: str = "",
                       integration_mode: str = "api", policy_id: str | None = None) -> Application:
    name = (name or "").strip()
    if not (2 <= len(name) <= 200):
        raise PlatformError(422, "Application name must be 2–200 characters.")
    if environment not in ("development", "testing", "production"):
        raise PlatformError(422, "Environment must be development, testing or production.")
    if integration_mode not in ("api", "gateway"):
        raise PlatformError(422, "Integration mode must be api or gateway.")
    if policy_id:
        get_policy(session, org, policy_id)
    plan = get_org_plan(session, org)
    active_apps = session.scalar(
        select(func.count()).select_from(Application).where(
            Application.organization_id == org.id, Application.status != "archived"
        )
    )
    if plan is not None and active_apps >= plan.max_applications:
        raise PlatformError(409, f"Plan limit reached: {plan.max_applications} applications.")
    app = Application(
        organization_id=org.id, name=name, description=(description or "")[:2000],
        app_type=(app_type or "chatbot")[:60], environment=environment,
        website=(website or "")[:500], integration_mode=integration_mode,
        policy_id=policy_id, created_by=actor.id,
    )
    session.add(app)
    audit(session, actor_id=actor.id, org_id=org.id, action="application.created", target=name)
    session.flush()
    return app


def get_application(session: Session, org: Organization, app_id: str) -> Application:
    app = session.get(Application, app_id)
    if app is None or app.organization_id != org.id:
        raise PlatformError(404, "Application not found.")
    return app


def update_application(session: Session, org: Organization, actor: User, app: Application,
                       **fields) -> Application:
    if "name" in fields and fields["name"] is not None:
        name = str(fields["name"]).strip()
        if not (2 <= len(name) <= 200):
            raise PlatformError(422, "Application name must be 2–200 characters.")
        app.name = name
    if "description" in fields and fields["description"] is not None:
        app.description = str(fields["description"])[:2000]
    if "environment" in fields and fields["environment"] is not None:
        if fields["environment"] not in ("development", "testing", "production"):
            raise PlatformError(422, "Invalid environment.")
        app.environment = fields["environment"]
    if "website" in fields and fields["website"] is not None:
        app.website = str(fields["website"])[:500]
    if "integration_mode" in fields and fields["integration_mode"] is not None:
        if fields["integration_mode"] not in ("api", "gateway"):
            raise PlatformError(422, "Invalid integration mode.")
        app.integration_mode = fields["integration_mode"]
    if "policy_id" in fields:
        if fields["policy_id"]:
            get_policy(session, org, fields["policy_id"])
        app.policy_id = fields["policy_id"] or None
    if "status" in fields and fields["status"] is not None:
        if fields["status"] not in ("active", "disabled", "archived"):
            raise PlatformError(422, "Invalid status.")
        app.status = fields["status"]
    audit(session, actor_id=actor.id, org_id=org.id,
          action="application.updated", target=app.name)
    session.flush()
    return app


# --- API keys -------------------------------------------------------------------

def require_key_permission(member: OrganizationMember) -> None:
    if member.role in (ROLE_OWNER, ROLE_ADMIN) or member.can_manage_keys:
        return
    raise PlatformError(403, "You are not authorized to manage API keys.")


def create_api_key(session: Session, secret: str, org: Organization, actor: User,
                   app: Application, *, name: str = "", scopes: list | None = None,
                   expires_in_days: int | None = None) -> tuple[ApiKey, str]:
    scopes = scopes or ["scan"]
    if not isinstance(scopes, list) or not scopes or any(s not in ("scan", "gateway") for s in scopes):
        raise PlatformError(422, "Scopes must be a non-empty subset of ['scan', 'gateway'].")
    if expires_in_days is not None and not (1 <= int(expires_in_days) <= 3650):
        raise PlatformError(422, "expires_in_days must be between 1 and 3650.")
    full_secret, prefix = generate_api_key()
    key = ApiKey(
        organization_id=org.id,
        application_id=app.id,
        name=(name or "")[:200],
        prefix=prefix,
        key_hash=hash_api_key(secret, full_secret),
        scopes=scopes,
        expires_at=(utcnow() + timedelta(days=int(expires_in_days))) if expires_in_days else None,
        created_by=actor.id,
    )
    session.add(key)
    audit(session, actor_id=actor.id, org_id=org.id, action="api_key.created",
          target=f"{app.name}:{prefix}")
    session.flush()
    return key, full_secret


def revoke_api_key(session: Session, org: Organization, actor: User, key_id: str) -> ApiKey:
    key = session.get(ApiKey, key_id)
    if key is None or key.organization_id != org.id:
        raise PlatformError(404, "API key not found.")
    if key.status != "revoked":
        key.status = "revoked"
        key.revoked_at = utcnow()
        audit(session, actor_id=actor.id, org_id=org.id, action="api_key.revoked",
              target=key.prefix)
    session.flush()
    return key


def rotate_api_key(session: Session, secret: str, org: Organization, actor: User,
                   key_id: str) -> tuple[ApiKey, str]:
    old = revoke_api_key(session, org, actor, key_id)
    app = session.get(Application, old.application_id)
    if app is None:
        raise PlatformError(404, "Application not found.")
    remaining_days = None
    if old.expires_at is not None:
        remaining = (aware(old.expires_at) - utcnow()).days
        remaining_days = max(1, remaining)
    new_key, full_secret = create_api_key(
        session, secret, org, actor, app,
        name=old.name, scopes=list(old.scopes or ["scan"]), expires_in_days=remaining_days,
    )
    audit(session, actor_id=actor.id, org_id=org.id, action="api_key.rotated",
          target=f"{old.prefix} -> {new_key.prefix}")
    return new_key, full_secret


def authenticate_api_key(
    session: Session, secret: str, presented: str
) -> tuple[ApiKey, Application, Organization]:
    """Resolve org/app from the key itself — never from client claims."""
    if not presented or not presented.startswith("pf_live_"):
        raise PlatformError(401, "Invalid API key.")
    prefix = presented[: len("pf_live_") + 8]
    candidates = session.scalars(
        select(ApiKey).where(ApiKey.prefix == prefix, ApiKey.status == "active")
    ).all()
    for key in candidates:
        if verify_api_key(secret, presented, key.key_hash):
            if key.expires_at is not None and aware(key.expires_at) < utcnow():
                raise PlatformError(401, "This API key has expired.")
            app = session.get(Application, key.application_id)
            org = session.get(Organization, key.organization_id)
            if app is None or org is None:
                raise PlatformError(401, "Invalid API key.")
            if org.status == "suspended":
                raise PlatformError(403, "This organization is suspended.")
            if app.status != "active":
                raise PlatformError(403, "This application is not active.")
            key.last_used_at = utcnow()
            session.flush()
            return key, app, org
    raise PlatformError(401, "Invalid API key.")


# --- Usage & plans ---------------------------------------------------------------

def get_org_plan(session: Session, org: Organization) -> Plan | None:
    sub = session.scalar(
        select(OrganizationSubscription).where(
            OrganizationSubscription.organization_id == org.id
        )
    )
    if sub is None:
        return session.scalar(select(Plan).where(Plan.code == "free"))
    return session.get(Plan, sub.plan_id)


def month_start() -> datetime:
    now = utcnow()
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def usage_count(session: Session, org_id: str, kind: str, since: datetime | None = None) -> int:
    since = since or month_start()
    return session.scalar(
        select(func.count()).select_from(UsageRecord).where(
            UsageRecord.organization_id == org_id,
            UsageRecord.kind == kind,
            UsageRecord.created_at >= since,
        )
    ) or 0


def check_quota(session: Session, org: Organization, kind: str) -> None:
    plan = get_org_plan(session, org)
    if plan is None:
        return
    if kind == "scan":
        used = usage_count(session, org.id, "scan") + usage_count(session, org.id, "gateway")
        if used >= plan.monthly_scan_limit:
            raise PlatformError(429, "Monthly scan quota exceeded for this plan.")
    elif kind == "gateway":
        used = usage_count(session, org.id, "gateway")
        if used >= plan.monthly_gateway_limit:
            raise PlatformError(429, "Monthly gateway quota exceeded for this plan.")


def record_usage(session: Session, *, org_id: str, app_id: str | None,
                 key_id: str | None, kind: str, status_code: int = 200) -> None:
    session.add(
        UsageRecord(
            organization_id=org_id, application_id=app_id, api_key_id=key_id,
            kind=kind, status_code=status_code,
        )
    )


# --- Events & analytics ------------------------------------------------------------

def record_platform_event(session: Session, *, org_id: str, app_id: str | None,
                          key_id: str | None, outcome, direction: str,
                          processing_ms: float | None, source: str = "api") -> SecurityEvent:
    result = outcome.result
    event = SecurityEvent(
        organization_id=org_id,
        application_id=app_id,
        api_key_id=key_id,
        direction=direction,
        score=result.risk.score,
        severity=result.risk.severity,
        action=result.decision.action,
        categories=sorted({f.category for f in result.findings}),
        finding_count=len(result.findings),
        sensitive_count=sum(item.count for item in result.sensitive),
        policy_version=outcome.policy_version,
        processing_ms=processing_ms,
        source=source,
    )
    session.add(event)
    session.flush()
    for finding in result.findings:
        session.add(
            EventFinding(
                event_id=event.id, rule_id=finding.rule_id, category=finding.category,
                weight=finding.weight, severity=finding.severity,
            )
        )
    session.flush()
    return event


def org_analytics(session: Session, org: Organization, *, days: int = 7,
                  app_id: str | None = None) -> dict:
    since = utcnow() - timedelta(days=days)
    base = [SecurityEvent.organization_id == org.id, SecurityEvent.created_at >= since]
    if app_id:
        base.append(SecurityEvent.application_id == app_id)

    total = session.scalar(select(func.count()).select_from(SecurityEvent).where(*base)) or 0
    by_action = dict(
        session.execute(
            select(SecurityEvent.action, func.count()).where(*base).group_by(SecurityEvent.action)
        ).all()
    )
    by_direction = dict(
        session.execute(
            select(SecurityEvent.direction, func.count()).where(*base).group_by(SecurityEvent.direction)
        ).all()
    )
    avg_ms = session.scalar(
        select(func.avg(SecurityEvent.processing_ms)).where(*base)
    )
    # Daily series
    events = session.scalars(
        select(SecurityEvent).where(*base).order_by(SecurityEvent.created_at)
    ).all()
    series: dict[str, dict] = {}
    categories: dict[str, int] = {}
    for event in events:
        day = aware(event.created_at).strftime("%Y-%m-%d")
        bucket = series.setdefault(
            day, {"date": day, "allow": 0, "mask": 0, "flag": 0, "hold": 0, "block": 0, "total": 0}
        )
        bucket[event.action] = bucket.get(event.action, 0) + 1
        bucket["total"] += 1
        for category in event.categories or []:
            categories[category] = categories.get(category, 0) + 1
    apps_active = session.scalar(
        select(func.count()).select_from(Application).where(
            Application.organization_id == org.id, Application.status == "active"
        )
    ) or 0
    return {
        "days": days,
        "total_scans": total,
        "by_action": {a: by_action.get(a, 0) for a in ("allow", "mask", "flag", "hold", "block")},
        "by_direction": {"input": by_direction.get("input", 0), "output": by_direction.get("output", 0)},
        "categories": dict(sorted(categories.items(), key=lambda kv: -kv[1])),
        "series": [series[d] for d in sorted(series)],
        "avg_processing_ms": round(float(avg_ms), 2) if avg_ms is not None else None,
        "active_applications": apps_active,
        "usage_this_month": {
            "scans": usage_count(session, org.id, "scan"),
            "gateway": usage_count(session, org.id, "gateway"),
            "rate_limited": usage_count(session, org.id, "rate_limited"),
        },
    }


# --- Super admin -------------------------------------------------------------------

def require_platform_admin(user: User) -> None:
    if not user.is_platform_admin:
        raise PlatformError(403, "Platform administrator access required.")


def platform_overview(session: Session) -> dict:
    orgs = session.scalar(select(func.count()).select_from(Organization)) or 0
    active_orgs = session.scalar(
        select(func.count()).select_from(Organization).where(Organization.status == "active")
    ) or 0
    users = session.scalar(select(func.count()).select_from(User)) or 0
    apps = session.scalar(
        select(func.count()).select_from(Application).where(Application.status == "active")
    ) or 0
    usage = session.scalar(
        select(func.count()).select_from(UsageRecord).where(
            UsageRecord.created_at >= month_start()
        )
    ) or 0
    decisions = dict(
        session.execute(
            select(SecurityEvent.action, func.count()).group_by(SecurityEvent.action)
        ).all()
    )
    return {
        "organizations": orgs,
        "active_organizations": active_orgs,
        "users": users,
        "active_applications": apps,
        "api_usage_this_month": usage,
        "decisions": {a: decisions.get(a, 0) for a in ("allow", "mask", "flag", "hold", "block")},
    }


def set_org_status(session: Session, actor: User, org_id: str, status: str) -> Organization:
    org = session.get(Organization, org_id)
    if org is None:
        raise PlatformError(404, "Organization not found.")
    if status not in ("active", "suspended"):
        raise PlatformError(422, "Status must be active or suspended.")
    org.status = status
    audit(session, actor_id=actor.id, org_id=org.id,
          action=f"organization.{status}", target=org.name)
    session.flush()
    return org


def set_feature_flag(session: Session, actor: User, key: str, enabled: bool) -> FeatureFlag:
    flag = session.scalar(select(FeatureFlag).where(FeatureFlag.key == key))
    if flag is None:
        raise PlatformError(404, "Feature flag not found.")
    flag.enabled = bool(enabled)
    audit(session, actor_id=actor.id, org_id=None, action="feature_flag.updated",
          target=f"{key}={enabled}")
    session.flush()
    return flag
