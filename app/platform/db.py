"""Platform database bootstrap (SQLAlchemy, SQLite local-first).

The platform DB is a separate SQLite file from the v3 events store so
the legacy data is never migrated in place. Schema changes ship as
Alembic migrations (alembic/versions) and as Supabase-compatible SQL
(supabase/migrations). Local first-run uses create_all + idempotent
seeds (plans, feature flags, optional env-provisioned super admin).
"""

from __future__ import annotations

import logging
import secrets

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.platform.models import Base, FeatureFlag, Plan, User
from app.platform.security import hash_password

logger = logging.getLogger("promptfirewall.platform")

DEFAULT_PLANS = [
    # code, name, monthly scans, monthly gateway, max apps, max members
    ("free", "Free", 1_000, 0, 3, 5),
    ("developer", "Developer", 25_000, 5_000, 10, 15),
    ("business", "Business", 250_000, 50_000, 50, 50),
    ("enterprise", "Enterprise", 5_000_000, 1_000_000, 500, 500),
]

DEFAULT_FLAGS = [
    ("gateway", False, "Mode B managed AI gateway (also requires PF_GATEWAY_ENABLED)."),
    ("ai_detector", False, "Optional AI-assisted detection (pluggable; off by default)."),
    ("payments", False, "Payment integration (disabled; plan config + quotas only)."),
]


class PlatformDB:
    def __init__(self, db_path, *, secret_key: str = "", superadmin_email: str = "",
                 superadmin_password: str = "") -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(
            f"sqlite:///{db_path}",
            connect_args={"check_same_thread": False},
            pool_pre_ping=True,
        )
        self.session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)
        # Ephemeral dev secret when PF_SECRET_KEY is unset: sessions and
        # API-key digests reset on restart. Production must set the env.
        self.secret_key = secret_key or secrets.token_urlsafe(32)
        self.secret_is_ephemeral = not secret_key
        self._superadmin_email = superadmin_email
        self._superadmin_password = superadmin_password
        self.init_schema()

    def session(self) -> Session:
        return self.session_factory()

    def init_schema(self) -> None:
        Base.metadata.create_all(self.engine)
        with self.session() as session:
            self._seed_plans(session)
            self._seed_flags(session)
            self._provision_superadmin(session)
            session.commit()

    def _seed_plans(self, session: Session) -> None:
        existing = {p.code for p in session.scalars(select(Plan)).all()}
        for code, name, scans, gateway, apps, members in DEFAULT_PLANS:
            if code not in existing:
                session.add(
                    Plan(
                        code=code,
                        name=name,
                        monthly_scan_limit=scans,
                        monthly_gateway_limit=gateway,
                        max_applications=apps,
                        max_members=members,
                    )
                )

    def _seed_flags(self, session: Session) -> None:
        existing = {f.key for f in session.scalars(select(FeatureFlag)).all()}
        for key, enabled, description in DEFAULT_FLAGS:
            if key not in existing:
                session.add(FeatureFlag(key=key, enabled=enabled, description=description))

    def _provision_superadmin(self, session: Session) -> None:
        """Create the platform super admin from env vars, exactly once.

        Runs only when PF_SUPERADMIN_EMAIL + PF_SUPERADMIN_PASSWORD are
        set and no platform admin exists yet. No password is ever
        hardcoded or logged.
        """
        if not self._superadmin_email or not self._superadmin_password:
            return
        admin_exists = session.scalar(
            select(User).where(User.is_platform_admin.is_(True))
        )
        if admin_exists is not None:
            return
        user = session.scalar(select(User).where(User.email == self._superadmin_email))
        if user is None:
            user = User(
                email=self._superadmin_email,
                full_name="Platform Administrator",
                password_hash=hash_password(self._superadmin_password),
                is_platform_admin=True,
                email_verified=True,
            )
            session.add(user)
        else:
            user.is_platform_admin = True
        logger.info("Platform super admin provisioned from environment.")

    def health(self) -> bool:
        try:
            with self.session() as session:
                session.scalar(select(Plan.id).limit(1))
            return True
        except Exception:
            return False
