"""Runtime configuration, loaded from environment variables.

Every setting has a safe local default: the server binds to loopback
only, the database is a local SQLite file, and no secret is required
to run the demo. Override via environment variables (see .env.example).

Invalid values fail fast with a message naming the variable (AUD-10)
instead of a raw ``ValueError`` traceback or a silently broken service.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

# Single source of truth for the release version.
# v4.0.0: SaaS platform upgrade (accounts, organizations, API keys,
# versioned API, policy management, optional gateway). The v3.0.0
# Cyber Liquid Glass UI and the rule engine are carried forward.
APP_VERSION = "4.1.0"
APP_EDITION = "AI Security Platform"

# Host headers accepted by the API (AUD-22). Loopback only by default;
# tests add "testserver" explicitly through Settings.
DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1")

_VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


@dataclass(frozen=True)
class Settings:
    db_path: Path
    host: str
    port: int
    max_text: int
    log_level: str
    max_body_bytes: int = 64 * 1024  # 64 KiB request-body cap
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS
    rules_path: Path = BASE_DIR / "config" / "detection_rules.json"
    policies_path: Path = BASE_DIR / "config" / "security_policies.json"
    dataset_path: Path = BASE_DIR / "data" / "evaluation_dataset.jsonl"
    samples_path: Path = BASE_DIR / "data" / "sample_prompts.json"
    # v2.0.0: the multi-view web UI lives in web/ (source of truth for
    # all frontend assets); FastAPI serves it under /web and at /.
    web_dir: Path = BASE_DIR / "web"
    # Optional local Ollama endpoint used only for the Granite status
    # probe and the offline review script (v2.1.0). Core detection never
    # depends on it.
    ollama_url: str = "http://127.0.0.1:11434"
    granite_model: str = "granite4.2:3b"
    # --- v4.0.0 platform settings -------------------------------------
    # Platform database (accounts/orgs/keys/policies/usage). Separate
    # SQLite file so the v3 events store is never migrated in place.
    platform_db_path: Path = BASE_DIR / "data" / "platform.sqlite3"
    # Secret used to sign session tokens and key API-key digests.
    # Empty means "generate an ephemeral dev secret" (sessions reset on
    # restart); production must set PF_SECRET_KEY.
    secret_key: str = ""
    # Local demo mode: password-reset tokens are returned in the API
    # response (and logged) instead of emailed, and a demo banner is
    # shown. Must be disabled (PF_DEMO_MODE=0) for any public deploy.
    demo_mode: bool = True
    # Mode B gateway (scan -> provider -> scan). Off by default; the
    # only bundled adapter is local Ollama on an allowlisted host.
    gateway_enabled: bool = False
    gateway_model: str = "granite4.2:3b"
    gateway_timeout_seconds: float = 30.0
    # Rate limits (per API key and per client IP, per minute).
    rate_limit_per_minute: int = 120
    # Secure first-run super-admin provisioning (env only, never
    # hardcoded). Applied once when the platform DB has no admin.
    superadmin_email: str = ""
    superadmin_password: str = ""
    # Optional AI-assisted detection (pluggable; disabled by default).
    ai_detector_enabled: bool = False


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}.") from None
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got {value}.")
    return value


def load_settings() -> Settings:
    """Build settings from PF_* environment variables (validated)."""
    db_env = os.environ.get("PF_DB", "").strip()
    db_path = Path(db_env) if db_env else BASE_DIR / "data" / "promptfirewall.sqlite3"
    if not db_path.is_absolute():
        db_path = BASE_DIR / db_path
    db_path = db_path.resolve()

    log_level = os.environ.get("PF_LOG_LEVEL", "INFO").strip().upper() or "INFO"
    if log_level not in _VALID_LOG_LEVELS:
        raise ValueError(
            f"PF_LOG_LEVEL must be one of {_VALID_LOG_LEVELS}, got {log_level!r}."
        )

    hosts_env = os.environ.get("PF_ALLOWED_HOSTS", "").strip()
    if hosts_env:
        allowed_hosts = tuple(
            host.strip().lower() for host in hosts_env.split(",") if host.strip()
        )
        if not allowed_hosts:
            raise ValueError("PF_ALLOWED_HOSTS must list at least one host.")
    else:
        allowed_hosts = DEFAULT_ALLOWED_HOSTS

    ollama_url = os.environ.get("PF_OLLAMA_URL", "http://127.0.0.1:11434").strip()
    if not ollama_url.startswith(("http://", "https://")):
        raise ValueError(f"PF_OLLAMA_URL must start with http:// or https://, got {ollama_url!r}.")
    granite_model = os.environ.get("PF_GRANITE_MODEL", "granite4.2:3b").strip()
    if not granite_model:
        raise ValueError("PF_GRANITE_MODEL must not be empty.")

    def _env_bool(name: str, default: bool) -> bool:
        raw = os.environ.get(name, "").strip().lower()
        if not raw:
            return default
        if raw in ("1", "true", "yes", "on"):
            return True
        if raw in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"{name} must be a boolean (1/0/true/false), got {raw!r}.")

    platform_db_env = os.environ.get("PF_PLATFORM_DB", "").strip()
    platform_db_path = (
        Path(platform_db_env) if platform_db_env else BASE_DIR / "data" / "platform.sqlite3"
    )
    if not platform_db_path.is_absolute():
        platform_db_path = BASE_DIR / platform_db_path
    platform_db_path = platform_db_path.resolve()

    gateway_timeout_raw = os.environ.get("PF_GATEWAY_TIMEOUT", "").strip()
    try:
        gateway_timeout = float(gateway_timeout_raw) if gateway_timeout_raw else 30.0
    except ValueError:
        raise ValueError(f"PF_GATEWAY_TIMEOUT must be a number, got {gateway_timeout_raw!r}.") from None
    if not 1.0 <= gateway_timeout <= 300.0:
        raise ValueError("PF_GATEWAY_TIMEOUT must be between 1 and 300 seconds.")

    return Settings(
        platform_db_path=platform_db_path,
        secret_key=os.environ.get("PF_SECRET_KEY", "").strip(),
        demo_mode=_env_bool("PF_DEMO_MODE", True),
        gateway_enabled=_env_bool("PF_GATEWAY_ENABLED", False),
        gateway_model=os.environ.get("PF_GATEWAY_MODEL", "granite4.2:3b").strip() or "granite4.2:3b",
        gateway_timeout_seconds=gateway_timeout,
        rate_limit_per_minute=_env_int("PF_RATE_LIMIT_PER_MINUTE", 120, minimum=1, maximum=100_000),
        superadmin_email=os.environ.get("PF_SUPERADMIN_EMAIL", "").strip().lower(),
        superadmin_password=os.environ.get("PF_SUPERADMIN_PASSWORD", ""),
        ai_detector_enabled=_env_bool("PF_AI_DETECTOR_ENABLED", False),
        db_path=db_path,
        host=os.environ.get("PF_HOST", "127.0.0.1").strip() or "127.0.0.1",
        port=_env_int("PF_PORT", 8000, minimum=1, maximum=65535),
        max_text=_env_int("PF_MAX_TEXT", 8000, minimum=100, maximum=100_000),
        log_level=log_level,
        allowed_hosts=allowed_hosts,
        ollama_url=ollama_url.rstrip("/"),
        granite_model=granite_model,
    )
