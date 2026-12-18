"""Platform security primitives (stdlib only, Windows-ARM64 friendly).

- Passwords: PBKDF2-HMAC-SHA256 with per-password salt (hashlib).
- Sessions: HMAC-signed, expiring tokens (no JWT dependency).
- API keys: `secrets`-generated high-entropy secrets; only an
  HMAC-SHA256 digest (peppered with the app secret) + prefix stored.
- All secret comparisons use hmac.compare_digest.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

PBKDF2_ITERATIONS = 240_000
SESSION_TTL_SECONDS = 7 * 24 * 3600
RESET_TTL_SECONDS = 3600
INVITE_TTL_SECONDS = 7 * 24 * 3600

API_KEY_PREFIX_LIVE = "pf_live_"


# --- Passwords -----------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate, expected)


def validate_password_strength(password: str) -> str | None:
    """Return an error message, or None when acceptable."""
    if len(password) < 10:
        return "Password must be at least 10 characters long."
    if len(password) > 200:
        return "Password must be at most 200 characters long."
    classes = sum(
        [
            any(ch.islower() for ch in password),
            any(ch.isupper() for ch in password),
            any(ch.isdigit() for ch in password),
            any(not ch.isalnum() for ch in password),
        ]
    )
    if classes < 2:
        return "Password must mix at least two of: lowercase, uppercase, digits, symbols."
    return None


# --- Signed tokens (sessions, reset, invites) ----------------------------

def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_token(secret: str, payload: dict, ttl_seconds: int) -> str:
    body = dict(payload)
    body["exp"] = int(time.time()) + ttl_seconds
    body["iat"] = int(time.time())
    encoded = _b64encode(json.dumps(body, separators=(",", ":")).encode("utf-8"))
    signature = hmac.new(
        secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{encoded}.{_b64encode(signature)}"


def verify_token(secret: str, token: str) -> dict | None:
    try:
        encoded, signature = token.split(".", 1)
        expected = hmac.new(
            secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(_b64decode(signature), expected):
            return None
        payload = json.loads(_b64decode(encoded))
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def hash_opaque_token(secret: str, token: str) -> str:
    """Keyed digest for reset/invite tokens stored in the DB."""
    return hmac.new(
        secret.encode("utf-8"), token.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def new_opaque_token() -> str:
    return secrets.token_urlsafe(32)


# --- API keys --------------------------------------------------------------

def generate_api_key() -> tuple[str, str]:
    """Return (full_secret, prefix). Secret shown once, never stored."""
    body = secrets.token_urlsafe(32)
    secret = f"{API_KEY_PREFIX_LIVE}{body}"
    prefix = secret[: len(API_KEY_PREFIX_LIVE) + 8]
    return secret, prefix


def hash_api_key(secret_key: str, api_secret: str) -> str:
    return hmac.new(
        secret_key.encode("utf-8"), api_secret.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def verify_api_key(secret_key: str, api_secret: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_api_key(secret_key, api_secret), stored_hash)
