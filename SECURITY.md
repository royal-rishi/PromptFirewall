# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 4.0.x | ✅ |
| 3.0.x | ⚠️ (upgrade to 4.0.x — platform security layer) |
| < 3.0 | ❌ (superseded) |

## Reporting a vulnerability

Please report security issues privately — do not open a public issue with exploit details.

1. Use GitHub's **private vulnerability reporting** (Security tab → "Report a vulnerability") on this repository, or
2. Email the maintainer at the address listed on their GitHub profile with subject `PromptFirewall security report`.

Include: affected version/commit, a minimal reproduction (synthetic payloads only — never real secrets or third-party data), impact assessment, and any suggested fix. You will receive an acknowledgement within 72 hours and a remediation timeline after triage. Coordinated disclosure is appreciated: please allow a fix to ship before public disclosure.

**Scope note:** PromptFirewall is a defensive tool. Reports about detection *bypasses* (novel prompt-injection phrasings that evade the rules) are welcome as regular issues with synthetic examples — they improve the rule pack. Reports about vulnerabilities *in PromptFirewall itself* (XSS in the dashboard, SQL injection, auth bypass of the local gateway, audit-log leakage) are security reports and should use the private channel.

## Security controls implemented in this project

- **Fail-closed policy:** flag/hold/block text is never delivered downstream; processed text is withheld (`null`).
- **Privacy by schema:** the audit database stores metadata only (timestamp, direction, score, severity, action, categories, counts). There is no column for raw text, and findings/logs never contain secret values — verified by automated tests.
- **Input hardening:** 64 KiB body cap enforced while streaming (413), exact `application/json` media type (415), port-aware cross-origin POST rejection (403), Host-header allow-list (`PF_ALLOWED_HOSTS`), Pydantic schemas with `extra="forbid"`, 8,000-char text cap, lone-surrogate/control-character rejection (422), batch cap of 20 with per-item validation.
- **Output hardening:** model-output scanning (echo + leakage), web UI renders all API/user text via `textContent` only (no `innerHTML` sinks; regression-tested), CSP `default-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **Injection-safe data layer:** bound SQL parameters everywhere; SQLi-looking input is covered by tests.
- **Bounded work:** regex quantifiers are bounded and adversarially timed in tests; base64/hex decoding is size-capped (4 KiB), never executes decoded content, and decoded payloads must match instruction-like phrases (not bare keywords) to raise a finding.
- **Safe defaults:** loopback bind, no secrets required, no external network calls, structured logs without request bodies (paths sanitized against log injection), generic 500s without tracebacks, security headers on every response including errors, health endpoint performs a real DB probe (503 when unavailable). Audit-write failures are fail-closed: a scan that cannot be audited returns 500 rather than proceeding unaudited. `PF_DB` is operator-controlled configuration; point it only at paths you trust.
- **Supply chain:** pinned-range dependencies, CI runs `pip-audit` (dependency CVEs), `bandit` (SAST) and `ruff` on every push; Docker image runs as non-root with a read-only filesystem and dropped capabilities.
- **Secrets hygiene:** `.gitignore` blocks `.env`, key material, local databases and logs; test/sample secrets are clearly synthetic (`sk-test-0000…`).

## Deployment guidance

PromptFirewall v4.0.0 ships with authentication, RBAC and tenant isolation, but the default local deployment still binds loopback with demo mode on. For any public deployment: set `PF_DEMO_MODE=0`, provide a strong `PF_SECRET_KEY`, terminate TLS, and follow `deployment.md`. Never expose the local demo configuration to the internet.

## v4.0.0 platform controls

- **Authentication:** PBKDF2-HMAC-SHA256 password hashing (240k iterations, per-password salt), password-strength policy, HMAC-signed expiring sessions (HttpOnly cookie), single-use password-reset tokens, digest-stored invite tokens. Super admin is provisioned from environment variables only — no hardcoded credentials.
- **Authorization:** server-side RBAC (owner/admin/developer/security_analyst/viewer) with owner protection; tenant isolation enforced in the service layer on every organization-owned resource; cross-tenant access returns 404.
- **API keys:** high-entropy `pf_live_` secrets shown once, stored as HMAC-SHA256 digests + prefix; scopes (`scan`/`gateway`), expiry, rotation, revocation, last-used tracking; suspended organizations and disabled applications reject keys immediately.
- **Abuse controls:** per-key + per-IP sliding-window rate limiting, monthly plan quotas, request IDs, consistent error shape.
- **Gateway:** Mode B requires env flag + feature flag + gateway scope + gateway-mode application; provider hosts are loopback-allowlisted (SSRF-safe); scanner/provider failure fails closed.
- **Audit:** administrative actions are audit-logged with sanitized details; security events remain metadata-only across both databases.
- All v1.1.0 audit hardening (streaming body cap, origin/host checks, fail-closed policies, metadata-only audit) is preserved; covered by the 243-test suite including tenant-isolation and secret-leakage tests.

## v2.1.0

No security posture changes: the new endpoints are read-only, the Granite probe is loopback-only with a short timeout and never sends user text, and all v1.1.0 audit hardening (streaming body cap, origin/host checks, fail-closed policies, metadata-only audit) is preserved and covered by the 212-test suite.
