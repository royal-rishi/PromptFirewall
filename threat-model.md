# PromptFirewall — Threat Model (v4.0.0)

Companion to `docs/THREAT_MODEL.md` (engine-level STRIDE analysis).
This document covers the v4 multi-tenant platform surface.

## Assets

- Account credentials (password hashes), session tokens.
- API keys (digests), organization data, policies.
- Security-event metadata (sensitive by aggregation).
- Availability of the scanning API.

## Threats & mitigations

| Threat | Mitigation (implemented) |
|---|---|
| Prompt injection / jailbreak against customer AI | 25-rule engine, fail-closed policy, output scanning |
| Sensitive-data leakage via prompts or AI replies | Masking (score-independent); masking-disabled policies escalate to flag |
| Cross-tenant data access | Service-layer membership checks on every org resource; 404 (no oracle); A-vs-B isolation tests |
| API-key theft from DB leak | HMAC-SHA256 digests + prefix only; secrets shown once; rotate/revoke |
| Credential stuffing / weak passwords | PBKDF2 240k iterations, strength policy, constant-time compare |
| Session forgery | HMAC-signed expiring tokens; HttpOnly cookie; secret from env |
| Reset/invite token abuse | Signed, expiring, single-use (reset) / digest-stored (invite) |
| Privilege escalation (viewer → admin actions) | Server-side RBAC on every route; owner protection; key-management grant |
| Suspended tenant keeps scanning | Key auth checks org status + app status on every call |
| Quota/rate abuse | Per-key + per-IP sliding-window limits; monthly plan quotas; 429s |
| SSRF via gateway provider URL | Loopback host allowlist only; timeouts; non-streaming |
| Provider/scanner failure leaks raw text | Gateway fails closed (403/503), never forwards unscanned text |
| Oversized / malformed payloads | 64 KiB streaming body cap (413), strict media-type + schema validation (422) |
| XSS via prompt text in console | `textContent`-only rendering; zero `innerHTML` sinks (regression-tested) |
| Log leakage | Metadata-only events; audit details sanitized; no request-body logging |
| Demo mode left on in production | Explicit `PF_DEMO_MODE`; deployment checklist requires `0`; status endpoint exposes the flag |

## Residual risks (honest)

- Rule-based detection can be evaded by novel phrasings; scores are
  heuristics, not probabilities.
- In-memory rate limiting is per-process; multi-instance deployments
  need the Redis-backed limiter (interface prepared).
- Local SQLite has no row-level security; cloud deployments should
  enable Supabase RLS as defense-in-depth behind the service layer.
- No email verification delivery in this edition (accounts are marked
  verified locally; production needs an email provider).

## Out of scope

- Protecting the customer AI provider itself.
- Endpoint compromise of the user's browser or server.
- Physical/host security of self-hosted deployments.
