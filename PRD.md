# PromptFirewall — Product Requirements Document (v4.0.0)

## Product summary

**PromptFirewall** is intelligent security infrastructure for AI
applications. It scans prompts and AI responses for injection attacks
and sensitive data, then **allows, masks, flags, holds or blocks**
with an explanation for every decision. Tagline: *Security for the
AI era.* Headline: *Your AI. Protected.*

v4.0.0 turns the v3.0.0 local security lab into a multi-tenant SaaS
platform while preserving the deterministic engine and every legacy
endpoint.

## Users

- **AI application developers** integrating scan-before/after calls
  (Mode A) or routing through the gateway (Mode B).
- **Security analysts** tuning policies and reviewing threat events.
- **Organization owners/admins** managing applications, keys, team
  and quotas.
- **Platform super admin** overseeing tenants, plans and flags.
- **Students/evaluators** running the local lab for demos and viva.

## Functional requirements (status)

| # | Requirement | Status |
|---|---|---|
| FR-01 | Public product site (hero, capabilities, developer example, FAQ, legal pages) | Implemented |
| FR-02 | Registration, login, logout, password reset, profile | Implemented (local auth; Supabase Auth documented as cloud path) |
| FR-03 | Organizations with owner/admin/developer/security_analyst/viewer RBAC | Implemented, server-enforced |
| FR-04 | Team invitations (token-based, expiring, digest-stored) | Implemented (demo token display locally) |
| FR-05 | Applications CRUD + disable/archive + policy assignment | Implemented |
| FR-06 | API keys: generate (shown once), scopes, expiry, rotate, revoke, last-used | Implemented |
| FR-07 | Versioned developer API `/api/v1/*` with key auth, rate limits, quotas, request IDs | Implemented |
| FR-08 | Policies: presets, thresholds, categories, masking, versioning, rollback, preview | Implemented |
| FR-09 | Threat analytics, API usage, plans & limits | Implemented (real backend data) |
| FR-10 | Super Admin portal (aggregate metrics, suspend/restore, plans, flags, audit) | Implemented |
| FR-11 | Gateway Mode B (input scan → provider → output scan, fail-closed) | Implemented behind flags; experimental; local Ollama adapter |
| FR-12 | AI-assisted detection | Interface + status only (Granite Guardian not installed) |
| FR-13 | Payments | Plan config + quotas only; integration disabled |
| FR-14 | Legacy lab console + APIs preserved | Implemented (220 legacy tests green) |
| FR-15 | Cloud deployment (Supabase/Render/Vercel) | Prepared (migrations + blueprint), not applied |

## Non-functional requirements

- **Security:** fail-closed decisions; metadata-only logs; PBKDF2
  password hashing; HMAC-signed sessions; API-key digests; tenant
  isolation in the service layer; CSP self-only; no `innerHTML`
  sinks; 64 KiB body cap; host/origin checks.
- **Performance:** local scans complete in single-digit milliseconds
  (measured `processing_ms` in responses); pure-Python dependencies
  keep Windows ARM64 viable.
- **Accessibility:** WCAG AA contrast in both themes, keyboard
  navigation, focus management, chart data-table alternatives,
  reduced-motion support, 360–1920 responsive layouts.
- **Honesty:** no fabricated metrics, customers, certifications or
  detection claims; synthetic evaluation caveated everywhere.

## Out of scope (this edition)

- Live cloud deployment and payment processing.
- Semantic/ML detection models (interface only).
- Streaming gateway responses.
- Email delivery (reset/invite tokens are demo-displayed locally;
  production requires an email provider — see `deployment.md`).

## Success criteria

A new user can register, create an organization and application,
generate a key, and block a real injection attempt through the API in
under five minutes — verified by the Playwright flow suite
(`testing-report.md`).
