# PromptFirewall SaaS Roadmap

> **Status update (v4.0.0, 2026-12-18): implemented.** The modules
> specified below now exist in the AI Security Platform: accounts +
> RBAC, organizations, applications, API keys, versioned policies,
> usage quotas, Super Admin, and a flag-gated Mode B gateway — all
> local-first with Supabase/Render configuration prepared. This
> document is kept as the design record; `architecture.md`,
> `system-design.md` and `deployment.md` describe the shipped system
> and the remaining cloud steps (apply deployment, email delivery,
> Redis rate limiting, payments).

## Principles

1. The deterministic local engine stays the core; SaaS adds identity,
   tenancy and operations around it, never a black-box replacement.
2. Fail-closed everywhere: auth, billing and quota failures deny
   traffic rather than allow it.
3. Metadata-only logging remains the default even at scale.

## Future modules (design spec)

| Module | Purpose | Key design points |
|---|---|---|
| Applications | Register protected AI apps | Per-app policy profiles, environments (dev/prod), key rotation |
| API Keys | Authenticate scan calls | Hashed at rest, scoped (scan/logs/admin), expiry, revocation, usage metering |
| Organizations | Multi-tenancy | Tenant isolation at the data layer, per-tenant audit trails |
| Team & RBAC | Roles: Owner, Admin, Analyst, Viewer | Least privilege; Analysts can read logs, only Admins change policy |
| Billing | Plans + usage | Quota enforcement fails closed; invoices never block security logging |
| Super Admin | Platform operations | Break-glass access with full audit, no silent tenant data access |
| Policy Studio | Editable policies | Versioned policy documents, diff + approval workflow, rollback |
| Webhooks | Decision notifications | Signed payloads, retry with backoff, SSRF-safe delivery |
| SSO / SCIM | Enterprise identity | OIDC/SAML, enforced MFA for privileged roles |

## Security prerequisites (before any public deployment)

- Authentication + authorization on every endpoint (the lab has none
  by design and binds to loopback only).
- TLS everywhere; HSTS; secure cookie/session handling.
- Rate limiting and abuse controls per key/tenant.
- Tenant isolation tests; cross-tenant access must be impossible by
  construction, not by convention.
- Secrets management (no keys in config files), audit-log integrity
  protection, backup/restore drills.
- Independent security review + penetration test; dependency and
  container scanning in CI.
- Data-protection review (what metadata is stored, retention,
  regional residency) before handling any real customer traffic.

## Non-goals for the Student Edition

No accounts, no billing, no remote calls, no telemetry. The lab
remains local-first, deterministic and fully offline-capable.
