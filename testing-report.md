# PromptFirewall — Testing Report (v4.0.0)

All results below are from actual runs on 2026-12-18. Historical
reports: `docs/TEST_REPORT.md` (v1–v3), `docs/AUDIT_REPORT.md`
(v1.1.0 security audit), `docs/upgrade-verification.md` (v2.1.0).

## Test suite

```
python -m pytest -q   →   243 passed
```

- **220 legacy tests** (engine, audit fixes, UI demo, upgrade kit,
  v3 backend) — all green; only version/edition assertions updated
  for the 4.0.0 release.
- **23 new platform tests** (`tests/test_v4_platform.py`):
  - Auth: register/login/logout, password-reset single-use, wrong
    password rejection, session expiry shape.
  - RBAC: viewer cannot manage keys/policies; developer key
    permission grant; owner protection.
  - Tenant isolation: organization A cannot read/modify B's apps,
    keys, policies or events (404).
  - API keys: create-once secret, digest-only storage, rotate kills
    old secret, revoke, expiry, scope enforcement.
  - `/api/v1`: decisions match the legacy engine (block 100 with
    IO-001, mask), oversized requests rejected, rate limiting (429),
    quota exhaustion (429), request IDs present.
  - Policies: versioning, atomic publish, rollback, preview records
    no events, masking-disabled escalates to flag (fail-closed).
  - Gateway: disabled-by-default (503), happy path with mocked
    provider, blocked input never reaches provider, provider failure
    fails closed.
  - Super admin: env provisioning, suspend kills keys, audit log
    entries, no secret leakage in admin responses.
  - Legacy compatibility: all v3 endpoints unchanged.

## Browser verification (Playwright, Chromium)

**38/38 checks passed**, 0 console errors, 0 px horizontal overflow
at 360 / 768 / 1440:

- Landing hero + flow visual; register → onboarding wizard (org →
  app → preset → key shown once → integration → first scan BLOCK 100
  → dashboard).
- Overview org strip with real metrics; Applications create/detail;
  API-key dialog (secret once), rotate/revoke; Playground block;
  Threat Logs render.
- Policy Studio: preset switch, synthetic preview, publish v2,
  version history.
- Threat Analytics, API Usage quota, Plans (current plan badge).
- Team invite (demo token), Organization Settings save, Profile.
- Privacy page; Super Admin login + portal (orgs, flags, health).
- Overflow sweep: overview, applications, api-keys, policy-studio,
  analytics, welcome, login at 768 and 360.

Defects found and fixed during verification: overview/analytics/
usage/admin response-shape mismatches, a team-invite token wiped by
re-render, missing authenticated plans endpoint.

## Migrations

Alembic initial migration applied to a scratch database: all 16
platform tables created. Supabase SQL generated from the same
metadata (not applied — no cloud project).

## Evaluation honesty

Engine evaluation on the built-in synthetic dataset remains
**1.000** (precision/recall/F1) — internal consistency on data
co-developed with the rules, **not** a field detection rate. Stated
in the UI, README and About page.

## Not tested / limitations

- Docker build: verified in CI only (no Docker on the dev VM).
- Windows ARM64: v2.1.0 was user-verified on a Snapdragon X laptop;
  v4.0.0 uses the same pure-Python dependency policy but awaits a
  fresh laptop run.
- Cloud paths (Supabase/Render): configuration reviewed, not applied.
- Gateway against a live Ollama: unit-tested with a mocked provider;
  live provider path exercised via the v3 Granite status probe.
