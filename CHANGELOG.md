# Changelog

All notable changes to PromptFirewall are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/); versions follow [Semantic Versioning](https://semver.org/).

## [4.1.0] - 2026-12-18

Entry-flow and UX polish release. The detection engine, policies and
all API contracts are unchanged.

### Changed
- Entry flow: the site root now opens the public landing page for
  signed-out visitors and the dashboard for signed-in users.
  Protected platform routes redirect to sign-in and return to the
  requested page after login. Public pages (landing, auth, legal)
  render without the dashboard chrome.
- Landing page rebuilt: animated gateway hero, scroll-reveal
  sections, an animated how-it-works flow with decision bands, a
  live demo that runs the real `/api/scan` engine, pricing loaded
  from the live plan catalogue, FAQ accordions and a final CTA.
  All motion respects `prefers-reduced-motion`.
- Dashboard first-run guidance: signed-in users without an
  organization get a clear 4-step setup card on the Overview;
  signed-out visitors get an explicit local-demo-mode banner with
  account CTAs.

### Added
- `GET /api/platform/public/plans` — unauthenticated, read-only plan
  catalogue (names + limits) for the landing pricing section.
- Origin check now trusts `X-Forwarded-Host/Proto/Port` so
  same-origin POSTs work behind TLS-terminating proxies (Railway);
  foreign origins are still rejected. Two regression tests added.

## [4.0.0] - 2026-12-18

AI Security Platform upgrade: the v3.0.0 local security lab becomes a
multi-tenant SaaS platform. The detection engine (25 rules, thresholds
30/60/80, fail-closed, masking, metadata-only logs) and all legacy
endpoints are unchanged; 220 legacy tests still pass.

### Added
- Platform backend (`app/platform/`): SQLAlchemy models (16 tables),
  Alembic migrations, Supabase/Postgres migration SQL (prepared).
- Auth + RBAC: PBKDF2 password hashing, HMAC-signed sessions,
  password reset, roles owner/admin/developer/security_analyst/viewer,
  env-provisioned super admin.
- Organizations, team invitations, applications CRUD, API-key
  lifecycle (once-only secret, scopes, expiry, rotate, revoke).
- Developer API `/api/v1/*`: key auth deriving org/app, per-key + per-IP
  rate limiting, monthly plan quotas, request IDs, consistent errors.
- Policies: presets (Balanced/Strict/Development), validated
  thresholds/categories/masking, atomic versioned publish, rollback,
  synthetic-input preview.
- Gateway Mode B (experimental, flag-gated): input scan → local
  Ollama → output scan, allowlisted loopback hosts, fail-closed.
- Frontend: public product site + legal pages, auth screens,
  resumable onboarding wizard, org switcher, Applications, API Keys,
  Threat Analytics, API Usage, Team, Organization Settings, Plans &
  Limits, Policy Studio, Super Admin portal, Profile; Overview
  organization strip with CSV event export.
- Docs: PRD, architecture, system design, database schema (ER),
  API documentation, threat model, deployment, testing report;
  `render.yaml`, `scripts/sample_client.py`, extended `.env.example`.

### Changed
- Edition label: "Student Edition" → "AI Security Platform" (sidebar
  footer, About, `/api/status` additive platform block).
- 23 new platform tests (auth, RBAC, tenant isolation, key lifecycle,
  rate limiting, quotas, policy versioning, gateway fail-closed,
  secret-leakage checks) → 243 tests total.
- Playwright verification: 38/38 flows, 0 console errors, 0 overflow
  at 360/768/1440; new v4 screenshots.

### Notes
- Payments: plan config + quotas only; integration disabled.
- AI-assisted detection: pluggable interface + status only; Granite
  Guardian not installed, no accuracy claimed.
- Supabase/Render: configuration prepared, not applied.

## [3.0.0] - 2026-12-17

Premium UI/UX redesign ("Cyber Liquid Glass") after the user verified
v2.1.0 on his Windows ARM laptop and judged the UI "AI-generated
looking". Backend security engine, policies and API contracts are
unchanged; backend extensions are additive only.

### Added
- Brand identity: original SVG logo system (shield + code brackets +
  gateway notch), favicons, OG image, hero illustration; `branding.md`.
- Design system `design.md`: Cyber Liquid Glass tokens (dark + light +
  system), locally bundled fonts (Plus Jakarta Sans, Inter, JetBrains
  Mono), glass rules, motion, WCAG 2.2 AA contrast record.
- App shell: floating collapsible glass sidebar (240/72px), mobile
  drawer, breadcrumb topbar, command palette (Ctrl/Cmd+K) with rule
  and category search, Dark/Light/System theme switcher, help dialog.
- Overview → Security Command Center: hero, clickable KPIs →
  pre-filtered Threat Logs, multi-series activity chart (24h/7d) with
  tooltips + data tables, decision donut, threat-intelligence summary.
- Security Playground: split workspace, live 5-stage pipeline, risk
  gauge, category bars, finding drawer, sanitized-output copy.
- Demo Lab: User → Firewall → Demo App three-stage visual; blocked
  requests visibly stop at the firewall.
- Threat Logs: free-text search, sortable columns, richer filters.
- Security Policies: visual threshold scale, band cards, priority
  steps, policy/rules versions.
- API Integration portal: Python/JavaScript/cURL tabs with copy,
  endpoint cards, status-code table, OpenAPI link.
- About view; `docs/SAAS_ROADMAP.md` (spec only); `docs/BEFORE_AFTER.md`.
- Backend (additive): `/api/analytics` `series` + `range=24h|7d`;
  `/api/logs` `q` search + `sort` whitelist; `policy_version` /
  `rules_version` in status and policies.

### Changed
- Version 3.0.0 across API, health and package metadata.
- Test suite: 220 tests (212 + 8 new v3 backend tests); frontend
  static tests updated to the v3 shell/tokens/routes.
- `pytest` dev pin raised to >=9.0 (PYSEC-2026-1845).

### Verified
- Playwright matrix 1920/1440/1366/1024/768/390/360 × 9 views:
  0 console errors, 0 horizontal overflow; 27 interaction flows pass.
- Contrast: all text pairs ≥ 4.5:1 in both themes (see design.md).
- Evaluation unchanged: precision/recall/F1/accuracy 1.0000.

## [2.1.0] — Student Edition (upgrade kit)

### Added
- `GET /api/policies` — read-only thresholds, severity bands, priority order, rule/category counts and masking kinds, all read from the real config files.
- `GET /api/status` — version, engine type, database probe, local-only flag, safe relative storage path, and a genuinely probed local Granite/Ollama status (never fabricated).
- Audit `source` column (`scan`/`demo`/`simulate`/`seed`) with additive migration for existing databases; analytics source/session counts and a `source` filter + `7d` range on `/api/logs`.
- Scan/demo responses now include `event_id` and a `processed` alias (null on deny).
- New Student Edition shell: grouped sidebar (Overview, Playground, Demo Lab, Threat Logs, Policies, API Integration, Settings/About), mobile drawer navigation, help dialog, design-token theme, accessible chart data tables, plain-language decision banners, heuristic risk meter, Demo Lab flow diagram, read-only Policies page, API Integration page with working copy buttons. Legacy routes (`#/scan`, `#/events`, `#/rules`, `#/demo`) redirect to the new views.
- Docs: `docs/requirements.md`, `docs/USER_GUIDE.md`, `docs/upgrade-audit.md`, `docs/upgrade-verification.md`; QA prep expanded to 15 answers.

### Changed
- Version 2.1.0 across API, health and package metadata. Test suite: 212 tests.

## [2.0.0] — 2026-12-17

Multi-view web UI/UX release. Backend engine, policies (30/60/80,
fail-closed), API contracts and v1.1.0 audit hardening are preserved.

### Added
- **Web app (`web/`)** — six hash-routed views (Overview, Scan Playground, Events, Rules, Evaluation, Demo Control) in vanilla ES modules with design tokens, dark SOC theme, severity colour system, accessible drawer/toasts/skeleton states, mobile bottom navigation, and `textContent`-only rendering. FastAPI serves it at `/` + `/web`; the v1 single-page dashboard (`app/templates`, `app/static`) was removed and its purpose migrated.
- **Demo-control endpoints** — `POST /api/demo/simulate` (8-act server-side replay with safe input labels), `POST /api/demo/seed`, `POST /api/demo/reset` (requires `{"confirm": true}`).
- **Event detail + richer filters** — `GET /api/events/{id}`; `/api/logs` gained `severity`, `category` (escaped substring) and `range=today` filters.
- **Analytics `timeline_24h`** — fixed 24 hourly buckets (zero-filled) powering the Overview sparkline; existing keys unchanged.
- `docs/UI_UX.md` design rationale; 8 new real screenshots; 12 new tests (196 total).

### Changed
- Health response now includes `"version": "2.0.0"`; FastAPI app version and package version bumped to 2.0.0.
- Dockerfile copies `web/`; docs (README, API, DEMO_SCRIPT, QA_PREP, SLIDES_OUTLINE, ARCHITECTURE, TEST_REPORT, GITHUB_PUBLISHING) updated to the multi-view UI.

### Fixed (found by Playwright verification)
- Error banner ignored the `hidden` attribute; programmatic view focus drew a full-view ring; long Evaluation category labels truncated; mobile topbar crowded the brand. All fixed and re-verified (0 console errors, 0px overflow at 1440/768/390).

## [1.1.0] — 2026-12-17

Repository-wide audit + fix pass. Full findings with evidence:
[docs/AUDIT_REPORT.md](docs/AUDIT_REPORT.md) (AUD-01…AUD-30). Policy
behaviour (30/60/80, fail-closed) and scan response shapes are unchanged.

### Fixed
- Lone Unicode surrogates / control characters in scan text crashed JSON rendering with an unhandled 500; now a clean 422, and every error response (including 500s and early middleware rejections) carries security headers (AUD-01, AUD-07).
- Decoded-payload detection false-positived on benign base64 ("dance class notes" → hold) via substring keywords; now requires instruction-like phrases with word boundaries (AUD-02).
- Request-body cap now enforced while streaming, so chunked bodies cannot exhaust memory before the 413 check (AUD-03).
- `/api/health` performs a real database probe and returns 503 when the DB is unavailable instead of reporting "ok" on a dead service (AUD-04).
- Email masking regex was quadratic on adversarial text (37 ms at 8000 chars); quantifiers are now RFC-bounded with an `@` guard (AUD-05).
- Routing 404/405 errors used `{"detail": …}` instead of the documented `{"error": …}` (handler was registered for the wrong HTTPException class) (AUD-06).
- Origin check is port-aware; a page on another loopback port can no longer POST (AUD-08).
- Batch endpoint now truly validates per item (type/shape errors return `ok:false` instead of failing the batch) (AUD-09).
- Invalid `PF_*` config fails fast with clear messages; `PF_HOST`/`PF_PORT` are now real via the `python -m app.main` entry point (AUD-10, AUD-11).
- `config/security_policies.json` thresholds are actually loaded (validated), ending config/code drift (AUD-12).
- Rule loading validates ids/weights/severities/patterns with rule-named errors; decode-only rules use an explicit `decode_only` flag instead of a magic id (AUD-13, AUD-14).
- Analytics aggregates categories in SQL (`json_each`) and caps the timeline at 168 hours (AUD-15).
- SQLite connections are explicitly closed with a busy timeout; `list_events` clamps pagination in the service; scanner validates direction (AUD-17…AUD-19).
- Exact `application/json` media-type matching; Swagger UI disabled (CSP-incompatible CDN assets), `/openapi.json` kept; Host allow-list is configurable and returns structured 400s (AUD-20…AUD-22).
- Log-injection sanitization for logged paths; demo-assistant keyword matching uses word boundaries (AUD-23, AUD-24).
- Dashboard: fetch timeouts, refresh race guards, visible data-error status, action-class whitelist, screen-reader score text (AUD-25).
- Evaluation results cached (dataset/rules fingerprint keyed) with validated dataset loading and clean API/CLI errors (AUD-26).
- Docker image no longer bakes in a local SQLite DB; `.dockerignore` added; CI gained a Docker build + healthcheck smoke job (AUD-27).
- Granite review helper refuses credential-named and secret-containing files; simulator/seed fail cleanly (AUD-28, AUD-29).

### Added
- `docs/AUDIT_REPORT.md` — full audit findings by severity with evidence and fix status.
- 46 new tests (184 total): `tests/test_audit_regressions.py` (one per finding) and `tests/test_cli.py` (CLI coverage 0% → 94%; total coverage 81% → 95%).

## [1.0.0] — 2026-12-17

### Added
- Detection engine: 25 JSON-configured rules across 10 categories (instruction override, jailbreak persona, system-prompt extraction, data exfiltration, tool/agent abuse, delimiter injection, encoding evasion, indirect injection, authority impersonation, multilingual/Hinglish), each mapped to OWASP LLM Top 10 and MITRE ATLAS/ATT&CK with remediation guidance.
- Evasion-resistant normalization: NFKC, zero-width/control stripping, Cyrillic/Greek homoglyph folding, leetspeak folding; base64/hex decode-and-rescan with size caps.
- Sensitive-data masking: email, Indian/international phones, Aadhaar-format, PAN, Luhn-validated cards, API-key formats, JWTs, labeled secrets, URL credentials, IPv4 — findings carry kinds/counts only.
- Capped 0–100 risk scoring (per-category caps, deduplication) and fail-closed policy (allow/mask/flag/hold/block) with explicit-block and mask overrides.
- Output scanning with system-prompt echo detection.
- FastAPI service: scan/output/batch/demo/logs/analytics/rules/samples/evaluate/health; hardened middleware (64 KiB cap, JSON-only POST, origin + host checks, CSP/security headers, structured errors).
- Metadata-only SQLite audit log with filtered/paginated queries and analytics aggregates.
- Synthetic fail-closed demo assistant (no real LLM contacted).
- SOC-style dashboard (metrics, severity chart, events, playground, demo runner, evaluation panel) with zero external assets.
- CLI (`scan`, `scan-output`, `evaluate`, `simulate`, `rules`) with policy exit codes.
- 60-sample labeled evaluation dataset + evaluation service (precision/recall/F1/accuracy, per-category).
- Demo simulator (engine + server modes), seed script, optional local-Ollama review helper.
- 138 automated tests (unit + integration + security); GitHub Actions CI (pytest 3.11/3.12, ruff, bandit, pip-audit).
- Docker deployment (non-root, healthcheck, loopback-only compose), Makefile, full docs pack (architecture, threat model, API, setup, demo script, QA prep, slides, troubleshooting, publishing guide, test report) and real dashboard screenshots.

### Fixed (during development, see docs/TEST_REPORT.md)
- DE-001 false positive on benign email-sharing text (tightened to require external destination).
- Aadhaar pattern consuming card-number prefixes (lookahead added).
- Demo benign prompt matching exfiltration rule (phrasing + documented FP class).
- Inconsistent API error shape for HTTPException (unified `{"error": …}`).
- Dashboard SVG `className` assignment crash (use `setAttribute`).
