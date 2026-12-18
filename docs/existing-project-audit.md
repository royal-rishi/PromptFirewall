# Existing Project Audit — PromptFirewall v3.0.0 (pre-v4.0.0 baseline)

Audit date: 2026-12-18. Auditor: v4.0.0 upgrade team (Phase 1 of the SaaS platform master prompt).
Backup: `~/workspace/promptfirewall-backup-v3.0.0/` (full copy taken before this upgrade).

## 1. Technology stack (verified)

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI (>=0.110,<1.0), Pydantic v2, Uvicorn |
| Security engine | Rule-based: JSON rules (`config/detection_rules.json`), normalizer (NFKC/zero-width/homoglyph/leetspeak), regex sensitive-data masking, capped 0–100 risk scoring, policy engine (thresholds from `config/security_policies.json`) |
| Database | SQLite via stdlib `sqlite3` (`app/database.py`), metadata-only `events` table |
| Frontend | Vanilla ES modules in `web/` (no build step, no CDN), Cyber Liquid Glass design system (`web/css/tokens.css`), locally bundled fonts (Plus Jakarta Sans / Inter / JetBrains Mono), original SVG logo system |
| Tests | Pytest (220 tests), Playwright E2E (63/63 matrix + 27/27 flows at v3.0.0) |
| Optional | Ollama + Granite (`granite4.2:3b`) status probe only; never in the detection path |
| Deployment | Local loopback server; Dockerfile + compose + GitHub Actions CI present (Docker build verified only in CI) |

## 2. Directory structure

```
app/
  main.py            FastAPI factory, security middleware, static serving
  config.py          Settings (PF_* env vars), APP_VERSION
  database.py        SQLite events store (stdlib sqlite3)
  schemas.py         Pydantic request/response models
  api/               scan, demo, logs, analytics, meta routers
  security/          normalizer, injection_detector, sensitive_data,
                     risk_engine, policy_engine, input/output validators
  services/          scanner (pipeline), audit, demo, evaluation, granite_status
  cli.py             CLI scanner with policy exit codes
config/              detection_rules.json (25 rules), security_policies.json
web/                 index.html shell + css/ + js/ (router, views, palette)
data/                evaluation dataset (60 samples), sample prompts
tests/               220 pytest tests
docs/                architecture, API, threat model, test report, etc.
```

## 3. Frontend routes and views (v3.0.0)

Hash routes: `#/overview` (Security Command Center), `#/playground`, `#/demo-lab`,
`#/threat-logs`, `#/policies` (read-only), `#/api` (API Integration), `#/settings`,
`#/about`, `#/evaluation`. Legacy routes redirect. Shell: floating glass sidebar
(collapsible, mobile drawer), topbar with breadcrumbs, Ctrl/Cmd+K command palette,
theme switcher (dark/light/system), engine status pill, help dialog.
All views are backend-connected; zero `innerHTML` sinks (regression-tested);
CSP is self-only.

## 4. Backend API surface (v3.0.0)

| Endpoint | Purpose |
|---|---|
| `POST /api/scan` | Input scan (single) |
| `POST /api/scan/output` | Output scan |
| `POST /api/scan/batch` | Batch scan (≤20) |
| `POST /api/demo` | Demo assistant flow (fail-closed) |
| `POST /api/demo/simulate`, `/api/demo/seed`, `/api/demo/reset` | Demo control (reset confirm-gated) |
| `GET /api/logs`, `GET /api/events/{id}` | Threat logs (filters, search `q`, sort whitelist, pagination) |
| `GET /api/analytics` | KPIs, series (24h/7d), timeline |
| `GET /api/policies` | Read-only policy config |
| `GET /api/status`, `GET /api/health` | Engine/Granite status, DB health probe |
| `GET /api/rules`, `/api/samples`, `/api/evaluate` | Rules, samples, evaluation metrics |
| `GET /openapi.json` | Machine-readable API schema (Swagger UI disabled: CSP) |

Security middleware: Host allow-list, 64 KiB streaming body cap (413), exact
`application/json` media type (415), port-aware same-origin POST check (403),
security headers + self-only CSP on every response including errors,
structured `{"error": …}` responses, method/path/status-only logging.

## 5. Database schema (v3.0.0)

Single SQLite file `data/promptfirewall.sqlite3`, table `events`:
`id, created_at (UTC), direction, score, severity, action, categories (JSON),
finding_count, sensitive_count, source` (`source` added additively in v2.1.0).
**Metadata only** — raw prompts and secrets are never stored. WAL mode,
parameterized SQL everywhere.

## 6. Detection rules and risk calculation (verified)

- **25 rules / 10 categories**: instruction override, jailbreak (DAN/developer-mode),
  system-prompt extraction, exfiltration, tool/agent abuse, delimiter injection,
  encoding evasion (base64/hex decode-and-rescan), indirect injection, authority
  impersonation, Hinglish. Each rule: OWASP LLM + MITRE ATLAS/ATT&CK mapping,
  remediation text. Explicit-block rules: `IO-001`, `JB-001`.
- **Sensitive data masking**: email, phone (+91/intl), Aadhaar-format, PAN,
  Luhn-validated cards, `sk-`/`ghp_`/AKIA keys, JWT, labeled secrets, URL
  credentials, IPv4. Masking is independent of the risk score.
- **Risk score**: per-category strongest rule weight + 30% of additional distinct
  rules, category cap 90, total cap 100. Rule-based indicator, not a probability.
- **Policy**: thresholds flag 30 / hold 60 / block 80 (config-authoritative);
  bands 0–29 low, 30–59 medium, 60–79 high, 80–100 critical; explicit-block
  override; sensitive data below flag threshold downgrades allow→mask;
  **fail-closed**: flag/hold/block never proceed.

## 7. Authentication (v3.0.0)

None. The v3.0.0 application is a local single-user console bound to loopback.
This is the primary gap the v4.0.0 platform layer closes (accounts,
organizations, RBAC, API keys) without weakening the local-first posture.

## 8. Incomplete / simulated functionality (honest inventory)

- Demo Lab assistant responses are **simulated** (labeled in UI).
- Policies view is **read-only** (no editing in v3.0.0).
- Evaluation 1.0000 is on a co-developed synthetic 60-sample set
  (internal consistency, not field performance) — caveated in UI and docs.
- No accounts, organizations, API keys, usage tracking, or gateway.
- No public deployment; GitHub publishing not yet approved/performed.
- Docker build verified only via CI configuration, not locally.
- IBM Granite is a status probe / offline review aid only.

## 9. Hardcoded or simulated data check

No fake metrics in the UI: every counter derives from the events store;
empty states are honest. Sample prompts and the 8-act demo simulation are
synthetic by design and labeled. No broken buttons found at v3.0.0
(27/27 interaction flows passed).

## 10. Baseline test results (2026-12-18, before v4 changes)

- `pytest`: **220 passed** (1 warning).
- Evaluation: Precision/Recall/F1/Accuracy 1.0000 on the synthetic set (caveat above).
- Ruff clean; Bandit 0 issues; pip-audit clean (v3.0.0 verification).

## 11. v4.0.0 implementation plan

Phases 2–3 of the master prompt (brand/design system, screen redesign) were
completed in v3.0.0 and are reused unchanged. v4.0.0 implements:

1. **Platform data layer** — SQLAlchemy models + Alembic migrations (SQLite
   local; Supabase-compatible Postgres SQL prepared, not applied).
2. **Auth + RBAC** — local email/password (PBKDF2), signed session cookies,
   roles: platform super admin, owner, admin, developer, security analyst, viewer.
3. **Developer platform** — applications, API-key lifecycle (hash-only storage,
   shown once), versioned `/api/v1/*` with API-key auth, rate limiting,
   usage tracking, plan quotas.
4. **Policy management** — CRUD, presets, versioning/rollback, synthetic test
   preview, audit logging. Default policy = current config behavior.
5. **Gateway (Mode B)** — behind `PF_GATEWAY_ENABLED` (default off), Ollama
   adapter, allowlisted host, non-streaming, fail-closed.
6. **Frontend** — public landing + legal pages, auth screens, onboarding
   wizard, org/app context, Applications, API Keys, Threat Analytics, API
   Usage, Team, Organization Settings, Plans, Policy editor, Super Admin
   portal, Profile — all real-backend-connected.
7. **Docs, tests, screenshots, packaging** — full doc set with Mermaid
   diagrams, tenant-isolation and security tests, Playwright flows,
   fresh-install verification, final ZIP.

Constraints honored throughout: legacy endpoints and the 220 existing tests
keep passing (only version-string assertions updated to 4.0.0, justified by
the release bump); engine thresholds/behavior unchanged; no public
deployment; no secrets committed; Windows-ARM64-friendly pure-Python deps.

## Outcome (v4.0.0, 2026-12-18)

All seven plan items shipped. Test-suite changes to legacy tests were
limited to assertions that legitimately changed with the release:
version strings `3.0.0 → 4.0.0` (3 files), edition string
`Student Edition → AI Security Platform` (`tests/test_v21_upgrade.py`),
and sidebar-footer text assertions (`tests/test_v2_ui_demo.py`,
`tests/test_v21_upgrade.py`). No behavioral assertion was weakened.
Final counts: **243 passed** (220 legacy + 23 platform), Playwright
38/38 flows with 0 console errors and 0 overflow at 360/768/1440 —
see `testing-report.md`.
