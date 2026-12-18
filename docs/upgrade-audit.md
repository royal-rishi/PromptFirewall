# PromptFirewall — Upgrade Audit (v2.0.0 → v2.1.0 Student Edition)

Audit date: 2026-12-17. Method: full source read of the v2.0.0 repository,
route inventory from decorators, baseline test run, and requirement-by-
requirement comparison against the upgrade kit (`PRD.md`, `design.md`,
`master-prompt.md`). A reversible backup of the pre-upgrade tree was made at
`~/workspace/promptfirewall-backup-v2.0.0/` (98 files, venv/caches/DBs excluded).

## 1. Actual stack (verified in code)

- Python 3.12.3 (local), FastAPI + Pydantic, stdlib `sqlite3` (WAL,
  busy_timeout, parameterized queries), vanilla ES-module frontend in `web/`
  served by FastAPI under `/web` with the shell at `/`. No build step, no CDN.
- Detection: 25 JSON-configured rules (`config/detection_rules.json`) across
  10 categories, normalizer (NFKC, zero-width stripping, homoglyph + leetspeak
  folding, base64/hex decode-and-rescan), sensitive-data masking
  (email/phone/Aadhaar-format/PAN/Luhn card/API keys/JWT/labeled secrets),
  capped heuristic risk score, fail-closed policy (flag 30 / hold 60 /
  block 80, explicit-block overrides), thresholds loaded and validated from
  `config/security_policies.json`.
- HTTP hardening (from the v1.1.0 audit, re-verified present): streaming
  64 KiB body cap (413), exact JSON media type (415), port-aware same-origin
  POST check (403), Host allow-list (400), security headers incl. self-only
  CSP on every response including errors, structured `{"error": …}` bodies,
  log-injection sanitization, metadata-only audit (no raw prompts/secrets).
- Audit storage: `audit_events` (id, ts_utc, direction, score, severity,
  action, categories JSON, finding_count, sensitive_count) with indexes on
  ts/action. No `source` column yet — see FR01 gap.
- Optional Granite helper: `scripts/granite_review.py` (local Ollama,
  default model `granite4.2:3b`, refuses secret-shaped files). Ollama was
  not running at audit start; started locally and `/api/tags` verified
  `granite4.2:3b` present (2.24 GB, Q4_K_M).

## 2. Routes present in v2.0.0 (from decorators)

| Method | Path | Notes |
|---|---|---|
| GET | `/` | Web app shell (`web/index.html`) |
| GET | `/api/health` | Real DB probe, 503 when DB down; reports version 2.0.0 |
| GET | `/api/rules` | 25-rule catalogue (patterns stay server-side) |
| GET | `/api/samples` | Synthetic playground samples |
| GET | `/api/evaluate` | Labeled-dataset metrics (cached) |
| GET | `/api/logs` | Filters: action/direction/severity/min_score/category/range(today\|all), pagination |
| GET | `/api/events/{event_id}` | Single-event metadata, structured 404 |
| GET | `/api/analytics` | Totals, actions, severities, directions, categories, timeline + timeline_24h |
| POST | `/api/scan`, `/api/scan/output`, `/api/scan/batch` | Batch ≤20, per-item independence |
| POST | `/api/demo` | Synthetic assistant, fail-closed, output scanned |
| POST | `/api/demo/simulate`, `/api/demo/seed`, `/api/demo/reset` | Reset requires `{"confirm": true}` |
| GET | `/openapi.json` | Machine-readable schema (Swagger UI intentionally off, CSP) |

Missing vs PRD §5: read-only `/api/policies` and `/api/status` endpoints;
scan responses carry `severity` + safe `findings` but no `event_id` and no
`processed` alias; analytics cannot distinguish scan events from demo
sessions (no `source` dimension); logs lack a 7-day date range and a source
filter.

## 3. Baseline test results (before any upgrade edit)

- Command: `.venv/bin/python -m pytest -q` → **196 passed, exit 0**
  (36% / 73% / 100% progress lines; 196 dots).
- Evaluation (from v2.0.0 verification, to be re-run after changes):
  precision/recall/F1/accuracy 1.0000 on the co-developed 60-sample
  synthetic set (internal-consistency caveat documented).
- Ruff, Bandit, pip-audit were clean at v2.0.0 delivery; re-run in Phase 4.

## 4. FR01–FR13 gap analysis (honest status at v2.0.0)

| ID | Requirement | Status | Evidence / gap |
|---|---|---|---|
| FR01 | Overview counters + scan-vs-demo distinction + honest zero state | **PARTIAL** | Real counters exist (actions/severities/timeline_24h) and zero-state renders, but events have no `source`, so scan vs demo/simulate/seed cannot be distinguished. Design §4 wants 4 cards (Total/Allowed/Masked/Prevented+breakdown); v2.0.0 shows 6 KPI cards. |
| FR02 | Playground tabs, sample selector, counter, clear/scan, validation, keyboard | **PARTIAL** | Tabs + counter + Ctrl+Enter + validation exist; samples are grouped chips, not the required native `<select>` dropdown (normal/suspicious/synthetic credential). Layout is not the specified 48/52 split. |
| FR03 | Results: action, heuristic score, severity, rule IDs, explanations, redacted output only when permitted | **PASS** (minor) | Decision banner, gauge, findings drawer with explanations, processed text only on allow/mask; findings never echo secrets. Missing: "heuristic, not a probability" label next to meter per design wording; copy button label must be "Copy sanitized text". |
| FR04 | Detection of configured indicators; no ML claim | **PASS** | 25 rules incl. override/jailbreak/extraction/encoded/indirect/Hinglish; docs state rule-based limits. |
| FR05 | Masking; never echo blocked input | **PASS** | Masking kinds verified by tests; denied scans return `processed_text: null`. |
| FR06 | Policies from actual config, read-only, no fake save | **PARTIAL** | Rules view reads `/api/rules`; thresholds are only shown as static text ("flag 30 · hold 60 · block 80") in the sidebar, not from a policies endpoint; no threshold cards/scale/priority explanation screen. |
| FR07 | Demo lab flow with forwarding visibility | **PARTIAL** | Demo works and is fail-closed, but there is no Request → Input scan → Policy → Assistant → Output scan flow visualization with skipped-step marking; title/copy differ from spec. |
| FR08 | Event history: pagination, filters incl. date, safe detail | **PARTIAL** | Pagination + action/direction/severity/category filters + detail drawer + CSV exist; date filter is only today/all (spec: today / last 7 days / all); no source filter; columns lack event ID prominence per spec table. |
| FR09 | Analytics: real time series + distribution, empty vs unavailable, UTC labeled | **PARTIAL** | timeline_24h + severity bars are real; charts lack accessible data tables; empty vs API-down states exist but need spec-exact treatment on the new Overview. |
| FR10 | Integration docs with working copy controls | **MISSING** (UI) | `docs/API.md` exists, but there is no API Integration screen with method badges, schema, copyable curl/Python, error-code table. |
| FR11 | Settings/About with actually-checked Granite status | **MISSING** (UI) | No Settings screen; no `/api/status`; Granite availability never checked by the app. |
| FR12 | Granite review script preserved, verified tag, no secrets | **PASS** | Script present, default tag `granite4.2:3b`, secret-refusal verified in v1.1.0 audit; tag now verified against local Ollama `/api/tags`. |
| FR13 | Navigation: 7 named destinations, keyboard + mobile | **PARTIAL** | v2.0.0 has Overview/Scan/Events/Rules/Evaluation/Demo with sidebar + mobile bottom-nav. Spec wants grouped sidebar (Workspace/Security/Developer/Settings), routes Playground/Demo Lab/Threat Logs/Policies/API Integration/Settings, tablet collapse, mobile accessible drawer (not bottom-nav), Help link, Student Edition footer with status dot. |

## 5. UI problems vs design.md (v2.0.0)

- Tokens differ from spec §2 (v2.0.0: bg #0a0f1a, accent teal #2dd4bf,
  mask violet #c4b5fd, radius 14px, sidebar 238px). Spec: canvas #080D16,
  surface #111A29, elevated #192538, border #304057, text #F1F5F9,
  muted #A8B6CA, primary #78B8FF, success #52D6A0, mask #8BB9FF,
  warning #F5C66A, hold #FDB08A, danger #FF8792; sidebar 236px; radius 16/10.
- Brand mark is a "PF" text chip, not the specified shield-with-prompt-
  brackets SVG logo. Nav icons are Unicode glyphs, not local SVG icons.
- Header lacks page title + Help link; shows Refresh + version tag instead.
  No Student Edition footer; no local status dot tied to a status endpoint.
- Mobile uses bottom navigation; spec requires an accessible drawer
  (hamburger, backdrop, Esc, focus trap + return). Tablet collapse behavior
  needs the spec treatment.
- Overview: 6 KPI cards instead of 4 spec cards; no decision-distribution
  chart with accessible data table; no getting-started card that loads a
  sample into Playground without submitting; recent-events "View all" exists
  implicitly via nav only.
- Playground: no native sample `<select>`; result lacks the spec decision
  banner wording and heuristic label; copy button label differs.
- Demo: no flow visualization; title is "Demo Control", spec: "See the
  firewall in action".
- Events: filter set and table columns differ from spec; no 7-day range.
- No Policies, API Integration, or Settings screens at all.
- Evaluation view exists (extra beyond PRD nav) — keep reachable per task
  brief (section/route linked from Overview).

## 6. Security review (upgrade-relevant)

No critical issues found post-v1.1.0 audit; the hardening listed in §1 is
present in code and covered by regression tests. Upgrade must preserve:
streaming body cap, origin/host checks, CSP self-only (new UI must use
external local scripts/styles and SVG presentation attributes — no inline
handlers/styles that would need `unsafe-inline`), safe DOM rendering
(textContent only), metadata-only audit (new `source` column stores only an
enum), fail-closed policies, structured errors without submitted text.
New surface to protect: `/api/policies` and `/api/status` are read-only GETs;
the Granite probe must use a short timeout and never block or leak internals;
storage path in `/api/status` must be relative/safe.

## 7. Proposed changes (implemented in Phases 1–3)

Backend (additive):
1. `source` column migration (scan/demo/simulate/seed), threaded through
   scanner/demo/simulate/seed; analytics `sources` + `sessions` counts;
   `/api/logs?source=` filter; date range `7d`.
2. `event_id` (+ `processed` alias) in scan/demo responses.
3. `GET /api/policies` from real config (thresholds, bands, priority order,
   explicit-block rules, rule/category counts, masking kinds).
4. `GET /api/status` (version 2.1.0, engine, rules, DB probe, local-only,
   relative storage path, live Granite check with ≤1.5 s timeout).
5. Version bump to 2.1.0 (Student Edition) across app/health/pyproject.

Frontend (design.md precise): new tokens, grouped sidebar shell with
Student Edition footer + status dot, header with page title/engine pill/Help,
tablet collapse, mobile drawer nav, routes
`#/overview|playground|demo-lab|threat-logs|policies|api|settings`
(+ `#/evaluation` retained, linked from Overview; legacy routes redirect),
spec Overview (4 cards, line chart + distribution with data tables,
getting-started CTA), spec Playground (48/52, native select, decision
banner, heuristic meter, copy-sanitized only on allow/mask), Demo Lab flow
visualization + 8-act simulation/seed/reset, Threat Logs spec filters/table,
read-only Policies, API Integration with working copy buttons, Settings/About
with real Granite status. Every button functional; loading/empty/error
states; aria-live; ≥44 px targets; never color-alone.

Tests/docs: new tests for policies/status/event_id/source migration/filters/
frontend statics; docs updated (requirements.md FR01–FR13, USER_GUIDE,
UI_UX aligned to design tokens, DEMO_SCRIPT new view names, QA_PREP to 15
answers, CHANGELOG 2.1.0, upgrade-verification with acceptance table).
