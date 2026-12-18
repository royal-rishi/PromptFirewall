# Upgrade Verification — v2.0.0 → v2.1.0 (Student Edition)

Date: 2026-12-17 · Environment: x86_64 Ubuntu 24.04.5 LTS, Python
3.12.3, Chromium via Playwright (`~/workspace/tools/qa-venv`).
Baseline before upgrade: 196 tests passing (see
[upgrade-audit.md](upgrade-audit.md)). Reversible backup:
`~/workspace/promptfirewall-backup-v2.0.0/` (98 files).

## Commands run and actual results

| Check | Command | Result |
|---|---|---|
| Test suite | `.venv/bin/python -m pytest -q` | **212 passed** (196 baseline + 16 new in `tests/test_v21_upgrade.py`), 0 failures |
| Lint | `.venv/bin/python -m ruff check app tests scripts` | All checks passed |
| SAST | `.venv/bin/python -m bandit -r app -q` | Exit 0, no findings (B310 on the Ollama probe suppressed with justification: scheme restricted to http(s), operator-configured loopback URL, never user input) |
| Dependency audit | `.venv/bin/python -m pip_audit -r requirements.txt` | No known vulnerabilities found |
| Evaluation | `.venv/bin/python -m app.cli evaluate` | Precision/Recall/F1/Accuracy **1.0000** (TP=35 FP=0 TN=25 FN=0; synthetic co-developed set — internal consistency, not field performance) |
| Browser E2E | Playwright script (66 checks) | **66/66 passed** — see below |
| JS syntax | `node --check` on every `web/js/**/*.js` | Clean |

## Playwright results (real Chromium, live server)

- **1440 px:** all 8 views (overview, playground, demo-lab,
  threat-logs, policies, api, settings, evaluation) — 0 console
  errors, 0 px horizontal overflow.
- **768 px:** overview, playground, threat-logs, policies — 0
  overflow (tablet icon rail).
- **390 px / 360 px:** overview, playground, demo-lab, settings —
  0 overflow; mobile drawer opens, focus moves into nav, Esc
  closes and focus returns to the hamburger, nav links navigate.
- **Flows verified:** getting-started CTA loads sample **without**
  submitting → Analyze → BLOCK (banner, heuristic label, event #
  chip, **no copy button**, no processed text) → finding drawer
  opens, Esc closes → masked sample (**copy button present**,
  secret not echoed) → Demo Lab denied flow shows assistant step
  **skipped** → 8-act simulation feed completes → Threat Logs
  block filter + 7d range + event drawer (Source row) + pagination
  total → Policies 4 threshold cards + scale + 4 priority steps +
  rule search, no save button → API "Copy curl" verified by
  clipboard read-back → Settings shows version 2.1.0 and real
  Granite status → Evaluation shows 1.0000 → legacy `#/scan` and
  `#/events` redirect → Help dialog opens/Esc closes.
- **Screenshots** (`docs/screenshots/`): overview.png,
  playground-blocked.png, playground-masked.png, demo-lab.png,
  threat-logs.png, policies.png, api-integration.png,
  settings.png, evaluation.png, mobile-overview.png,
  mobile-drawer.png, mobile-playground.png — each visually
  inspected; two early captures caught mid-transition/sticky
  artifacts and were recaptured cleanly.

## Live smoke (curl, `python -m app.main` on 127.0.0.1:8000)

- `GET /api/policies` → thresholds `{flag: 30, hold: 60, block: 80}`,
  rule_count 25, read_only true (values read from
  `config/security_policies.json`).
- `GET /api/status` → version 2.1.0; granite
  `{available: true, model: "granite4.2:3b", installed_models:
  ["granite4.2:3b"], reason: "model listed by local Ollama"}` —
  Ollama was restarted on this VM and `/api/tags` verified
  granite4.2:3b (2,244,023,965 bytes, Q4_K_M) before the probe.
- `POST /api/scan` (injection) → `block`, score 100,
  `event_id 114`, `processed: null`.
- `GET /api/logs?source=nope` → 422 (structured validation error).
- `GET /api/analytics` → sources `{demo: 5, scan: 6, seed: 40,
  simulate: 8}`, sessions `{scan_events: 6, demo_sessions: 53}`,
  total 59 — per-source counts sum to the total.
- Seed/reset verified: `POST /api/demo/reset {"confirm": true}` →
  55 deleted; `POST /api/demo/seed` → 43 seeded.

## Failures found and fixed during the upgrade

1. Legacy-DB migration test failed: `idx_audit_source` was created
   in the base schema before the `source` column existed on old
   databases ("no such column: source"). Fixed by creating the
   index inside `_migrate()` after the column is added.
2. Ruff: 3 findings (two long lines, S310 urlopen). Fixed by
   wrapping lines and restricting the probe to http(s) URLs with a
   justified suppression; bandit B310 likewise justified.
3. E2E: 2 assertions failed on case (badges render uppercase via
   CSS `text-transform`, so `innerText` differs). UI was correct;
   assertions made case-insensitive; rerun 66/66.
4. Screenshots: full-page captures showed the sticky header
   mid-image and one drawer capture was mid-transition. Recaptured
   as viewport shots after settling.

## Final acceptance table

| Item | Verdict | Evidence |
|---|---|---|
| FR01 Overview scan/demo distinction + zero state | PASS | Session chips + KPI breakdown; E2E; reconciliation test |
| FR02 Playground tabs/samples/counter/validation/keyboard | PASS | E2E CTA + analyze flows |
| FR03 Results: action/score/severity/rules/explanations | PASS | E2E blocked/masked; event_id test |
| FR04 Configured-indicator detection, no ML claim | PASS | 25 rules; Settings "rule-based" |
| FR05 Masking; blocked input never echoed | PASS | E2E secret-not-echoed |
| FR06 Policies from real config, read-only | PASS | Config-equality tests; E2E no-save |
| FR07 Demo Lab flow with skipped steps | PASS | E2E denied-flow checks |
| FR08 Threat Logs filters/pagination/detail | PASS | Filter tests; E2E drawer |
| FR09 Analytics series + distribution, UTC | PASS | Chart + data-table E2E checks |
| FR10 API docs with working copy controls | PASS | Clipboard read-back E2E |
| FR11 Settings with checked Granite status | PASS | Monkeypatched false/true tests + live probe |
| FR12 Granite script preserved, verified tag | PASS | Script untouched; live tag granite4.2:3b |
| FR13 Navigation + keyboard + mobile drawer | PASS | E2E drawer/focus/redirect checks |
| Design: tokens/shell/sidebar/header | PASS | Token test; screenshots inspected |
| Design: Overview screen | PASS | overview.png |
| Design: Playground screen | PASS | playground-blocked/masked.png |
| Design: Demo Lab screen | PASS | demo-lab.png |
| Design: Threat Logs screen | PASS | threat-logs.png |
| Design: Policies screen | PASS | policies.png |
| Design: API Integration screen | PASS | api-integration.png |
| Design: Settings screen | PASS | settings.png |
| Design: mobile drawer | PASS | mobile-drawer.png |
| Audited hardening preserved (body cap, origin/host, CSP, metadata-only, fail-closed) | PASS | Full suite incl. audit regression tests; 0 console/CSP errors in E2E |

## Unverified / honest limits

- **Docker image build:** not run (no Docker on this VM); Dockerfile
  syntax-validated only. CI builds the image on push.
- **Windows ARM64 (Snapdragon laptop):** untested; dependencies are
  pure-Python/ARM64-wheel, verified on x86_64 Linux only. The test
  suite is the acceptance check on the laptop.
- **Evaluation 1.0000** is measured on a synthetic set co-developed
  with the rules — internal consistency, not real-world detection
  rates.
- Granite availability reflects this VM's Ollama at verification
  time; on other machines the Settings probe reports whatever it
  actually finds.
