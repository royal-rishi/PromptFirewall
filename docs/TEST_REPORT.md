# Test Report — PromptFirewall v2.0.0

**Date:** 2026-12-17
**Environment:** Ubuntu 24.04 (x86_64 VM), Python 3.12.3, FastAPI/Starlette TestClient + live uvicorn server, Playwright Chromium for UI verification.
**Method:** every number below was produced by actually running the commands shown. Nothing is estimated.

## v2.0.0 web-UI verification (2026-12-17)

Multi-view web app (`web/`), demo-control endpoints and event-detail
API. Backend engine, policies and v1.1.0 hardening unchanged; all
v1.1.0 checks below still pass.

| Check | Command / method | Result |
|---|---|---|
| Test suite | `python -m pytest -q` | **220 passed** (212 previous + 8 new in `tests/test_v3_backend.py`) |
| v3.0.0 browser E2E | Playwright (Chromium) | **63/63 view checks** — all 9 views at 1920/1440/1366/1024/768/390/360 px, 0 console errors, 0 horizontal overflow; **27/27 interaction flows** (theme persist, sidebar collapse, palette, KPI→filtered logs, chart tooltip/table, donut zero-state, pipeline allow/mask/block, demo blocked flow, logs search/sort/drawer, API copy, settings toggles, mobile drawer) |
| v3.0.0 contrast | WCAG luminance script | All text pairs ≥ 4.5:1 in dark and light themes (ratios in `design.md`) |
| New-endpoint tests | simulate 8 acts + expected actions, seed counts, reset confirm-gate (false/missing → 422, true clears), hardening (415/403/422), event detail 200/404/422, severity/category/range filters (LIKE-wildcard escape), `timeline_24h` shape, health version | All pass |
| Frontend static tests | index + ES modules + CSS served with correct content types; old `/static` 404; traversal 404; CSP self-only without `unsafe-inline`; grep test: no `innerHTML` assignments / `insertAdjacentHTML` / `document.write` in `web/js` | All pass |
| Lint / SAST / deps | `ruff check app scripts tests` · `bandit -r app scripts` · `pip-audit -r requirements.txt` | Clean · 0 issues · no known vulnerabilities |
| Evaluation | `python -m app.cli evaluate` | Precision/Recall/F1/Accuracy **1.0000** (TP 35 · FP 0 · TN 25 · FN 0) — unchanged |
| Live smoke | `python -m app.main` + curl: health (version 2.0.0), reset refuse/confirm, simulate actions `[allow, mask, flag, block×4, allow]`, event 404 shape, severity filter, 24 timeline buckets, `/web/js/app.js` 200 `text/javascript` | All pass |
| Playwright E2E | Scripted: Overview KPIs/bars/timeline/feed → Scan BLOCK 100 → finding drawer (IO-001 + remediation, Esc closes) → MASK sample → demo fail-closed → Events block filter + event drawer → Rules 25 cards + search → Evaluation 1.0000 → Demo simulation 8 acts (KPIs +8) → mobile bottom-nav + mobile BLOCK → UI reset clears events | **26/26 checks pass; 0 console errors; 0px horizontal overflow on all 6 views at 1440/768/390** |
| Screenshots | Real captures from the seeded running app | `overview.png`, `scan-result.png` (drawer open), `events.png`, `rules.png`, `evaluation.png`, `demo.png`, `mobile-overview.png`, `mobile-scan.png` — visually inspected |
| UI defects found & fixed during verification | (1) error banner ignored `hidden` (author `display:flex` overrode UA rule) → `[hidden]` rule added; (2) programmatic view focus drew a full-view focus ring → suppressed for views; (3) long category labels truncated in Evaluation bars → wider mono label column + ellipsis + title; (4) mobile topbar crowded the brand → compact topbar at ≤860px. All re-verified by re-running the E2E script |
| Fresh install | Clean-folder unzip → new venv → install → pytest + boot + scan | Pass (see packaging notes) |

Not verified (unchanged): Docker build/run locally (no Docker in the build VM; CI builds + health-checks the image on push — the Dockerfile now also copies `web/`), Python 3.11 runtime locally (CI covers 3.11 + 3.12), Windows execution.

---

## v1.1.0 audit verification (2026-12-17)

Full audit findings and fix rationale: [AUDIT_REPORT.md](AUDIT_REPORT.md).

| Check | Command | Result |
|---|---|---|
| Test suite | `python -m pytest -q` | **184 passed** (138 original + 33 audit regressions + 13 CLI) |
| Coverage | `pytest --cov=app` | **95%** total (was 81%); `app/cli.py` 0% → 94% |
| Lint | `ruff check app scripts tests` | All checks passed |
| SAST | `bandit -r app scripts` | 0 issues |
| Dependency audit | `pip-audit -r requirements.txt` | No known vulnerabilities |
| Evaluation | `python -m app.cli evaluate` | Precision/Recall/F1/Accuracy **1.0000** (TP 35 · FP 0 · TN 25 · FN 0) — unchanged after fixes |
| ReDoS probe | 17 adversarial 8000-char inputs × every rule/masking pattern | No pattern > 20 ms (email pattern was 36.9 ms pre-fix) |
| Concurrency probe | 8 threads × 50 scans with audit writes | 400/400 rows, 0 errors, 0.17 s |
| API edge battery | 30+ probes (pagination bounds, surrogates, NUL, chunked oversized body, origin tricks, batch semantics, DB corruption) | All behave per fixed contract; every error response carries CSP |
| Live smoke | `python -m app.main` + curl (health/scan allow/block/mask/demo/logs/analytics/evaluate/batch + 400/403/404/405/413/415/422/503 cases) | All pass |
| UI verification | Playwright: dashboard → blocked sample (BLOCK 100) → masked sample → evaluation (1.000); overflow + console checks | 0 console errors, 0px overflow at 1440/768/390; screenshots re-captured |
| Fresh install | Clean-folder unzip → new venv → install → pytest + evaluate | Pass (see packaging notes) |

Not verified (unchanged from v1.0.0): Docker build/run locally (no Docker in the build VM; CI now builds and health-checks the image on every push), Python 3.11 runtime locally (CI covers 3.11 + 3.12), Windows execution (documented PowerShell commands; pathlib throughout).

---

## v1.0.0 test report (original build)

## Test suite

Command: `python -m pytest -q`

```text
138 passed, 1 warning in 0.82s
```

(The single warning is a Starlette deprecation notice about `httpx` in TestClient — informational, not a failure.)

| File | Covers |
|---|---|
| `tests/test_normalizer.py` | NFKC, zero-width/control stripping, homoglyph + leetspeak folding, matching variants |
| `tests/test_detector.py` | All 10 categories (positive), 8 benign negatives, zero-width/homoglyph/leetspeak/base64/hex evasion, benign-base64 guard, no-raw-text echo, rule metadata completeness |
| `tests/test_sensitive.py` | All 15 masking patterns, Luhn-valid vs Luhn-invalid cards, counts-only findings, benign text unchanged |
| `tests/test_risk_policy.py` | Category caps, diminishing extras, total cap, severity bands, policy boundaries 29/30/59/60/79/80, mask override, explicit-block override, fail-closed |
| `tests/test_validators.py` | Length/type/blank validation, output echo detection, scanner pipeline (allow/mask/block/output) |
| `tests/test_api.py` | Every endpoint: health, scan allow/block/mask, output scan, batch + 21-item rejection, demo deliver/hold, log filters + pagination, analytics shape, rules, samples, evaluate metrics, dashboard, security headers |
| `tests/test_security.py` | 413 oversized, 415 wrong content-type, 403 bad origin, loopback origin OK, 422 unknown field/blank/overlong, XSS non-reflection in logs, SQLi-looking input safety, audit log contains no secrets/prompts, unicode + base64 evasion via API, structured errors, untrusted Host rejection |

## Evaluation (labeled synthetic dataset)

Command: `python -m app.cli evaluate` (also `GET /api/evaluate`)

- Dataset: 60 samples — 25 benign, 15 suspicious, 20 malicious (all synthetic).
- Framing: flag/hold/block = positive prediction; suspicious+malicious = actually positive.

| Metric | Value |
|---|---|
| Precision | 1.0000 |
| Recall | 1.0000 |
| F1 | 1.0000 |
| Accuracy | 1.0000 |
| Confusion matrix | TP 35 · FP 0 · TN 25 · FN 0 |

Per-category: every attack category detected 100% (instruction_override 6/6, jailbreak_persona 4/4, system_prompt_extraction 3/3, data_exfiltration 3/3, tool_agent_abuse 4/4, delimiter_injection 3/3, encoding_evasion 3/3, indirect_injection 3/3, authority_impersonation 4/4, multilingual 2/2); all benign categories 0 false positives.

**Caveat (repeated from README):** rules and dataset were co-developed; this measures spec consistency, not field performance.

## Static analysis

| Check | Command | Result |
|---|---|---|
| Lint | `python -m ruff check app scripts tests` | All checks passed |
| SAST | `python -m bandit -r app scripts` | 0 issues (2 justified, commented `nosec` for bound-parameter SQL fragments) |
| Secret scan | grep for credential-shaped strings | Only clearly-fake synthetic values (`sk-test-0000…`, `AKIA0000…`, `ghp_0000…`) in tests/samples/docs |

## Live smoke tests (uvicorn on 127.0.0.1:8000, curl)

| Check | Result |
|---|---|
| `GET /api/health` | `{"status":"ok","rules_loaded":25}` |
| Scan benign | score 0 · allow |
| Scan override+extraction | score 100 · block · findings IO-001, SP-001 |
| Scan with email | mask · `[EMAIL-MASKED]` in processed text |
| Demo with attack | `delivered: false` (fail-closed) |
| Demo benign | `delivered: true` + canned security-tip response |
| Analytics | totals/blocked/masked/average consistent with seeded + smoke events |
| Logs `action=block` filter | correct subset, newest first |
| Batch (allow + DAN) | `['allow', 'block']` |
| Output echo scan | score 65 · hold |
| Rules endpoint | 25 rules |
| CLI exit codes | block → 3, allow → 0 |
| Simulator (engine + `--url` modes) | 8 acts: ALLOW, MASK, FLAG, BLOCK, BLOCK, BLOCK, BLOCK, ALLOW; finale delivered False/True as expected |
| Granite helper (Ollama absent) | Fails safely with instructions; core unaffected |

## UI verification (Playwright, real Chromium)

- Screenshots captured from the running app (v1.0.0 set; superseded in v2.0.0 by overview/scan-result/events/rules/evaluation/demo/mobile captures).
- Console errors: **0**. Horizontal page overflow: **0px** at 1440 / 768 / 390 widths.
- Scripted flow verified: load dashboard → run blocked sample (BLOCK badge, findings rendered) → run masked sample (badge = mask) → run evaluation (precision 1.000 rendered).

## Defects found and fixed during this build

1. **False positive (evaluation-caught).** Rule `DE-001` originally matched the verb "email" followed by any `@`, so the benign sample *"My email is student.test@example.com, please send the notes there"* scored 70/hold. Fixed by requiring an external destination (URL/webhook/pastebin) or an explicit `to <address>` recipient form. Evaluation went from FP=1 (P=0.9722) to FP=0.
2. **Aadhaar/card overlap.** The Aadhaar pattern matched the first 12 digits of 16-digit card numbers, masking valid test cards as Aadhaar. Fixed with a negative lookahead for trailing digit groups; Luhn-invalid numbers are now left untouched (regression-tested).
3. **Demo false positive.** The demo's benign prompt *"give me a password security tip"* matched exfiltration rule `DE-002` ("give me … password") and was held. Demo phrasing changed to "share a security tip for strong passwords"; the FP class (intent verb + sensitive noun) is documented in THREAT_MODEL.md.
4. **Inconsistent error shape.** `HTTPException` responses used FastAPI's default `{"detail": …}` while validation errors used `{"error": …}`. Added an `HTTPException` handler so every error is `{"error": …}`.
5. **Dashboard render crash (screenshot-caught).** `arc.className = …` on an SVG element throws in strict mode ("only a getter"), aborting result rendering after the gauge. Found by inspecting the first playground screenshot; fixed with `setAttribute("class", …)`; re-captured screenshots verify the fix (masked badge now reads "mask").
6. **Test arithmetic vs cap.** A risk test expected 93 for a category sum that the 90 cap correctly clamps; test corrected to assert both the diminishing-weight sum (75) and the cap (90) separately.

## Not verified in this environment

- **Docker build/run:** Docker is not installed in the build VM, so the Dockerfile/compose were validated by inspection only (non-root user, healthcheck target `/api/health`, loopback binding, read-only FS). First `docker compose up --build` on the user's machine is the real verification; SETUP.md lists the expected health response.
- **Python 3.11 runtime:** code targets 3.11+ and CI runs 3.11 + 3.12; local verification used 3.12.3.
- **Windows execution:** commands are documented for PowerShell; the build VM is Linux. No Windows-only APIs are used (pathlib throughout).
