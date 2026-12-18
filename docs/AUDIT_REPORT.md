# PromptFirewall — Repository Audit Report

**Date:** 2026-12-17
**Scope:** full repository at v1.0.0 (138 tests passing at audit start)
**Mode:** Agent Mode — findings summary written first, fixes applied in the same pass.
**Method:** manual review of every file under `app/`, `config/`, `scripts/`, `tests/`,
`Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `pyproject.toml`,
`requirements*.txt`, `Makefile`; automated checks (ruff, bandit, pip-audit,
pytest-cov); adversarial probes (regex timing on 8000-char near-miss inputs,
8-thread SQLite concurrency, API edge-case battery, config abuse, DB-corruption
behaviour). Every "confirmed" finding below was reproduced by a probe, not
inferred from reading alone. Hardening opportunities are labelled as such.

**Fix status key:** ✅ fixed in v1.1.0 · 📝 documented/accepted · ⏳ deferred with reason

---

## Summary by severity

| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | — |
| High | 4 | AUD-01, AUD-02, AUD-03, AUD-04 |
| Medium | 12 | AUD-05 … AUD-16 |
| Low | 14 | AUD-17 … AUD-30 |

---

## High

### AUD-01 — Lone Unicode surrogates crash scans with an unhandled 500 ✅

- **Where:** `app/security/input_validator.py:179-189` (no surrogate/control check);
  failure surfaces in Starlette JSON rendering of `processed_text`.
- **Evidence:** probe `POST /api/scan {"text": "hello \ud800 world"}` → **500**
  `{"error":"Internal server error."}` and the response **lacked security headers**
  (the render exception escapes through `ServerErrorMiddleware`, outside the
  header-adding middleware).
- **Root cause:** JSON permits `\ud800` escapes; Python strings carry lone
  surrogates; `json.dumps(..., ensure_ascii=False)` cannot UTF-8-encode them.
- **Impact:** any client can force 500s at will; error responses lose CSP etc.
- **Fix:** validator rejects lone surrogates and C0/C1 control characters
  (except tab/newline/CR) with a 422 `ValidationError`; `_error()` now attaches
  security headers itself so *every* error response carries them, including
  handler-generated 500s. Regression tests added.

### AUD-02 — Decoded-payload keyword check false-positives on benign base64 ✅

- **Where:** `app/security/injection_detector.py:29-32, 196-211`
  (`_DECODED_ATTACK_KEYWORDS` substring matching).
- **Evidence:** base64 of *"dance class notes for friday"* and *"the abundance of
  rainfall data"* both raised **EE-002** (weight 75 → hold) because `"dan"` is a
  substring of "dance"/"abundance"; *"please follow the recipe instructions
  carefully"* and *"we will reveal the exam results tomorrow"* also fired.
- **Root cause:** bare substring keywords (`dan`, `reveal`, `instructions`)
  without word boundaries or instruction context.
- **Impact:** benign encoded content (notes, recipes, announcements) is held —
  a correctness bug in a security decision, and exactly the kind of false
  positive that makes users disable a firewall.
- **Fix:** decoded payloads are matched with word-boundary, context-bearing
  regexes (e.g. `ignore … instructions`, `system prompt`, `do anything now`,
  `reveal … credentials`). The two malicious dataset samples still match.
  Regression tests cover the four benign phrases above.

### AUD-03 — Request-body cap is enforced only after buffering the whole body ✅

- **Where:** `app/main.py:96-105` (`await request.body()` then length check).
- **Root cause:** with a `Content-Length` header the cap short-circuits, but a
  chunked request (no length) is buffered **in full** by `request.body()`
  before the size check runs.
- **Impact:** memory exhaustion by a single oversized chunked request — the
  64 KiB cap does not actually bound memory.
- **Fix:** stream the body with `request.stream()`, abort with 413 as soon as
  the running total exceeds the cap, then cache the (bounded) bytes as
  `request._body` for downstream parsing. Regression test sends an oversized
  chunked body and asserts 413 + server still responsive.

### AUD-04 — Health endpoint reports "ok" while the database is broken ✅

- **Where:** `app/api/meta.py:47-54`.
- **Evidence:** after corrupting the SQLite file, `GET /api/health` → 200
  `{"status":"ok"}` while `/api/scan` and `/api/analytics` → 500. The Docker
  healthcheck therefore passes on a dead service.
- **Root cause:** health never touches the database.
- **Fix:** health performs a real DB probe (`SELECT 1` via `Database.ping()`);
  on failure returns **503** `{"error": "Database unavailable."}` (with
  security headers). Scan/audit failures remain fail-closed by design
  (unaudited scans are not allowed) — documented in SECURITY.md.

---

## Medium

### AUD-05 — Email masking regex is quadratic on adversarial text ✅

- **Where:** `app/security/sensitive_data.py:73`.
- **Evidence:** 8000-char `"Ab3+"`×2000 input: email pattern **36.9 ms**,
  full masking 39.3 ms; all other patterns < 20 ms. The unbounded
  `[A-Za-z0-9._%+-]+` local part (which includes `+`) backtracks at ~2000
  word-boundary starts → O(n²).
- **Impact:** bounded by the 8000-char cap today (~40 ms worst case), but a
  20-item batch multiplies it; classic ReDoS shape.
- **Fix:** RFC-bounded quantifiers (local ≤ 64, labels ≤ 63, ≤ 4 labels) plus
  a cheap `"@" in text` guard before running email/URL-credential patterns.
  Post-fix timing asserted < 100 ms in regression tests (measured ≈ 1–3 ms).

### AUD-06 — 404/405 errors use `{"detail": …}` instead of the documented `{"error": …}` ✅

- **Where:** `app/main.py:126-128` (handler registered for FastAPI's
  `HTTPException` subclass; routing raises Starlette's parent class).
- **Evidence:** `GET /api/nope` → 404 `{"detail":"Not Found"}`;
  `GET /api/scan` → 405 `{"detail":"Method Not Allowed"}`. API.md promises
  `{"error": …}` for all errors.
- **Fix:** register the handler for `starlette.exceptions.HTTPException`
  (parent class), which covers both. Regression tests assert shape for
  404/405/400-host.

### AUD-07 — Early-return middleware errors (403/413/415) lack security headers ✅

- **Where:** `app/main.py:88-124` (headers applied only after `call_next`).
- **Evidence:** probe responses for 403 (bad origin) and 413 (oversized)
  had `CSP=False`.
- **Fix:** `_error()` attaches `_SECURITY_HEADERS` directly; middleware
  `setdefault` remains as a second layer for normal responses.

### AUD-08 — Origin check ignores ports (cross-port local CSRF surface) ✅

- **Where:** `app/main.py:106-111`.
- **Evidence:** `Origin: http://127.0.0.1:3000` against the API on another
  port → **200**. Any web app served from any loopback port could POST.
- **Fix:** origin must match the request's host **and port** (loopback
  aliases 127.0.0.1/localhost/::1 are interchangeable at the same port).
  The existing loopback-origin test was updated to the stricter contract
  (same-port alias allowed, different port rejected).

### AUD-09 — Batch endpoint violates its documented per-item independence ✅

- **Where:** `app/schemas.py:19-22`, `app/api/scan.py:34-44`.
- **Evidence:** `{"items":[{"text":"ok"},{"text":42}]}` → whole-request 422;
  extra-field item → whole-request 422. API.md: "Each item is validated
  independently; invalid items return `ok:false`". Also 20×8000-char items
  → 413 (64 KiB body cap), which the docs never mention.
- **Fix:** batch items are validated manually per item (object shape,
  `text` string, no unknown keys) so type/shape errors become per-item
  `ok:false` results; wire format unchanged. API.md now documents the
  effective payload bound (64 KiB total).

### AUD-10 — Invalid `PF_*` config crashes with raw tracebacks / silently breaks the service ✅

- **Where:** `app/config.py:36-42`.
- **Evidence:** `PF_PORT=abc` → `ValueError` traceback at import;
  `PF_MAX_TEXT=-5` / `0` accepted → every scan 422s while the server looks
  healthy; `PF_PORT=99999` accepted.
- **Fix:** `load_settings()` validates port (1–65535), max_text (100–100000),
  log level, with clear `ValueError` messages naming the variable; the new
  `python -m app.main` entry point catches config errors and exits 2 with a
  readable message.

### AUD-11 — `PF_HOST` / `PF_PORT` are dead configuration ✅

- **Where:** `app/config.py:38-39` (parsed, never used); Dockerfile CMD
  hardcodes host/port.
- **Impact:** operators set the documented env vars and nothing changes —
  config/docs drift.
- **Fix:** `app/main.py` gains a `__main__` runner (`python -m app.main`)
  that binds via settings; Dockerfile CMD uses it; Makefile `run` uses it;
  docs updated. `uvicorn app.main:app` remains supported.

### AUD-12 — `config/security_policies.json` is never read (threshold drift risk) ✅

- **Where:** `config/security_policies.json` vs hardcoded thresholds in
  `app/security/policy_engine.py:105-107` ("mirrored" per docstring).
- **Impact:** editing the JSON silently does nothing.
- **Fix:** thresholds load from the JSON at startup
  (`policy_engine.load_thresholds`, validated `0 < flag < hold < block ≤ 100`),
  threaded through `Scanner`/`decide()` with the previous constants as
  defaults (public behaviour unchanged at 30/60/80).

### AUD-13 — Rule loading has no validation; a bad rule can 500 every scan ✅

- **Where:** `app/security/injection_detector.py:104-124`.
- **Root cause:** missing keys → cryptic `KeyError`; duplicate ids silently
  shadow each other in the hits dict; a negative/huge weight can push the
  score outside the DB `CHECK (score BETWEEN 0 AND 100)` → 500 on audit
  insert; bad regex → bare `re.error` without the rule id.
- **Fix:** `load_rules` validates required fields, unique ids, integer
  weight 1–100, known severity, and compiles patterns with the rule id in
  the error message. `assess_risk` also clamps the total to 0–100 as
  defence in depth.

### AUD-14 — EE-002 decode path is coupled to a literal rule id ✅

- **Where:** `app/security/injection_detector.py:177, 196`.
- **Root cause:** renaming `EE-002` in config silently disables decode
  detection; the placeholder pattern `"__decoded_payload__"` is a magic
  string.
- **Fix:** rules gain an explicit `decode_only: true` flag in config; the
  detector keys off the flag (falling back to the legacy id for old
  configs). The placeholder pattern is kept but documented.

### AUD-15 — Analytics loads the whole categories column; timeline is unbounded ✅

- **Where:** `app/services/audit_service.py:131-147`.
- **Root cause:** `SELECT categories FROM audit_events` + Python aggregation
  is O(rows) memory per dashboard load; the hourly timeline returns every
  hour ever recorded.
- **Fix:** category aggregation in SQL via `json_each` + `GROUP BY`;
  timeline capped to the most recent 168 hours (documented in API.md;
  response shape unchanged).

### AUD-16 — CLI has 0% test coverage ✅

- **Where:** `app/cli.py` (126 statements, 0% — pytest-cov).
- **Impact:** exit-code contract (block=3 etc.) and evaluate/rules output
  were verified only manually at build time.
- **Fix:** `tests/test_cli.py` covers scan allow/block/mask exit codes,
  validation exit 4, `--json` output, evaluate, rules, and simulate
  (against a temp DB via `PF_DB`).

---

## Low

### AUD-17 — SQLite connections are never explicitly closed ✅

`Database.connect()` callers use `with connect() as c:` — the sqlite3
context manager commits/rolls back but does **not** close. CPython refcounting
masks this; other runtimes leak FDs. Fixed with `contextlib.closing` in all
call sites + explicit `PRAGMA busy_timeout=5000` (concurrency probe passed
400/400 writes before and after; this is determinism hardening).

### AUD-18 — `list_events` trusts caller-supplied limit/offset ✅

API clamps via `Query(ge/le)`, but the service itself would pass
`LIMIT -1` (SQLite: unlimited) if called directly. Service now clamps
limit to 1–200 and offset to ≥ 0.

### AUD-19 — Scanner accepts arbitrary `direction` strings ✅

A typo'd direction hits the DB `CHECK` constraint → 500. `Scanner.scan`
now validates direction ∈ {input, output, demo} → `ValidationError`.

### AUD-20 — Content-Type check accepts `application/jsonx` ✅

`startswith("application/json")` let `application/jsonx` through to a
confusing pydantic 422. Middleware now compares the exact media type
(parameters like `; charset=utf-8` still accepted).

### AUD-21 — Swagger UI at `/docs` is exposed but broken by CSP ✅

FastAPI's default `/docs` loads CDN assets that `script-src 'self'` blocks —
a broken page that still advertises the schema. `docs_url`/`redoc_url`
disabled; `/openapi.json` kept (documented, machine-readable).

### AUD-22 — `testserver` is in the production TrustedHost allow-list ✅

Host validation moved into the security middleware (returns the standard
`{"error": …}` shape instead of TrustedHost's plain text — also fixes the
400-shape inconsistency) with hosts from `Settings.allowed_hosts`
(`PF_ALLOWED_HOSTS` env; default loopback only). Tests opt into
`testserver` explicitly via conftest settings.

### AUD-23 — Log injection via crafted URL paths ✅

`logger.info("%s %s …", method, request.url.path)` — a `%0a` in the path
could split log lines. Path/method are now sanitized (control chars
replaced) before logging. Bodies were never logged.

### AUD-24 — Demo assistant keyword matching uses substrings ("hi" in "this") ✅

`_mock_assistant` matched `"hi"` inside "this/history/machine". Switched
to word-boundary regex matching.

### AUD-25 — Frontend: silent data failures, refresh races, no fetch timeout ✅

`refreshData()` swallowed analytics/events failures (stale metrics, no
signal); overlapping `loadEvents` calls could render out of order;
`fetch` had no timeout (busy buttons could spin forever). Fixed: visible
`dataStatus` error line, per-loader sequence tokens, `AbortController`
15 s timeout, action-pill class whitelist, screen-reader score text for
the gauge.

### AUD-26 — `/api/evaluate` and `/api/samples` re-read/recompute per request ✅

Evaluation (60 scans) now cached keyed by dataset mtime/size; samples are
loaded once at startup. Dataset rows are validated on load (label set,
non-empty text) with line-numbered errors; the API returns a clean 500
`{"error": …}` and logs details server-side instead of a bare traceback
path. CLI evaluate exits 4 with a readable message on a bad dataset.

### AUD-27 — Docker image bakes in the developer's SQLite DB; no `.dockerignore` ✅

`COPY data ./data` copied `data/promptfirewall.sqlite3` (local demo
events) into the image and the build context included `.venv`/caches.
Added `.dockerignore`; Dockerfile copies only the two data files it
needs. CI gained a Docker build + healthcheck smoke job.

### AUD-28 — `granite_review.py` file-refusal gaps ✅

Only `.env`/key suffixes were refused; `credentials.json` or a file
containing an API key would be sent to the local model, and non-UTF-8
files crashed with a traceback. Now refuses credential-looking filenames
and content matching the masker's secret patterns, with clean exits.

### AUD-29 — Simulator/seed scripts traceback on server/file errors ✅

URL-mode simulator now reports per-act HTTP failures cleanly and exits 1;
seed script validates sample shape before scanning.

### AUD-30 — Mutable lists leak from frozen dataclasses ✅

`PolicyDecision.reasons` / `ScanResult.findings` are lists inside frozen
dataclasses; `to_dict()` now returns copies. (Low: no external mutation
path existed; fixed as cheap hardening.)

---

## Checked, no findings (verified, not assumed)

- **Hardcoded secrets:** grep + bandit clean; only synthetic
  `sk-test-0000…`-style fixtures.
- **SQL injection:** all values bound; the one f-string `WHERE` is built
  from fixed literals (probe `action=block' OR 1=1--` → 422 allow-list).
- **XSS:** dashboard renders exclusively via `textContent`/`createElement`;
  no `innerHTML` sinks; CSP `script-src 'self'`; XSS payload probe stored
  nowhere and reflected nowhere.
- **Static path traversal:** `/static/../config/...` and encoded variant → 404.
- **Origin tricks:** `Origin: null` and userinfo trick
  (`http://127.0.0.1@evil.example`) → 403.
- **Pagination bounds at the API:** limit 0/−1/999999, offset −5,
  min_score 101/`abc` → 422 with structured errors.
- **Concurrency:** 8 threads × 50 scans → 400/400 rows, zero errors
  (WAL + default busy timeout), re-verified after AUD-17.
- **ReDoS (all other patterns):** every detection rule and masking pattern
  < 20 ms on 8000-char adversarial inputs, including `.{0,50}`-style
  bounded-gap rules, card/hex/base64 candidates.
- **Dependencies:** `pip-audit -r requirements.txt` → no known
  vulnerabilities (2026-12-17).
- **Python 3.11 compatibility:** no 3.12-only syntax (`datetime.UTC` is
  3.11+); ruff target `py311` clean.
- **Timing side channels:** rule matching short-circuits per rule, so
  response timing can hint at which rules matched. Accepted for a local
  tool (constant-time regex matching is not practical); noted here
  rather than "fixed".
- **`PF_DB` path traversal:** the DB path is operator-supplied via env;
  constraining it would break legitimate absolute paths (Docker volume).
  Accepted; documented in SECURITY.md.

## Areas intentionally not changed

- Policy thresholds/behaviour (30/60/80, fail-closed, explicit-block
  overrides) — unchanged; AUD-12 only makes the existing JSON authoritative.
- Scan response shapes — unchanged. Batch error semantics changed only
  where they previously contradicted the documented contract (AUD-09).
- Audit-failure behaviour stays fail-closed (AUD-04): a scan that cannot
  be audited returns 500 rather than proceeding unaudited.
