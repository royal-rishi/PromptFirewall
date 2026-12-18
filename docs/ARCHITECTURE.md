# PromptFirewall Architecture

## Design goals

1. **Explainable decisions** — every verdict can be traced to named rules with framework mappings; no black-box scoring.
2. **Fail-closed** — anything flagged, held or blocked never reaches the protected app; processed text is withheld (`null`) for those actions.
3. **Privacy by construction** — audit storage has no column for raw text, so prompts/secrets *cannot* be persisted by accident.
4. **Local-first** — loopback bind, zero external calls, zero CDN assets; the whole system runs offline on a student laptop.
5. **Config-driven detection** — rules live in JSON, reviewed and tuned without code changes.

## ASCII data-flow diagram

```text
                        ┌──────────────────────────────────────────────┐
  User / Client ───────▶│  FastAPI gateway (app/main.py)               │
  (dashboard, CLI,      │  · Host-header allow-list                    │
   curl, simulator)     │  · 64 KiB body cap → 413                     │
                        │  · JSON-only POST → 415                      │
                        │  · cross-origin POST → 403                   │
                        │  · security headers + CSP self-only          │
                        └───────────────┬──────────────────────────────┘
                                        │ validated request (Pydantic, extra=forbid)
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  Scanner pipeline (services/scanner.py)      │
                        │                                              │
                        │  1. validate_text   length 1–8000, non-blank │
                        │  2. normalize       NFKC · strip invisible · │
                        │                     homoglyph + leet folding │
                        │  3. detect          25 JSON rules +          │
                        │                     base64/hex decode check  │
                        │  4. mask            email/phone/PAN/keys/    │
                        │                     cards/JWT/IP/URL-creds   │
                        │  5. score           per-category caps → 0–100│
                        │  6. decide          allow/mask/flag/hold/    │
                        │                     block (+ overrides)      │
                        └───────┬──────────────────────┬───────────────┘
                       allow/mask│              flag/hold/block
                                ▼                      ▼
                        ┌───────────────┐      ┌───────────────────────┐
                        │ Demo assistant│      │ Withheld (fail-closed)│
                        │ (synthetic,   │      │ processed_text = null │
                        │  canned)      │      └───────────────────────┘
                        └───────┬───────┘
                                │ output scan (echo + leakage)
                                ▼
                             Response

  Every scan ──▶ AuditService ──▶ SQLite audit_events
                                  (ts, direction, score, severity,
                                   action, categories, counts ONLY)
                                        │
                                        ▼
                        Dashboard analytics · logs API · evaluation
```

## Mermaid: system architecture

```mermaid
flowchart TB
    subgraph Clients
        DASH[Dashboard<br/>vanilla HTML/CSS/JS]
        CLI[CLI<br/>python -m app.cli]
        SIM[Demo simulator<br/>scripts/demo_simulator.py]
    end
    subgraph Gateway["FastAPI gateway"]
        MW[Security middleware<br/>body cap · origin · headers]
        API[Routers<br/>scan · demo · logs · analytics · meta]
    end
    subgraph Engine["Detection engine (app/security)"]
        NORM[normalizer]
        DET[injection_detector<br/>config/detection_rules.json]
        MASK[sensitive_data]
        RISK[risk_engine]
        POL[policy_engine]
        OVAL[output_validator]
    end
    subgraph Services
        SCAN[scanner]
        AUDIT[audit_service]
        DEMO[demo_service]
        EVAL[evaluation]
    end
    DB[(SQLite<br/>metadata only)]
    DATA[data/<br/>samples + 60-sample dataset]

    DASH --> MW
    CLI --> SCAN
    SIM --> MW
    MW --> API --> SCAN
    SCAN --> NORM --> DET --> MASK --> RISK --> POL
    SCAN --> OVAL
    SCAN --> AUDIT --> DB
    API --> DEMO --> SCAN
    API --> EVAL --> DATA
    API --> AUDIT
```

## Mermaid: detection lifecycle (sequence)

```mermaid
sequenceDiagram
    actor User
    participant API as API + middleware
    participant Scanner
    participant Detector
    participant Masker
    participant Policy
    participant Audit as SQLite audit

    User->>API: POST /api/scan {text}
    API->>API: body cap, content-type, origin checks
    API->>Scanner: scan(text, direction=input)
    Scanner->>Scanner: validate (1–8000 chars, non-blank)
    Scanner->>Detector: detect(text)
    Detector->>Detector: normalize (NFKC, homoglyphs, leetspeak)
    Detector->>Detector: match 25 rules; decode base64/hex blobs
    Detector-->>Scanner: findings (rule ids, weights — no raw text)
    Scanner->>Masker: mask_sensitive_data(text)
    Masker-->>Scanner: masked text + kinds/counts
    Scanner->>Policy: score (capped) + findings + sensitive
    Policy-->>Scanner: action + reasons
    Scanner->>Audit: record metadata only
    Scanner-->>API: ScanResult
    API-->>User: JSON verdict (processed_text only if allow/mask)
```

## Component responsibilities

| Component | File(s) | Responsibility |
|---|---|---|
| Gateway | `app/main.py` | App factory, security middleware (413/415/403, headers, CSP), structured errors, `web/` UI serving (`/` shell + `/web` assets) |
| Config | `app/config.py` | `PF_DB/PF_HOST/PF_PORT/PF_MAX_TEXT/PF_LOG_LEVEL` env settings with safe defaults |
| Schemas | `app/schemas.py` | Pydantic request contracts, unknown fields rejected |
| Normalizer | `app/security/normalizer.py` | NFKC, invisible/control stripping, homoglyph + leetspeak folding (matching only) |
| Detector | `app/security/injection_detector.py` | JSON rule matching, deduplication, base64/hex decode-and-rescan |
| Masker | `app/security/sensitive_data.py` | Ordered masking patterns; Luhn-validated cards; kinds/counts only |
| Risk | `app/security/risk_engine.py` | Category-capped 0–100 score + severity band + confidence note |
| Policy | `app/security/policy_engine.py` | Bands 30/60/80, explicit-block + mask overrides, reasons |
| Validators | `app/security/input_validator.py`, `output_validator.py` | Length/type checks; output echo-phrase detection |
| Scanner | `app/services/scanner.py` | Pipeline orchestration; withholds text for flag/hold/block |
| Audit | `app/services/audit_service.py` | Metadata-only inserts, filtered/paginated queries, analytics aggregates |
| Demo | `app/services/demo_service.py` | Synthetic canned assistant; runs only on allow/mask; output re-scanned |
| Demo control | `app/services/demo_control.py` | v2.0.0: 8-act simulation, seed, confirm-gated reset for the Demo Control view |
| Evaluation | `app/services/evaluation.py` | Dataset runner; TP/FP/TN/FN, precision/recall/F1/accuracy, per-category |
| CLI | `app/cli.py` | Terminal scans with policy exit codes, evaluate/simulate/rules |
| Web UI | `web/` (`index.html`, `css/`, `js/` ES modules) | Six hash-routed views (Overview, Scan, Events, Rules, Evaluation, Demo Control), drawer/toasts, SVG charts — `textContent`-only rendering, no build step (see UI_UX.md) |

## Key design decisions

- **Rules in JSON, not code.** Security reviewers can read, diff and tune detection without touching Python; each rule carries OWASP LLM + MITRE mapping and remediation text, which the API and dashboard surface verbatim.
- **Two matching variants.** The detector matches the normalized text and its leetspeak-folded twin, merging hits by rule ID — one rule set covers both spellings.
- **Decode-then-rescan.** Base64/hex candidates are decoded with a 4 KiB cap inside try/except; nothing decoded is executed or stored. A benign blob only raises the low-weight "blob present" rule; attack keywords in the decoded payload raise the high-weight EE-002.
- **Category caps.** Score = Σ per-category contributions, where a category contributes `max + 0.3 × Σ(others)`, capped at 90; total capped at 100. Repetition of one rule is deduplicated before scoring.
- **Masking order matters.** Structured secrets (JWT, API keys, labeled secrets) mask before contact data, and the Aadhaar pattern carries a lookahead so it cannot consume the first 12 digits of a card number (a defect the test suite caught — see TEST_REPORT.md).
- **Audit schema has no text column.** Privacy is enforced by the schema, not by developer discipline.
- **Middleware before routing.** Body-size, content-type and origin checks run before any handler, so oversized or cross-origin payloads never reach application code.
- **No external assets.** The web UI's CSP is `default-src 'self'` (no `unsafe-inline`); charts and the gauge are SVG built with presentation attributes, and all API text renders via `textContent`. The app works fully offline, which also makes the demo crash-proof against venue Wi-Fi failures.
- **Frontend as static ES modules.** `web/` is served as-is by FastAPI (`/web` mount + `/` shell); hash routing (`#/overview` … `#/demo`) gives deep links without a server route table or a JS build pipeline, keeping the two-minute student-laptop setup intact.

## v2.1.0 additions (Student Edition)

- **Source-tagged audit:** every audit row carries `source` (`scan`, `demo`, `simulate`, `seed`), threaded from the entry point through `Scanner.scan(..., source=...)` into `AuditService.record`. Legacy databases gain the column via an additive migration (`ALTER TABLE` when missing, default `scan`); analytics exposes per-source counts and scan-vs-demo session totals that reconcile with `/api/logs` filters.
- **Read-only introspection endpoints:** `GET /api/policies` renders thresholds/bands/priority from the same config objects the engine loads (no duplicated constants), and `GET /api/status` runs a real database probe plus a bounded (≤1.5 s) local Ollama probe for the optional Granite helper. Neither endpoint mutates state.
- **Frontend shell:** grouped sidebar + mobile drawer navigation, hash routes with legacy redirects, design-token CSS (`web/css/tokens.css`), accessible chart data tables, and a help dialog — still vanilla ES modules, self-only CSP, `textContent`-only rendering.
