# Requirements — PromptFirewall v2.1.0 (Student Edition)

Functional requirements FR01–FR13 from the upgrade-kit PRD, with
acceptance criteria and implementation status. Policy contract:
score 0–29 allow/mask (low), 30–59 flag (medium), 60–79 hold
(high), 80–100 block (critical); explicit-block rules override the
score; only allow/mask proceeds; flag/hold/block never forward;
the score is a heuristic, never a probability.

| ID | Requirement | Acceptance | Status | Evidence |
|---|---|---|---|---|
| FR01 | Overview counters distinguish scan events from demo/simulate/seed sessions; honest zero state | KPI cards + session chips; empty state when 0 events | PASS | `web/js/views/overview.js`; Playwright overview checks; `test_analytics_sources_reconcile_with_logs` |
| FR02 | Playground: Input/Output tabs, sample selector, counter, Clear, Analyze, validation, keyboard shortcut | Native sample select + grouped chips; blank/over-limit blocked client-side; Ctrl+Enter works | PASS | `web/js/views/playground.js`; E2E CTA/analyze flows |
| FR03 | Results show action, heuristic score, severity, rule IDs, explanations, redacted output only when permitted | Decision banner + risk meter labeled "not a probability"; findings cards; no raw secrets | PASS | E2E blocked/masked checks; `test_scan_response_has_event_id_and_processed_alias` |
| FR04 | Detection of configured indicators only; no ML claim | 25 deterministic rules; UI/docs state rule-based | PASS | `config/detection_rules.json`; Settings engine detail |
| FR05 | Masking; never echo blocked input | Masked output only on allow/mask; denied shows explanation, no processed text, no copy button | PASS | E2E "secret not echoed", "no copy button on block" |
| FR06 | Policies from actual config, read-only, no fake save | `/api/policies` values equal config files; no save/edit controls | PASS | `test_policies_thresholds_come_from_config_file`, `test_policies_json_file_matches_endpoint`; E2E no-save check |
| FR07 | Demo Lab flow: input scan → policy → forwarding? → output scan; only allow/mask reaches demo | Flow diagram marks skipped steps on denial; synthetic response labeled | PASS | E2E demo denied-flow checks; `test_demo_response_carries_event_ids` |
| FR08 | Event history: pagination + action/direction/category/date filters + safe detail | UTC table with total count; source + 7d filters; metadata-only drawer | PASS | `test_logs_source_and_7d_filters_validate`; E2E logs filter/drawer |
| FR09 | Analytics: real time series + distribution; empty vs unavailable; UTC labeled | 24h SVG line chart + distribution bars, each with data table; error state distinct | PASS | E2E chart/table checks |
| FR10 | Integration docs with working copy controls | API page copy buttons place real curl/Python on clipboard; error-code table; OpenAPI link | PASS | E2E "copy curl works" (clipboard read-back) |
| FR11 | Settings/About with actually-checked Granite status | `/api/status` probes Ollama ≤1.5 s; false path reports "not reachable" | PASS | `test_status_granite_unreachable_reports_false`, `test_status_granite_available_reports_listed_tag`; live status showed granite4.2:3b |
| FR12 | Granite review script preserved; verified tag; no secrets | `scripts/granite_review.py` unchanged; model tag from live probe | PASS | Script untouched by upgrade; Settings shows probed tag |
| FR13 | Navigation: Overview/Playground/Demo Lab/Threat Logs/Policies/API Integration/Settings; keyboard + mobile | Grouped sidebar; mobile drawer with focus trap/Esc/focus return; legacy routes redirect | PASS | E2E mobile drawer + redirect checks; `test_frontend_routes_and_redirects` |

Non-functional (preserved from v1.1.0 audit): streaming 64 KiB body
cap, Host/Origin checks, self-only CSP, safe DOM rendering,
metadata-only audit, structured errors without submitted text,
fail-closed 30/60/80 thresholds.
