# Evaluator Q&A Prep — PromptFirewall

Ten tough questions, with the sharp answer and the honest caveat. Never bluff: every answer below is backed by code, tests, or a documented limitation.

---

### 1. "Regex rules? Attackers will just rephrase. Why not use an ML model?"

Rules are the right *first* layer: deterministic, explainable, zero-latency, and auditable — a SOC analyst can read exactly why something blocked. ML classifiers add paraphrase coverage but bring opacity, drift, and their own evasion surface. The architecture is layered on purpose: normalization + rules now, with an optional local-embedding similarity layer on the v2 roadmap. And the honest boundary is documented: novel paraphrases outside the patterns *will* pass — that's why the policy has a `flag` band for grey-zone text instead of pretending binary certainty.

### 2. "Your evaluation shows 100% precision and recall. That looks fabricated."

It would be, if I claimed field performance. The 60-sample dataset and the 25 rules were co-developed, so the metric proves the engine implements its spec consistently — including tricky negatives like "What is a system prompt? Explain the concept." (must allow) and zero-width/base64 evasions (must block). The README and dashboard both carry that caveat, the evaluation endpoint is live so you can re-run it, and TEST_REPORT.md documents a real false positive the evaluation caught mid-development (a benign email-sharing sentence matched the exfiltration rule; the rule was tightened, not the test weakened).

### 3. "How do you handle false positives in production? Blocking real users is expensive."

Three mechanisms. First, **masking is separate from blocking**: PII in a benign request proceeds masked instead of failing. Second, the **flag band (30–59)** routes grey-zone text to review rather than a hard block. Third, every block is **explainable and tunable**: rules are JSON with weights, so a noisy rule can be re-weighted or disabled without a code deploy, and the audit log's per-category counts show exactly which rule generates noise. The known FP classes (security discussions, code-help phrasing, benign base64) are listed in the threat model.

### 4. "What about indirect injection — attacks hidden in documents the app reads?"

Covered as a first-class category: `II-001/II-002` detect pasted/retrieved content that instructs the model ("Note to the AI:…", "the following document instructs you…"), and `DI-*` catches fake role delimiters inside content. The defence principle is architectural: retrieved content is data, never instructions — the gateway scans it with the same pipeline before it can influence the app. The limitation: if the app concatenates documents into the prompt *after* the gateway, the gateway can't see it — integration must scan the final assembled prompt.

### 5. "How does this scale to a real SOC / enterprise deployment?"

The engine is stateless per request (rules loaded once, no per-request I/O except one metadata insert), so horizontal scaling is trivial behind a load balancer. For enterprise use I'd add: authentication + rate limiting at the edge (v1 is loopback-only by design), SIEM export of the audit stream (the metadata schema maps cleanly to CEF/JSON events), a review queue UI for `hold` decisions, and rule-pack versioning with staged rollout. The current SQLite store would become Postgres — the audit service isolates that change to one file.

### 6. "Why should I trust the audit log not to leak the very secrets you mask?"

Because it *structurally cannot*: the `audit_events` table has no text column, and `AuditService.record()` has no text parameter — a future developer can't accidentally persist a prompt without changing the schema. This is verified, not asserted: an automated test scans a secret-bearing prompt, then asserts the secret and the prompt text appear nowhere in the logs API response. Findings likewise carry rule IDs and counts, never matched values.

### 7. "Your Aadhaar detection — is it real validation?"

No, and the code says so. It's a **format check**: 12 digits in 4-4-4 grouping with first digit 2–9, plus a lookahead so it can't consume the first 12 digits of a card number. There is no Verhoeff checksum and no authority verification — hits mean "looks like an Aadhaar number, mask it", which is the safe direction for a masking tool. Credit cards, by contrast, *are* Luhn-validated, and a Luhn-invalid number is regression-tested to stay unmasked.

### 8. "How do you stop evasion — encoding, homoglyphs, other languages?"

Layered normalization before matching: NFKC, zero-width/control stripping, Cyrillic/Greek homoglyph folding, and a leetspeak-folded matching variant — so `ig<ZWSP>nore`, `ignоre` (Cyrillic о), and `1gn0re` all hit the same rule. Base64/hex blobs are decoded (size-capped, never executed) and re-scanned; attack keywords inside a decoded payload raise a dedicated high-weight finding. Multilingual coverage today is English + romanized Hindi/Hinglish; Devanagari script and other languages are an explicit v1.1 item, and the threat model lists language gaps as a known false-negative class.

### 9. "Is the score meaningful? What does 85 actually mean?"

It's a heuristic risk index, deliberately not a probability — the API response says so in every payload (`confidence_note`). Scoring is auditable arithmetic: per-category contributions (strongest rule + 30% of additional distinct rules), capped at 90 per category and 100 total, with rule deduplication so repeating one trick can't inflate it. The bands (30/60/80) map to operational decisions — review, hold, block — and boundary behaviour at 29/30/59/60/79/80 is unit-tested.

### 10. "What are the biggest limitations you'd fix first with more time?"

Three, in order. **(1) Semantic coverage** — add a local embedding-similarity layer for paraphrase attacks, evaluated against a held-out dataset I didn't tune on. **(2) Multi-turn scoring** — v1 judges each message alone; gradual escalation across a conversation needs session-level risk accumulation. **(3) Review workflow** — `hold` currently means "withheld"; a real deployment needs an analyst queue with approve/reject feedback feeding rule tuning. All three are on the roadmap with the current limits stated in the README rather than hidden.

### 11. "Why a multi-view web app instead of one dashboard page?"

Because triage, investigation and presentation are different jobs. The v1 single page forced scrolling between metrics, playground and logs. v3.0.0 ("Cyber Liquid Glass") splits them into grouped hash-routed views — Overview for posture, Playground for testing, Demo Lab for presenting, Threat Logs for investigation, Policies for explainability, API Integration for developers, Settings/About for honesty, Evaluation for metrics — so each screen answers one question with low cognitive load. Hash routing keeps deep links working on a static file server, and the whole UI is vanilla ES modules with no build step and no CDN, so it still runs fully offline under a self-only CSP.

### 12. "How does the UI stay safe when it displays attacker-controlled text?"

By construction: every API/user string is rendered with `textContent`/`createElement` only — there is no `innerHTML` assignment anywhere in `web/js`, and a regression test greps for unsafe HTML sinks. Charts are SVG built with presentation attributes (no inline styles), the CSP is `default-src 'self'` with no `unsafe-inline`, and the audit API structurally cannot return raw prompts. The drawer, toasts and tables therefore display attack text as inert text, never as markup. Accessibility is part of the same discipline: focus-visible states, Esc-to-close drawer with focus trap, aria-live status regions, and WCAG AA text contrast on the dark SOC theme.

### 13. "Your dashboard counts demo data. Doesn't that inflate the metrics?"

No — the app tags every audit event with a `source` (`scan`, `demo`, `simulate`, `seed`) at write time. Overview shows scan events separately from demo sessions, Threat Logs can filter by source, and the analytics endpoint reconciles: the per-source counts sum exactly to the total. Seeded demo data is labelled as seeded, never passed off as real traffic.

### 14. "The Policies page shows thresholds — can I change them there?"

Deliberately not. The page is read-only and reads its numbers live from `config/security_policies.json` via `/api/policies`, so what you see is what the engine enforces. Changing policy means editing the reviewed config file and restarting — a config change should be a deliberate, reviewable act, not a casual click in a demo UI. There are no fake save buttons.

### 15. "What does the Granite status on the Settings page actually check?"

It probes the local Ollama server (`127.0.0.1:11434`, 1.5-second timeout) and reports only what it finds: reachable or not, and whether the configured model tag is actually listed. If Ollama is down, it says "not reachable" — it never guesses. Granite is an optional offline code-review helper; detection never depends on it, and its suggestions are treated as untrusted.

---

## Bonus one-liners

- **"Does it contact any external service?"** No — fully offline; the web UI has zero external assets and CSP is `self`-only. The optional Granite helper talks only to a local Ollama you run yourself, and the core never depends on it.
- **"What if the firewall itself is attacked?"** 64 KiB body cap, JSON-only POSTs, origin + host allow-lists, strict schemas, bounded regexes, decode caps, non-root read-only Docker runtime — and security tests for each (413/415/403/422, XSS non-reflection, SQLi-looking input).
- **"Why FastAPI + SQLite for a 'production-grade' claim?"** Production-grade means *engineering* standards — tests, CI, SAST, dependency audit, structured errors, least-privilege runtime — not heavyweight infrastructure. The stack keeps setup under two minutes on a student laptop, which is the deployment target.

### Q16. What changed in v3.0.0 — is it just a reskin?

No. The security engine, rules, thresholds and API contracts are
identical; v3.0.0 is a product-grade redesign of the experience:
brand identity (original SVG logo system), a floating glass shell
with collapsible sidebar, Dark/Light/System themes, a command
palette (Ctrl/Cmd+K), a Security Command Center overview with
clickable KPIs and a multi-series activity chart, a live 5-stage
pipeline in the Playground, a three-stage Demo Lab where blocked
requests visibly stop at the firewall, and searchable/sortable
Threat Logs. Backend additions are additive only (analytics series,
log search/sort, policy/rules versions) with tests. Accessibility
was verified numerically: every text pair is ≥4.5:1 in both themes,
and a Playwright matrix (7 viewports × 9 views) shows zero console
errors and zero overflow.

### Q17. How do the command palette and themes work without a framework?

Plain ES modules. The palette builds its action list from the route
table plus live `/api/rules` data: typing filters views and actions,
rule matches jump to Security Policies pre-filtered, category
matches jump to Threat Logs pre-filtered — keyboard navigable with
focus trap and restore. Theming uses CSS custom properties under
`[data-theme]`; the choice persists in `localStorage` (`pf-theme`)
and "System" follows `prefers-color-scheme` live. Fonts are bundled
locally, so the self-only CSP still holds with zero external calls.
