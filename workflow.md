# PromptFirewall — Workflows (v4.0.0)

## Developer integration workflow (Mode A — scanning API)

```mermaid
flowchart TD
    A[Register account] --> B[Create organization]
    B --> C[Register application]
    C --> D[Choose policy preset]
    D --> E[Generate API key<br/>store server-side]
    E --> F[App calls POST /api/v1/scan<br/>before AI provider]
    F --> G{Decision}
    G -->|allow| H[Send original text to AI]
    G -->|mask| I[Send sanitized text to AI]
    G -->|flag / hold / block| J[Stop. Show safe message.<br/>Log for review]
    H --> K[AI reply]
    I --> K
    K --> L[App calls POST /api/v1/scan/output]
    L --> M{Decision}
    M -->|allow / mask| N[Show reply to user]
    M -->|prevented| O[Withhold reply]
```

## Gateway workflow (Mode B)

Enable `PF_GATEWAY_ENABLED=1`, turn on the `gateway` feature flag in
Super Admin, set the application to `integration_mode: gateway`, and
issue a `gateway`-scoped key. The app then calls
`POST /api/v1/gateway/chat/completions`; PromptFirewall scans input,
forwards approved text to the local Ollama provider, scans the
reply, and returns it with firewall metadata — or `403` with decision
metadata when either side is prevented. See the sequence diagram in
`system-design.md`.

## Security analyst workflow

1. Open **Threat Analytics** for decision distribution and top
   categories (every chart has a data-table view).
2. Drill into **Threat Logs** (legacy lab events) or the
   organization event export (CSV) for metadata-level detail.
3. Tune thresholds/categories in **Policy Studio**, preview with
   synthetic input, publish a new version (atomic, audit-logged),
   roll back if needed.

## Organization admin workflow

1. Invite teammates from **Team Members** (role + key-management
   permission per member).
2. Set the default policy and retention in **Organization Settings**.
3. Watch quota burn-down in **API Usage**; compare plans in
   **Plans & Limits**.

## Super admin workflow

1. Provision once via `PF_SUPERADMIN_EMAIL` / `PF_SUPERADMIN_PASSWORD`.
2. Monitor aggregate metrics and system health.
3. Suspend abusive organizations (keys stop immediately), restore,
   change plans, toggle feature flags (`gateway`, `ai_detector`,
   `payments`). Every action lands in the administrative audit log.

## Release workflow

```bash
python -m pytest -q                 # full suite (243 tests)
python scripts/sample_client.py     # Mode A smoke (needs PF_API_KEY)
```

Then package `PromptFirewall-complete.zip` excluding `.venv`, `data/`,
caches and secrets; verify a fresh install from the zip (clean venv →
install → tests → boot → smoke) before delivery. See
`testing-report.md`.
