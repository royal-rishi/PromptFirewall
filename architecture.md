# PromptFirewall — Architecture (v4.0.0)

PromptFirewall is a **local-first AI security platform**: a deterministic
scanning engine (v1–v3, unchanged behavior) wrapped in a multi-tenant
SaaS layer (v4) — accounts, organizations, applications, API keys,
versioned policies, usage quotas, rate limiting, and an optional
managed gateway.

## System overview

```mermaid
flowchart LR
    subgraph Clients
        WEB[Web console<br/>vanilla JS SPA]
        APP[Customer AI app<br/>server-side]
    end

    subgraph PromptFirewall["PromptFirewall (FastAPI)"]
        LEGACY[Legacy lab API<br/>/api/scan · /api/logs · …]
        PLAT[Platform API<br/>/api/platform/*]
        V1[Versioned API<br/>/api/v1/*]
        GW[Gateway Mode B<br/>feature-flagged]
        ENG[Detection engine<br/>25 rules · masking · policy]
        SVC[Service layer<br/>tenant checks · RBAC · quotas]
    end

    subgraph Storage
        EV[(Events SQLite<br/>metadata only)]
        PF[(Platform SQLite<br/>orgs · keys · policies)]
    end

    OLL[Local Ollama<br/>granite4.2:3b<br/>loopback only]

    WEB --> LEGACY
    WEB --> PLAT
    APP -->|X-API-Key| V1
    APP -->|X-API-Key| GW
    LEGACY --> ENG
    PLAT --> SVC
    V1 --> SVC
    GW --> SVC
    SVC --> ENG
    ENG --> EV
    SVC --> PF
    GW -->|approved text only| OLL
```

## Scan pipeline (both modes)

```mermaid
flowchart TD
    A[Request text] --> B[Input validation<br/>length · type · surrogates]
    B --> C[Normalization<br/>NFKC · zero-width · homoglyph · leet]
    C --> D[Threat detection<br/>25 rules · 10 categories]
    D --> E[Sensitive-data scan<br/>email · keys · cards · IDs]
    E --> F[Risk scoring<br/>capped 0–100]
    F --> G{Policy decision}
    G -->|score &lt; flag, no sensitive data| H[ALLOW]
    G -->|score &lt; flag, sensitive data| I[MASK → sanitized text]
    G -->|flag ≤ score &lt; hold| J[FLAG — not forwarded]
    G -->|hold ≤ score &lt; block| K[HOLD — not forwarded]
    G -->|score ≥ block or explicit rule| L[BLOCK — not forwarded]
    H --> M[Metadata-only event recorded]
    I --> M
    J --> M
    K --> M
    L --> M
```

Thresholds default to **flag 30 · hold 60 · block 80** and are
configurable per organization policy (validated `0 < flag < hold <
block ≤ 100`). Masking is independent of score; if a policy disables
masking, sensitive data escalates to **flag** instead of being
forwarded raw (fail-closed).

## Layers

| Layer | Location | Responsibility |
|---|---|---|
| Detection engine | `app/security/` | Normalization, 25 JSON rules, masking, risk scoring, policy decisions. Deterministic; no model in the decision path. |
| Legacy services | `app/services/` | v1–v3 scanner, demo control, evaluation, Granite status probe. |
| Platform services | `app/platform/services.py` | Auth, orgs, members, applications, keys, policies, usage, quotas, admin ops. All tenant checks live here. |
| Policy-aware scanning | `app/platform/scan_service.py` | Applies per-org policy config on top of the unchanged engine. |
| Gateway | `app/platform/gateway.py` | Mode B: allowlisted loopback Ollama adapter, timeouts, fail-closed. |
| HTTP routes | `app/api/`, `app/platform/routes_*.py` | Legacy lab API, platform management API, `/api/v1/*` developer API, super-admin API. |
| Web console | `web/` | Vanilla ES-module SPA, Cyber Liquid Glass design system, no build step, CSP self-only. |

## Trust boundaries

- **Browser ↔ platform API:** session cookie (`pf_session`, HttpOnly,
  SameSite) or Bearer token; every org route resolves membership in
  the service layer.
- **Customer server ↔ `/api/v1`:** API key (`X-API-Key`); organization
  and application are derived from the key. Keys are stored as
  HMAC-SHA256 digests + prefix; secrets are shown once.
- **Gateway ↔ provider:** only loopback hosts are allowlisted
  (SSRF-safe); non-streaming; scanner or provider failure fails closed.
- **Storage:** security events are metadata-only in both databases;
  audit logs never contain secrets or raw prompts.

## Deployment topology (prepared, not applied)

```mermaid
flowchart LR
    U[Users] -->|HTTPS| R[Render web service<br/>FastAPI + web console]
    R --> S[(Supabase Postgres<br/>platform schema)]
    R --> E[(Events store<br/>SQLite volume or Postgres)]
    R -.->|optional| O[Ollama host<br/>gateway provider]
```

See `deployment.md` for the Render blueprint (`render.yaml`), Supabase
migration, and the production checklist. Nothing is deployed by this
edition.
