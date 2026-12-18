# PromptFirewall — Database Schema (v4.0.0)

PromptFirewall uses **two SQLite databases** locally:

| Database | Default path | Contents |
|---|---|---|
| Events store (v1–v3, unchanged) | `data/promptfirewall.sqlite3` | Metadata-only audit events for the local lab console (`/api/scan`, `/api/logs`, …) |
| Platform store (v4) | `data/platform.sqlite3` (`PF_PLATFORM_DB`) | Accounts, organizations, applications, API keys, policies, platform security events, usage, plans, audit logs |

Both stores hold **metadata only** for security events: raw prompts, AI
responses and secret values are never persisted. API keys are stored as
HMAC-SHA256 digests plus a display prefix; the full secret exists only
in the creation response.

The platform schema is defined with SQLAlchemy
(`app/platform/models.py`), migrated locally with Alembic
(`alembic/versions/`), and mirrored for Supabase/Postgres in
`supabase/migrations/20261218000000_v4_platform_initial.sql`
(prepared, not applied — no cloud credentials exist in this edition).

## Entity-relationship diagram

```mermaid
erDiagram
    profiles ||--o{ organization_members : "joins"
    organizations ||--o{ organization_members : "has"
    organizations ||--o{ organization_invitations : "issues"
    profiles ||--o{ organization_invitations : "invites"
    organizations ||--o{ applications : "registers"
    organizations ||--o{ security_policies : "defines"
    security_policies ||--o{ policy_versions : "versions"
    security_policies ||--o{ applications : "assigned to"
    security_policies ||--o{ organizations : "org default"
    applications ||--o{ api_keys : "authenticates with"
    organizations ||--o{ api_keys : "owns"
    organizations ||--o{ security_events : "records"
    applications ||--o{ security_events : "produces"
    api_keys ||--o{ security_events : "attributes"
    security_events ||--o{ event_findings : "explains"
    organizations ||--o{ usage_records : "meters"
    applications ||--o{ usage_records : "attributes"
    organizations ||--o{ provider_configurations : "configures"
    organizations ||--o{ organization_subscriptions : "subscribes"
    plans ||--o{ organization_subscriptions : "defines"
    profiles ||--o{ administrative_audit_logs : "acts"
    organizations ||--o{ administrative_audit_logs : "scoped to"

    profiles {
        uuid id PK
        string email UK
        string full_name
        string password_hash "PBKDF2-HMAC-SHA256"
        bool is_platform_admin
        bool is_active
        bool email_verified
        datetime created_at
        datetime updated_at
    }
    organizations {
        uuid id PK
        string name
        string slug UK
        string status "active|suspended"
        uuid default_policy_id FK
        int retention_days
        datetime created_at
    }
    organization_members {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        string role "owner|admin|developer|security_analyst|viewer"
        bool can_manage_keys
        datetime created_at
    }
    organization_invitations {
        uuid id PK
        uuid organization_id FK
        string email
        string role
        string token_digest "HMAC digest only"
        string status "pending|accepted|revoked|expired"
        uuid invited_by FK
        datetime expires_at
    }
    applications {
        uuid id PK
        uuid organization_id FK
        string name
        string description
        string app_type
        string environment "development|testing|production"
        string website
        string integration_mode "api|gateway"
        string status "active|disabled|archived"
        uuid policy_id FK
        datetime created_at
    }
    api_keys {
        uuid id PK
        uuid organization_id FK
        uuid application_id FK
        string name
        string prefix "display only"
        string key_digest "HMAC-SHA256, never plaintext"
        json scopes "scan|gateway"
        string status "active|revoked"
        datetime expires_at
        datetime last_used_at
        datetime created_at
    }
    security_policies {
        uuid id PK
        uuid organization_id FK
        string name
        string preset "balanced|strict|development|custom"
        int current_version
        datetime created_at
    }
    policy_versions {
        uuid id PK
        uuid policy_id FK
        int version
        json config "thresholds, categories, masking"
        string note
        uuid created_by FK
        datetime created_at
    }
    security_events {
        uuid id PK
        uuid organization_id FK
        uuid application_id FK
        uuid api_key_id FK
        string direction "input|output"
        string source "api|gateway|playground"
        int score
        string severity
        string action "allow|mask|flag|hold|block"
        json categories
        float processing_ms
        datetime created_at
    }
    event_findings {
        uuid id PK
        uuid event_id FK
        string rule_id
        string category
        int score_contribution
        string severity
    }
    usage_records {
        uuid id PK
        uuid organization_id FK
        uuid application_id FK
        uuid api_key_id FK
        string kind "scan|gateway|rate_limited|error"
        int units
        datetime created_at
    }
    provider_configurations {
        uuid id PK
        uuid organization_id FK
        string provider "ollama"
        string base_url "allowlisted hosts only"
        string model
        bool enabled
    }
    administrative_audit_logs {
        uuid id PK
        uuid actor_user_id FK
        uuid organization_id FK
        string action
        string target
        string detail "sanitized, no secrets"
        datetime created_at
    }
    plans {
        uuid id PK
        string code UK "free|developer|business|enterprise"
        string name
        int monthly_scan_limit
        int monthly_gateway_limit
        int max_applications
        int max_members
    }
    organization_subscriptions {
        uuid id PK
        uuid organization_id FK
        uuid plan_id FK
        string status
        datetime created_at
    }
    feature_flags {
        string key PK "gateway|ai_detector|payments"
        bool enabled
        string description
    }
```

## Tenant isolation

Every organization-owned table carries `organization_id`. The service
layer (`app/platform/services.py`) resolves the caller's membership
before touching any org-owned row; cross-tenant access returns **404**
(no existence oracle). The versioned API derives organization and
application **from the API key**, never from request parameters.

## Migrations

- **Local:** SQLAlchemy `create_all` on first run; Alembic initial
  migration `c5f2eb226b23` reproduces the same schema (verified).
- **Supabase/Postgres:** `supabase/migrations/20261218000000_v4_platform_initial.sql`
  (generated from the Alembic metadata; apply with the Supabase CLI
  when a project exists). Row-Level Security policies are documented
  in `deployment.md` as the cloud hardening step; the backend service
  layer remains the enforcement point either way.
