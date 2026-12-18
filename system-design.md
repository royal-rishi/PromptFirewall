# PromptFirewall — System Design (v4.0.0)

## Design goals

1. **Fail-closed security decisions** — flagged, held and blocked
   requests never reach the protected AI.
2. **Explainability** — every decision carries a score, categories,
   rule IDs and plain-language reasons.
3. **Privacy by construction** — metadata-only logs; secrets exist
   only as digests.
4. **Tenant isolation in the backend** — the UI never decides access.
5. **Local-first, cloud-ready** — SQLite + local auth run anywhere
   (incl. Windows ARM64); Supabase/Render configuration is prepared.

## Authentication flow

```mermaid
sequenceDiagram
    participant U as User
    participant W as Web console
    participant A as Platform API
    participant D as Platform DB

    U->>W: Register (name, email, password)
    W->>A: POST /api/platform/auth/register
    A->>D: Store PBKDF2-HMAC-SHA256 hash (240k iterations, salted)
    A-->>W: 201 + HttpOnly session cookie (HMAC-signed, 7d)
    U->>W: Sign in
    W->>A: POST /api/platform/auth/login
    A->>D: Verify hash (constant-time compare)
    A-->>W: Session cookie
    Note over A: Password reset: signed 1h token.<br/>Demo mode returns it in the response;<br/>production emails it (PF_DEMO_MODE=0).
```

Sessions are HMAC-signed tokens (stdlib only — no JWT dependency).
Password reset tokens are single-use; invite tokens are stored as
digests and expire in 7 days.

## Onboarding flow

```mermaid
flowchart TD
    A[Create account] --> B[Create organization<br/>owner role · Free plan · Balanced policy]
    B --> C[Register application<br/>environment · integration mode]
    C --> D[Choose policy preset<br/>Balanced / Strict / Development]
    D --> E[Generate API key<br/>shown once · copy now]
    E --> F[Integration instructions<br/>cURL + sample_client.py]
    F --> G[First security scan<br/>real engine decision]
    G --> H[Command Center dashboard]
```

The wizard is **resumable**: progress is derived from backend state
(org exists? app exists? active key exists?), so leaving and
returning lands on the first incomplete step.

## API-key lifecycle

```mermaid
stateDiagram-v2
    [*] --> Active: generate (secret shown once)
    Active --> Active: rotate (old secret dies immediately)
    Active --> Revoked: revoke
    Active --> Expired: expiry reached
    Revoked --> [*]
    Expired --> [*]
    note right of Active
        Stored: HMAC-SHA256 digest + 16-char prefix
        Scopes: scan | gateway
        last_used_at tracked per call
    end note
```

Authentication derives organization + application from the key;
suspended organizations and disabled/archived applications reject
keys immediately. Rate limits apply per key and per IP (in-memory
sliding window locally; Redis-ready interface for scale-out).

## Gateway flow (Mode B, experimental)

```mermaid
sequenceDiagram
    participant C as Customer app
    participant G as PromptFirewall gateway
    participant E as Engine + policy
    participant P as Ollama (loopback)

    C->>G: POST /api/v1/gateway/chat/completions (X-API-Key, gateway scope)
    G->>E: Scan input
    alt input prevented (flag/hold/block)
        E-->>G: decision + reasons
        G-->>C: 403 with decision metadata (provider never called)
    else input allowed/masked
        G->>P: Forward sanitized text (timeout, non-streaming)
        P-->>G: Model reply
        G->>E: Scan output
        alt output prevented
            G-->>C: 403 with decision metadata (reply withheld)
        else output allowed/masked
            G-->>C: 200 reply + firewall metadata
        end
    end
    Note over G: Requires PF_GATEWAY_ENABLED=1 AND gateway<br/>feature flag AND gateway scope AND app<br/>integration_mode=gateway. Any failure fails closed.
```

## Roles & permissions

| Capability | Owner | Admin | Developer | Security Analyst | Viewer |
|---|:---:|:---:|:---:|:---:|:---:|
| View org data, events, analytics | ✓ | ✓ | ✓ | ✓ | ✓ |
| Run scans / test policies | ✓ | ✓ | ✓ | ✓ | — |
| Manage applications | ✓ | ✓ | ✓ | — | — |
| Manage API keys | ✓ | ✓ | if granted | — | — |
| Edit/publish policies | ✓ | ✓ | — | ✓ | — |
| Invite/remove members, roles | ✓ | ✓ | — | — | — |
| Org settings, default policy | ✓ | ✓ | — | — | — |
| Transfer ownership (owner protection) | ✓ | — | — | — | — |

The **platform super admin** (`is_platform_admin`, provisioned via
`PF_SUPERADMIN_EMAIL`/`PF_SUPERADMIN_PASSWORD` on first run) sees
aggregate metrics, can suspend/restore organizations, change plans
and toggle feature flags — never customer secrets or raw prompts
(none are stored). All admin actions are audit-logged.

## Quotas & plans

| Plan | Scans/month | Gateway/month | Applications | Members |
|---|---:|---:|---:|---:|
| Free | 1,000 | 0 | 3 | 5 |
| Developer | 25,000 | 5,000 | 10 | 15 |
| Business | 250,000 | 50,000 | 50 | 50 |
| Enterprise | 5,000,000 | 1,000,000 | 500 | 500 |

Quota exhaustion returns `429` with a consistent error body. Payment
integration is disabled (feature flag `payments`); plan changes are
super-admin actions in this edition.

## AI-assisted detection

A pluggable detector interface exists behind the `ai_detector`
feature flag. **Granite Guardian is not installed** in this edition,
so the interface reports status only and the rule engine remains
authoritative. No accuracy is claimed for AI-assisted detection; the
synthetic-set evaluation (1.000) measures rule/dataset consistency,
not field performance — stated wherever the number appears.
