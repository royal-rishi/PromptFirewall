# PromptFirewall v2.1.0 → v3.0.0 — Before / After

v2.1.0 worked but looked generic: flat panels, default-looking
typography, no brand identity. v3.0.0 ("Cyber Liquid Glass") keeps
the same security engine, policies and API contracts, and rebuilds
the experience as a deliberate product: floating glass shell, brand
logo system, locally bundled fonts, command palette, live pipeline
visualization, and data-rich views driven entirely by real backend
responses.

## Overview → Security Command Center

| Before (v2.1.0) | After (v3.0.0) |
|---|---|
| ![v2.1 overview](screenshots/before-v2.1/overview.png) | ![v3.0 overview](screenshots/overview.png) |

What changed: brand hero ("Your AI. Protected.") with gateway
illustration and real engine status; four clickable KPI cards that
open pre-filtered Threat Logs; multi-series activity chart (24h/7d)
with tooltips and data tables; decision donut; threat-intelligence
summary with human-readable categories; recent-events table.

## Security Playground

| Before | After (blocked) | After (masked) |
|---|---|---|
| ![v2.1 playground](screenshots/before-v2.1/playground-blocked.png) | ![v3.0 blocked](screenshots/playground-blocked.png) | ![v3.0 masked](screenshots/playground-masked.png) |

What changed: split editor/result workspace; 5-stage processing
pipeline with live states; animated risk gauge; decision banner with
icon + text; category score bars; finding drawer with OWASP/MITRE
mapping and remediation; sanitized output with copy (allow/mask
only); measured round-trip time and scan ID.

## Demo Lab

| Before | After |
|---|---|
| ![v2.1 demo](screenshots/before-v2.1/demo-lab.png) | ![v3.0 demo](screenshots/demo-lab.png) |

What changed: explicit three-stage flow — User Prompt →
PromptFirewall → Demo AI Application. Blocked/held requests visibly
stop at the firewall; the app panel dims with "Request did not reach
the application." Simulated responses are labelled as simulated.

## Threat Logs & Policies

| Before | After |
|---|---|
| ![v2.1 events](screenshots/before-v2.1/threat-logs.png) | ![v3.0 logs](screenshots/threat-logs.png) |
| ![v2.1 policies](screenshots/before-v2.1/policies.png) | ![v3.0 policies](screenshots/policies.png) |

What changed: free-text search (`q`), sortable columns (backend
whitelist), decision/category/direction/date/source filters, event
drawer; policies gain a visual 0–100 threshold scale, band cards,
decision-priority steps and policy/rules versions.

## New in v3.0.0

- Command palette (Ctrl/Cmd+K) — views, actions, rule search,
  category search. ![palette](screenshots/command-palette.png)
- Light theme with AA-verified accents.
  ![light](screenshots/light-theme-overview.png)
- API developer portal with Python/JavaScript/cURL tabs.
  ![api](screenshots/api.png)
- About view with brand story and architecture diagram.
  ![about](screenshots/about.png)
- Mobile: drawer navigation, stacked layouts.
  ![mobile](screenshots/mobile-overview.png)

## Unchanged (by design)

Detection rules (25), thresholds (30/60/80 fail-closed), masking,
metadata-only audit, evaluation methodology and every pre-existing
API contract. Backend changes are additive only (`series`, `q`,
`sort`, policy/rules versions).

---

# PromptFirewall v3.0.0 → v4.0.0 — Before / After

v3.0.0 was a polished local security lab. v4.0.0 keeps the same
engine and design system and adds the multi-tenant platform around
it: accounts, organizations, applications, API keys, versioned
policies, analytics, usage quotas, Super Admin, a public product
site and an onboarding wizard. Every v4 number below comes from the
live platform backend during the Playwright verification run.

## Public product site (new in v4)

![v4 landing](screenshots/v4-landing.png)

Hero "Your AI. Protected." with the gateway flow visual (safe /
masked / blocked paths), capabilities, developer example, security
principles, FAQ and legal pages. No fabricated customers or
testimonials.

## Command Center with organization context

| Before (v3.0.0) | After (v4.0.0) |
|---|---|
| ![v3 overview](screenshots/overview.png) | ![v4 command center](screenshots/v4-command-center.png) |

What changed: organization strip (real org metrics, plan usage, CSV
export) above the v3 hero; org switcher and user chip in the shell;
expanded navigation (Applications, Threat Analytics, Policy Studio,
API Keys, API Usage, Team, Organization, Plans, Super Admin).

## New platform surfaces

| Onboarding wizard | API key (shown once) |
|---|---|
| ![onboarding](screenshots/v4-onboarding.png) | ![api key dialog](screenshots/v4-api-key-dialog.png) |

| Policy Studio | Threat Analytics |
|---|---|
| ![policy studio](screenshots/v4-policy-studio.png) | ![analytics](screenshots/v4-analytics.png) |

| Super Admin | Mobile (360px) |
|---|---|
| ![admin](screenshots/v4-admin.png) | ![mobile](screenshots/v4-mobile-overview.png) |

Verification: 38/38 Playwright checks, 0 console errors, 0 overflow
at 360/768/1440 (`testing-report.md`).
