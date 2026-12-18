# UI/UX — PromptFirewall Web App (v3.0.0 "Cyber Liquid Glass")

## v4.1.0 — entry flow & landing

- **Landing first.** The site root opens the public landing page for
  signed-out visitors and the dashboard for signed-in users. Public
  pages (landing, sign-in, register, legal) render without the
  dashboard chrome and carry their own slim header with Sign in /
  Get Started actions. Protected platform routes (Applications, API
  Keys, Team, Admin, …) redirect to sign-in and return to the
  requested page after login; local console deep links (Playground,
  Threat Logs, …) stay reachable in demo mode.
- **Animated landing.** Sticky glass nav, staggered hero entrance,
  an animated gateway illustration (pulse rings, scanning beam,
  travelling prompt packets, floating decision chips), scroll-reveal
  sections, an animated how-it-works flow with decision bands, a
  **live demo** that runs the real `/api/scan` engine with synthetic
  samples, pricing loaded from `GET /api/platform/public/plans`, and
  FAQ accordions. Every animation is disabled under
  `prefers-reduced-motion` / the Settings reduced-motion toggle.
- **Dashboard first-run guidance.** Signed-in users without an
  organization see a 4-step setup card (create org → add app → API
  key → first scan) at the top of the Overview; signed-out visitors
  see an explicit local-demo-mode banner with account CTAs instead
  of disabled controls.

The v3.0.0 console is a product-grade redesign of the v2.1.0 Student
Edition. The full design system (tokens, typography, glass rules,
motion, contrast record) lives in [`design.md`](../design.md); brand
identity in [`branding.md`](../branding.md); before/after comparison
in [`BEFORE_AFTER.md`](BEFORE_AFTER.md). This file records the UX
decisions per view.

## Design goals

1. **Look like a real security product.** Original logo system,
   floating glass shell, deliberate type scale, semantic colour —
   nothing that reads as a generated template.
2. **Triage in five seconds.** The Security Command Center answers
   "what is our posture?" above the fold: four clickable KPIs,
   activity chart, decision donut, top threat categories.
3. **Show the protection working.** The Playground pipeline and the
   Demo Lab three-stage flow make fail-closed behaviour visible, not
   just described.
4. **Every control is real.** No decorative buttons: KPI cards open
   pre-filtered logs, the palette searches live rules/categories,
   theme/motion/table preferences persist and apply immediately.
5. **Safe by construction.** Safe DOM rendering only; no `innerHTML`
   sinks (regression-tested); self-only CSP; local fonts/icons.

## Views

| View | Route | Primary question | Key elements |
|---|---|---|---|
| Overview (Security Command Center) | `#/overview` | What is our posture? | Hero + engine status, 4 clickable KPIs, 24h/7d multi-series chart + data table, donut, threat summary, recent events |
| Security Playground | `#/playground` | What happens to this prompt? | Split editor/result, direction tabs, sample dropdown + chips, 5-stage pipeline, gauge, findings → drawer, sanitized output + copy |
| Demo Lab | `#/demo-lab` | Does fail-closed really work? | User → Firewall → Demo App stages, scenario chips, blocked = app dimmed, 8-act simulation, seed/reset |
| Threat Logs | `#/threat-logs` | What happened, and why? | Search (`q`), decision/category/direction/date/source filters, sortable columns, pagination, CSV export, event drawer |
| Security Policies | `#/policies` | What are the rules? | 0–100 threshold scale, band cards, priority steps, masking kinds, searchable rule catalogue, policy/rules versions |
| API Integration | `#/api` | How do I call this? | Workflow, Python/JS/cURL tabs + copy, endpoint cards, status-code table, OpenAPI link |
| Settings | `#/settings` | How do I tune the console? | Theme, reduce-motion, chart-table defaults; live engine/DB/Granite status |
| About | `#/about` | What is this, honestly? | Brand story, architecture diagram, limitations, docs, SaaS direction |
| Evaluation | `#/evaluation` | How well does it work? | Precision/recall/F1/accuracy, confusion matrix, per-category table, honest caveat |

Legacy routes redirect (`#/scan` → Playground, `#/events` → Threat
Logs, `#/rules` → Policies, `#/demo` → Demo Lab).

## Shell & interaction

- Floating glass sidebar (240px, collapsible to 72px) with grouped
  nav; ≤820px it becomes a drawer (backdrop, Esc, focus managed).
- Topbar: breadcrumb, command palette trigger (Ctrl/Cmd+K),
  live engine pill, Dark/Light/System switcher, help dialog.
- Command palette: fuzzy filter over views/actions; rule text jumps
  to Policies filtered; category text jumps to Threat Logs filtered;
  ↑↓/Enter/Esc with focus trap and restore.
- Themes: dark (default), light (AA-verified accents), system
  (follows OS live). Persisted keys: `pf-theme`, `pf-motion`,
  `pf-chart-tables` only.
- Motion 150–300ms; reduced-motion respected via media query and
  the Settings toggle. Polling: status 15s; overview refresh 5s,
  paused when hidden or off-route.

## Accessibility

WCAG 2.2 AA target: all text pairs ≥ 4.5:1 in both themes (ratios
in `design.md`), visible focus, skip link, labelled controls,
`aria-live` results, chart data tables, icon+text decisions (never
colour-only), full keyboard paths for palette/drawer/menus/tabs.
Verified with Playwright at 1920/1440/1366/1024/768/390/360 —
zero console errors, zero horizontal overflow, 27 interaction flows.
