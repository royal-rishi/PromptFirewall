# PromptFirewall Design System — Cyber Liquid Glass (v3.0.0)

The v3.0.0 console replaces the v2.1.0 "AI-generated looking" UI with a
deliberate product design system: a floating glass shell over a quiet
dark canvas, opaque data panels, real brand assets, and every control
wired to the live backend. This file is the source of truth; tokens
live in `web/css/tokens.css` and no view CSS hardcodes colours.

## Brand

- **Product:** PromptFirewall — *Security for the AI era.*
- **Headline:** "Your AI. Protected."
- **Description:** "Intelligent security infrastructure for AI applications."
- **Logo:** original geometric shield + code brackets + gateway notch
  (`web/assets/logo-icon.svg`), Cyber Mint `#49E5C2` → Electric Blue
  `#5687FF`. Variants: `logo.svg` (dark lockup), `logo-light.svg`,
  `logo-mono.svg`, `favicon.svg` (+ PNG 32/180), `og-image.svg`.
  See `branding.md` for rationale and usage.
- **Icons:** hand-authored inline SVG set in Lucide stroke style
  (`web/js/icons.js`, 24×24, stroke 2, round caps). No emoji icons.

## Colour tokens

Dark (default):

| Token | Value | Role |
|---|---|---|
| `--pf-bg` | `#080C14` | canvas |
| `--pf-surface` | `#111B29` | panels |
| `--pf-elevated` | `#192638` | raised surfaces |
| `--pf-border` | `#263344` | glass/panel borders |
| `--pf-accent` | `#49E5C2` | Cyber Mint (primary) |
| `--pf-accent-2` | `#5687FF` | Electric Blue (secondary) |
| `--pf-text` | `#F4F7FC` | primary text |
| `--pf-text-2` | `#A1AFC2` | secondary text |
| `--pf-muted` | `#8293A8` | meta text |

Semantic (decisions are never colour-only — always icon + text):
allow/success `#49E5C2`, mask `#5687FF`, flag `#F5B942`,
hold `#FB9365`, block `#FF647C`, AI info `#8B7CF6`.

Light theme (`[data-theme="light"]`): warm-white canvas `#FAFAF8`,
white surfaces, slate text `#16233A` / `#43536B` / `#5F7089`, and
darkened semantic accents (allow `#0A7A5F`, mask `#2F5FD0`,
flag `#9A6503`, hold `#A8441A`, block `#CF2440`, AI `#6A54D8`) so
text pairs stay AA on light surfaces.

System preference: `pf-theme=system` follows `prefers-color-scheme`
and updates live. The only persisted keys are `pf-theme`,
`pf-motion`, `pf-chart-tables` (UI preferences, no security data).

## Typography

Bundled locally (`web/fonts/`, SIL OFL, `font-display: swap`, latin
variable woff2): **Plus Jakarta Sans** (brand/headings), **Inter**
(UI), **JetBrains Mono** (code, IDs, scores). System fallbacks keep
the console readable if fonts fail to load.

Scale: hero 32–40 · page title 26–30 · section 18–20 · card 14–16 ·
body 13–15 · meta 11–12 · metric values 28–36.

## Liquid Glass rules

Glass is reserved for the floating sidebar, topbar, drawers, modals,
command palette and selected elevated panels: translucent background,
`backdrop-filter: blur(12–24px)`, 1px translucent border, inset top
highlight, layered soft shadows. Data panels, tables, charts and code
stay opaque for legibility. Radius: cards 14–18px, modals 20–24px,
buttons 8–12px. Spacing scale: 4/8/12/16/24/32/48. No neon, matrix
effects, random gradients or oversized glow.

## Motion

150–300ms ease transitions; page fade/slide on route change; gauge
arc animation; chart entrance once, short. `prefers-reduced-motion`
and the in-app Reduce Motion toggle (Settings) collapse durations to
~0. Pipeline animation in the Playground runs only while a real
request is in flight — no artificial delay is added.

## Layout & components

- Floating collapsible sidebar: 240px desktop, 72px collapsed
  (labels hide, `title` tooltips), glass with canvas margin; becomes
  a drawer ≤820px (hamburger, backdrop, Esc, focus management).
- Groups: Workspace (Overview, Security Playground, Demo Lab),
  Security (Threat Logs, Security Policies), Developer (API
  Integration), System (Settings, About). Evaluation is linked from
  Overview and the palette. Future commercial modules never appear
  as active nav — see `docs/SAAS_ROADMAP.md`.
- Topbar: breadcrumb, command palette trigger (Ctrl/Cmd+K), engine
  status pill (live `/api/status`), Dark/Light/System switcher, help
  dialog.
- Components: primary/secondary/ghost/danger buttons with press
  effect and focus rings; segmented controls; switches; badges
  (decision + severity, icon+text); KPI cards (clickable → filtered
  Threat Logs); decision banner; SVG gauge; 5-stage pipeline;
  multi-series SVG chart with hover tooltips + data-table toggle;
  donut with legend and zero-state; sortable tables; glass drawer
  with focus trap; command palette with fuzzy filter over views,
  actions, rules and categories; toasts; skeletons; empty/error
  states with original SVG illustrations; code blocks with copy.

## Accessibility (WCAG 2.2 AA target)

- Contrast verified by script (WCAG relative-luminance formula);
  every text pair ≥ 4.5:1 in both themes:

  Dark: text/bg 18.23, text/surface 16.13, secondary/bg 8.78,
  secondary/surface 7.77, muted/bg 6.23, muted/surface 5.52,
  accent/bg 12.37, blue/bg 5.88, flag/bg 11.09, hold/bg 8.82,
  block/bg 6.86, AI/bg 5.88, on-accent/accent 10.50.
  Light: text/bg 15.05, text-2/bg 7.47, muted/bg 4.82,
  muted/surface 5.04, allow/bg 5.07, mask/bg 5.48, flag/bg 4.74,
  hold/bg 5.73, block/bg 5.05, AI/bg 5.19, on-accent/accent 5.30.

- Focus visible everywhere; skip link; labelled controls;
  `aria-live` result regions; charts always paired with data tables;
  keyboard: palette (↑↓/Enter/Esc), drawer (Esc + focus trap),
  segmented tabs; decisions use icon + text, never colour alone.
- Responsive: verified at 1920/1440/1366/1024/768/390/360 with zero
  horizontal overflow and zero console errors (Playwright).

## Security constraints honoured by the design

CSP `self`-only (no CDNs; fonts and icons are local files); safe DOM
rendering only (`textContent`/`createElement` — the icon set builds
SVG via `DOMParser` from hand-authored constants, never user data);
no `innerHTML` sinks; metadata-only audit data in every view;
theme/motion preferences are the only browser storage.

## v4.0.0 platform extension

The Cyber Liquid Glass system is unchanged; v4 adds platform surfaces
built from the same tokens (no new colours):

- **Shell:** organization switcher above the nav, user chip (sign in /
  profile / sign out) in the topbar, nav groups Workspace · Security ·
  Developer · Organization · Platform · System.
- **Public site:** hero with gateway flow visual (safe / masked /
  blocked paths), capability cards, developer code example, FAQ,
  legal pages — honest content only, no fabricated social proof.
- **Auth & onboarding:** centered auth cards with show/hide password;
  7-step wizard with progress dots, resumable from backend state.
- **Platform components:** stat cards, decision badges
  (allow/mask/flag/hold/block), data tables with `details` data-table
  alternatives for charts, one-time secret dialog (copy + explicit
  "I saved my key"), confirm dialogs for destructive actions, plan
  cards with current-plan highlight.
- **Responsive:** verified 0 horizontal overflow at 360/768/1440
  across platform views; tables scroll within their card on small
  screens; grids collapse 4 → 2 → 1.
