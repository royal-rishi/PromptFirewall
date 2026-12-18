// About (v3.0.0): brand story, architecture, honest limitations.

import { h } from "../components.js";
import { icon } from "../icons.js";
import { svgEl } from "../components.js";

function architectureDiagram() {
  const svg = svgEl("svg", { viewBox: "0 0 720 150", class: "arch-diagram", role: "img", "aria-label": "Architecture: applications send prompts to PromptFirewall, which validates, detects threats, scans sensitive data and applies policy before the AI model or user sees anything." });
  const stages = [
    ["Application", "user prompt"],
    ["PromptFirewall", "validate · detect · mask · decide"],
    ["AI model", "protected"],
    ["Output scan", "before display"],
  ];
  stages.forEach(([name, sub], index) => {
    const x = 16 + index * 182;
    const accent = index === 1;
    svg.append(svgEl("rect", { x, y: 34, width: 150, height: 72, rx: 14, fill: accent ? "rgba(73,229,194,0.10)" : "var(--surface-3)", stroke: accent ? "var(--accent)" : "var(--border-strong)", "stroke-width": accent ? 1.6 : 1 }));
    const t1 = svgEl("text", { x: x + 75, y: 68, "text-anchor": "middle", fill: "var(--text)", "font-size": 13, "font-weight": 700, "font-family": "Inter, sans-serif" });
    t1.textContent = name;
    const t2 = svgEl("text", { x: x + 75, y: 88, "text-anchor": "middle", fill: "var(--text-muted)", "font-size": 10, "font-family": "Inter, sans-serif" });
    t2.textContent = sub;
    svg.append(t1, t2);
    if (index < stages.length - 1) {
      svg.append(svgEl("path", { d: `M ${x + 156} 70 H ${x + 176}`, stroke: "var(--accent)", "stroke-width": 2, "stroke-linecap": "round" }));
      svg.append(svgEl("path", { d: `M ${x + 170} 63 L ${x + 178} 70 L ${x + 170} 77`, fill: "none", stroke: "var(--accent)", "stroke-width": 2, "stroke-linecap": "round" }));
    }
  });
  const note = svgEl("text", { x: 360, y: 132, "text-anchor": "middle", fill: "var(--text-muted)", "font-size": 11, "font-family": "Inter, sans-serif" });
  note.textContent = "Metadata-only audit trail at every decision — raw text is never stored.";
  svg.append(note);
  return svg;
}

export function mountAbout() {
  const root = document.getElementById("about-root");
  if (!root) return;
  const view = h("div", "view");
  const head = h("div", "page-head");
  const titleWrap = h("div");
  const title = h("h1", "", "About PromptFirewall");
  title.id = "about-title";
  titleWrap.append(h("span", "eyebrow", "System"), title, h("p", "page-sub", "Security for the AI era — intelligent security infrastructure for AI applications."));
  head.append(titleWrap);
  view.append(head);

  const brand = h("section", "panel");
  const brandRow = h("div", "about-brand");
  const img = h("img");
  img.src = "/web/assets/logo.svg";
  img.alt = "PromptFirewall logo";
  img.className = "about-logo";
  brandRow.append(img);
  brand.append(brandRow);
  brand.append(h("p", "", "PromptFirewall sits between people and AI models. Every prompt and every AI response passes through deterministic validation, threat detection, sensitive-data masking and a fail-closed policy engine — and every decision is explained and audited. No black boxes, no cloud calls, no raw text stored."));
  brand.append(h("p", "muted small", "AI Security Platform v4.0.0 — organizations, applications, API keys, versioned policies, usage quotas and a fail-closed scanning API. MIT licensed."));
  brand.append(h("p", "muted small", "Developed by Rishikesh Kumar (Reg. No. 25106107909), B.Tech Information Technology, Muzaffarpur Institute of Technology. An independent open-source project; not an official IBM product."));
  view.append(brand);

  const arch = h("section", "panel");
  const aHead = h("div", "panel-head");
  aHead.append(h("h2", "", "How it works"));
  arch.append(aHead, architectureDiagram());
  view.append(arch);

  const grid = h("div", "grid-2");
  const does = h("section", "panel");
  const dHead = h("div", "panel-head");
  dHead.append(h("h2", "", "What it does"));
  does.append(dHead);
  const doesList = h("ul", "reasons-list");
  for (const item of [
    "Detects prompt injection, jailbreaks, system-prompt extraction and tool abuse with 25 explainable rules mapped to OWASP LLM Top 10 and MITRE ATLAS.",
    "Masks emails, phone numbers, Aadhaar/PAN-format IDs, payment cards (Luhn-checked), API keys and JWTs before text proceeds.",
    "Applies fail-closed policy: score ≥30 flag, ≥60 hold, ≥80 block; explicit-block rules always block.",
    "Records metadata-only audit events and measures itself on a labeled synthetic dataset.",
    "Multi-tenant platform: organizations, role-based access, application API keys (shown once, stored as digests), versioned policies with rollback, plan quotas and rate limiting.",
    "Optional managed gateway (Mode B, experimental): scans input, forwards to a local Ollama model, scans the reply — fail-closed at every step.",
  ]) doesList.append(h("li", "", item));
  does.append(doesList);
  grid.append(does);

  const limits = h("section", "panel");
  const lHead = h("div", "panel-head");
  lHead.append(h("h2", "", "Honest limitations"));
  limits.append(lHead);
  const limitList = h("ul", "reasons-list");
  for (const item of [
    "Heuristic rules, not a semantic model: novel phrasings and multilingual attacks can evade detection.",
    "Scores are heuristic weights (0–100), not probabilities.",
    "Evaluation metrics are measured on a co-developed synthetic dataset — internal consistency, not a real-world benchmark.",
    "Local-first deployment: authentication and tenant isolation are enforced, but public hosting requires the production steps in deployment.md (HTTPS, PF_DEMO_MODE=0, managed database).",
    "AI-assisted detection (e.g. Granite Guardian) is a pluggable interface only — not installed, no accuracy claimed. Rule-based detection is authoritative.",
  ]) limitList.append(h("li", "", item));
  limits.append(limitList);
  grid.append(limits);
  view.append(grid);

  const docs = h("section", "panel");
  const docHead = h("div", "panel-head");
  docHead.append(h("h2", "", "Documentation"));
  docs.append(docHead);
  const docGrid = h("div", "docs-grid");
  const docItems = [
    ["book", "README", "Quickstart, 2-minute faculty demo, project tour."],
    ["shield", "Threat model", "STRIDE analysis and trust boundaries (docs/THREAT_MODEL.md)."],
    ["code", "API reference", "Endpoints and contracts (docs/API.md)."],
    ["sparkles", "Platform & deployment", "SaaS architecture, Supabase/Render preparation and runbooks (deployment.md)."],
  ];
  for (const [iconName, name, desc] of docItems) {
    const card = h("div", "doc-card");
    const ic = h("span", "doc-icon");
    ic.append(icon(iconName, 18));
    card.append(ic, h("strong", "", name), h("p", "", desc));
    docGrid.append(card);
  }
  docs.append(docGrid);
  view.append(docs);
  root.append(view);
}
