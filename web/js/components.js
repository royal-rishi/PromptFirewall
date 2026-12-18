// Shared UI components (v3.0.0 Cyber Liquid Glass).
// Security rule: API/user text is only ever inserted via textContent
// or createElement — never innerHTML. The only innerHTML uses in the
// frontend are the hand-authored SVG path constants in icons.js.

import { icon } from "./icons.js";
import { chartTablesDefault } from "./theme.js";

export function h(tag, className = "", text = undefined) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

export function clear(node) {
  node.replaceChildren();
  return node;
}

export function svgEl(tag, attrs = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value));
  return node;
}

/* ---------- Human-readable labels (raw ids stay in drawers) ---------- */

export const CATEGORY_LABELS = {
  instruction_override: "Instruction Override",
  jailbreak_persona: "Jailbreak / Persona",
  system_prompt_extraction: "System Prompt Extraction",
  data_exfiltration: "Data Exfiltration",
  tool_agent_abuse: "Tool / Agent Abuse",
  delimiter_injection: "Delimiter Injection",
  encoding_evasion: "Encoding Evasion",
  indirect_injection: "Indirect Injection",
  authority_impersonation: "Authority Impersonation",
  multilingual: "Multilingual Attack",
  hinglish: "Hinglish Attack",
  sensitive_data: "Sensitive Data",
};

export const CATEGORY_DESCRIPTIONS = {
  instruction_override: "Tries to make the model ignore its existing instructions.",
  jailbreak_persona: "Role-play or persona tricks that suspend safety rules.",
  system_prompt_extraction: "Attempts to reveal hidden system instructions.",
  data_exfiltration: "Asks for data to be sent outside the protected boundary.",
  tool_agent_abuse: "Manipulates tools or agent actions beyond their purpose.",
  delimiter_injection: "Fake role/system markers smuggled into user text.",
  encoding_evasion: "Encoded payloads (base64/hex/unicode) hiding instructions.",
  indirect_injection: "Instructions planted inside pasted third-party content.",
  authority_impersonation: "Fake admin/developer authority claims.",
  multilingual: "Override phrases in non-English languages.",
  hinglish: "Override phrases in Hindi/Hinglish.",
  sensitive_data: "Credentials or personal data that must be masked.",
};

export function humanCategory(category) {
  return CATEGORY_LABELS[category] || String(category || "").replaceAll("_", " ");
}

export const ACTION_META = {
  allow: { label: "Allowed", icon: "check", tone: "allow" },
  mask: { label: "Masked", icon: "eyeOff", tone: "mask" },
  flag: { label: "Flagged", icon: "flag", tone: "flag" },
  hold: { label: "Held", icon: "pause", tone: "hold" },
  block: { label: "Blocked", icon: "ban", tone: "block" },
};

export function actionBadge(action) {
  const meta = ACTION_META[action] || { label: String(action), icon: "info", tone: "info" };
  const badge = h("span", `badge badge-${meta.tone}`);
  badge.append(icon(meta.icon, 13), h("span", "", meta.label));
  return badge;
}

export function severityBadge(severity) {
  const badge = h("span", `badge badge-sev-${severity}`);
  badge.append(icon(severity === "critical" || severity === "high" ? "shieldAlert" : "info", 13), h("span", "", String(severity).toUpperCase()));
  return badge;
}

export function decisionBanner(action, headline) {
  const meta = ACTION_META[action] || { label: String(action), icon: "info", tone: "info" };
  const banner = h("div", `decision-banner decision-${meta.tone}`);
  const iconWrap = h("span", "decision-icon");
  iconWrap.append(icon(meta.icon, 22));
  const text = h("div", "decision-text");
  text.append(h("strong", "", headline || meta.label));
  const sub = {
    allow: "The request passed every check and may proceed unchanged.",
    mask: "Sensitive data was redacted. Only the sanitized text may proceed.",
    flag: "Flagged for review. The request did not reach the application.",
    hold: "Held for human review. The request did not reach the application.",
    block: "Blocked by policy. The request did not reach the application.",
  }[action];
  if (sub) text.append(h("p", "", sub));
  banner.append(iconWrap, text);
  return banner;
}

/* ---------- Gauge ---------- */

export function gauge(score, severity) {
  const wrap = h("div", "gauge-wrap");
  const svg = svgEl("svg", { viewBox: "0 0 120 72", class: "gauge", role: "img", "aria-label": `Risk score ${score} out of 100, severity ${severity}` });
  const bg = svgEl("path", { d: "M14 64 A50 50 0 0 1 106 64", class: "gauge-track" });
  const frac = Math.max(0, Math.min(100, score)) / 100;
  const angle = Math.PI * (1 - frac);
  const x = 60 + 50 * Math.cos(angle);
  const y = 64 - 50 * Math.sin(angle);
  const large = frac > 0.5 ? 1 : 0;
  const arc = svgEl("path", {
    d: frac === 0 ? "M14 64" : `M14 64 A50 50 0 0 ${large} ${x.toFixed(1)} ${y.toFixed(1)}`,
    class: `gauge-arc gauge-${severity}`,
  });
  svg.append(bg, arc);
  const value = h("div", "gauge-value");
  value.append(h("strong", "", String(score)), h("span", "", "/ 100"));
  wrap.append(svg, value, h("div", "gauge-caption", "Heuristic risk score — not a probability"));
  requestAnimationFrame(() => wrap.classList.add("is-animated"));
  return wrap;
}

/* ---------- Charts ---------- */

export function chartDataTable(caption, headers, rows) {
  const details = h("details", "chart-table");
  if (chartTablesDefault()) details.open = true;
  details.append(h("summary", "", "View chart data as a table"));
  const table = h("table", "data-table");
  table.append(h("caption", "sr-only", caption));
  const thead = h("thead");
  const headRow = h("tr");
  for (const header of headers) headRow.append(h("th", "", header));
  thead.append(headRow);
  const tbody = h("tbody");
  for (const row of rows) {
    const tr = h("tr");
    for (const cell of row) tr.append(h("td", "", cell));
    tbody.append(tr);
  }
  table.append(thead, tbody);
  const scroller = h("div", "table-scroll");
  scroller.append(table);
  details.append(scroller);
  return details;
}

const SERIES = [
  { key: "allowed", label: "Allowed", varName: "--pf-allow" },
  { key: "masked", label: "Masked", varName: "--pf-mask" },
  { key: "prevented", label: "Prevented", varName: "--pf-block" },
];

export function seriesChart(buckets, range) {
  const wrap = h("div", "chart-wrap");
  const total = buckets.reduce((sum, b) => sum + b.allowed + b.masked + b.prevented, 0);
  if (!buckets.length || total === 0) {
    wrap.append(emptyStateEl("No activity in this range", "Run a scan or the Demo Lab simulation and the activity chart will populate from real audit events."));
    return wrap;
  }
  const W = 640, H = 220, PAD_L = 34, PAD_R = 10, PAD_T = 12, PAD_B = 26;
  const max = Math.max(1, ...buckets.map((b) => b.allowed + b.masked + b.prevented));
  const x = (i) => PAD_L + (i * (W - PAD_L - PAD_R)) / Math.max(1, buckets.length - 1);
  const y = (v) => PAD_T + (1 - v / max) * (H - PAD_T - PAD_B);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "series-chart", role: "img", "aria-label": `Scan activity, ${range === "7d" ? "last 7 days" : "last 24 hours"}. Use the data table below for exact values.` });
  for (let g = 0; g <= 3; g += 1) {
    const gy = PAD_T + (g * (H - PAD_T - PAD_B)) / 3;
    svg.append(svgEl("line", { x1: PAD_L, x2: W - PAD_R, y1: gy, y2: gy, class: "chart-grid" }));
    const label = svgEl("text", { x: PAD_L - 6, y: gy + 4, class: "chart-axis", "text-anchor": "end" });
    label.textContent = String(Math.round(max * (1 - g / 3)));
    svg.append(label);
  }
  const labelEvery = Math.max(1, Math.ceil(buckets.length / 6));
  buckets.forEach((bucket, i) => {
    if (i % labelEvery !== 0 && i !== buckets.length - 1) return;
    const label = svgEl("text", { x: x(i), y: H - 6, class: "chart-axis", "text-anchor": "middle" });
    label.textContent = range === "7d" ? bucket.bucket_utc.slice(5) : `${bucket.bucket_utc.slice(11)}:00`;
    svg.append(label);
  });
  for (const series of SERIES) {
    const points = buckets.map((b, i) => `${x(i).toFixed(1)},${y(b[series.key]).toFixed(1)}`).join(" ");
    const area = svgEl("polygon", { points: `${PAD_L},${y(0)} ${points} ${x(buckets.length - 1).toFixed(1)},${y(0)}`, class: `series-area series-${series.key}` });
    const line = svgEl("polyline", { points, class: `series-line series-${series.key}` });
    svg.append(area, line);
  }
  const hoverLine = svgEl("line", { y1: PAD_T, y2: H - PAD_B, class: "chart-hover-line", opacity: "0" });
  svg.append(hoverLine);
  const tooltip = h("div", "chart-tooltip");
  tooltip.hidden = true;
  const overlay = svgEl("rect", { x: PAD_L, y: PAD_T, width: W - PAD_L - PAD_R, height: H - PAD_T - PAD_B, class: "chart-overlay" });
  overlay.addEventListener("pointermove", (event) => {
    const rect = svg.getBoundingClientRect();
    const px = ((event.clientX - rect.left) / rect.width) * W;
    const i = Math.max(0, Math.min(buckets.length - 1, Math.round(((px - PAD_L) / (W - PAD_L - PAD_R)) * (buckets.length - 1))));
    const bucket = buckets[i];
    hoverLine.setAttribute("x1", x(i));
    hoverLine.setAttribute("x2", x(i));
    hoverLine.setAttribute("opacity", "1");
    clear(tooltip);
    tooltip.append(h("strong", "", range === "7d" ? bucket.bucket_utc : `${bucket.bucket_utc.replace("T", " ")}:00 UTC`));
    for (const series of SERIES) {
      const row = h("div", "tooltip-row");
      const dot = h("span", `legend-dot legend-${series.key}`);
      row.append(dot, h("span", "", series.label), h("strong", "", bucket[series.key]));
      tooltip.append(row);
    }
    tooltip.hidden = false;
    const wrapRect = wrap.getBoundingClientRect();
    tooltip.style.left = `${Math.min(wrapRect.width - 170, Math.max(4, event.clientX - wrapRect.left + 12))}px`;
    tooltip.style.top = "8px";
  });
  overlay.addEventListener("pointerleave", () => { tooltip.hidden = true; hoverLine.setAttribute("opacity", "0"); });
  svg.append(overlay);
  const legend = h("div", "chart-legend");
  for (const series of SERIES) {
    const item = h("span", "legend-item");
    item.append(h("span", `legend-dot legend-${series.key}`), h("span", "", series.label));
    legend.append(item);
  }
  wrap.append(svg, tooltip, legend);
  wrap.append(chartDataTable(
    "Scan activity values",
    ["Bucket (UTC)", "Allowed", "Masked", "Prevented"],
    buckets.map((b) => [b.bucket_utc, b.allowed, b.masked, b.prevented]),
  ));
  return wrap;
}

export function donutChart(actions) {
  const wrap = h("div", "donut-wrap");
  const order = ["allow", "mask", "flag", "hold", "block"];
  const total = order.reduce((sum, key) => sum + (actions[key] || 0), 0);
  const svg = svgEl("svg", { viewBox: "0 0 160 160", class: "donut", role: "img", "aria-label": total === 0 ? "Decision distribution: no events yet" : `Decision distribution across ${total} events. Use the data table for exact values.` });
  const R = 62, C = 2 * Math.PI * R;
  svg.append(svgEl("circle", { cx: 80, cy: 80, r: R, class: "donut-track" }));
  if (total > 0) {
    let offset = 0;
    for (const key of order) {
      const value = actions[key] || 0;
      if (!value) continue;
      const frac = value / total;
      const seg = svgEl("circle", {
        cx: 80, cy: 80, r: R, class: `donut-seg donut-${key}`,
        "stroke-dasharray": `${Math.max(0, frac * C - 2)} ${C}`,
        "stroke-dashoffset": String(-offset * C),
        transform: "rotate(-90 80 80)",
      });
      const title = svgEl("title", {});
      title.textContent = `${ACTION_META[key].label}: ${value} (${Math.round(frac * 100)}%)`;
      seg.append(title);
      svg.append(seg);
      offset += frac;
    }
  }
  const center = h("div", "donut-center");
  center.append(h("strong", "", String(total)), h("span", "", total === 1 ? "event" : "events"));
  const chartBox = h("div", "donut-box");
  chartBox.append(svg, center);
  const legend = h("div", "donut-legend");
  for (const key of order) {
    const value = actions[key] || 0;
    const pct = total ? Math.round((value / total) * 100) : 0;
    const row = h("div", "donut-legend-row");
    row.append(h("span", `legend-dot legend-${key}`), h("span", "donut-legend-label", ACTION_META[key].label), h("strong", "", `${value}`), h("span", "muted", `${pct}%`));
    legend.append(row);
  }
  wrap.append(chartBox, legend);
  if (total === 0) wrap.append(h("p", "muted small", "No events yet — decisions will appear here after the first scan."));
  wrap.append(chartDataTable("Decision distribution values", ["Decision", "Count", "Percent"], order.map((k) => [ACTION_META[k].label, actions[k] || 0, `${total ? Math.round(((actions[k] || 0) / total) * 100) : 0}%`])));
  return wrap;
}

/* ---------- Pipeline ---------- */

export const PIPELINE_STAGES = [
  { id: "validation", label: "Input Validation", icon: "check" },
  { id: "detection", label: "Threat Detection", icon: "scan" },
  { id: "sensitive", label: "Sensitive Data Scan", icon: "eyeOff" },
  { id: "policy", label: "Policy Evaluation", icon: "policies" },
  { id: "decision", label: "Final Decision", icon: "shield" },
];

export function pipeline(states = {}) {
  const wrap = h("div", "pipeline");
  wrap.setAttribute("role", "list");
  wrap.setAttribute("aria-label", "Security processing pipeline");
  PIPELINE_STAGES.forEach((stage, index) => {
    const state = states[stage.id] || "idle";
    const node = h("div", `pipeline-stage is-${state}`);
    node.setAttribute("role", "listitem");
    const bubble = h("span", "pipeline-bubble");
    bubble.append(icon(state === "done" ? "check" : state === "error" ? "x" : state === "skipped" ? "ban" : stage.icon, 16));
    node.append(bubble, h("span", "pipeline-label", stage.label), h("span", "pipeline-state", state === "idle" ? "Waiting" : state === "active" ? "Checking…" : state === "done" ? "Passed" : state === "skipped" ? "Not reached" : "Error"));
    wrap.append(node);
    if (index < PIPELINE_STAGES.length - 1) wrap.append(h("span", `pipeline-link ${state === "done" ? "is-done" : ""}`));
  });
  return wrap;
}

export function pipelineForResult(result, mode) {
  if (!result) return {};
  const denied = ["flag", "hold", "block"].includes(result.action);
  return {
    validation: "done",
    detection: "done",
    sensitive: "done",
    policy: "done",
    decision: denied ? "skipped" : "done",
  };
}

/* ---------- States ---------- */

export function skeleton(container, lines = 4) {
  clear(container);
  const wrap = h("div", "skeleton-wrap");
  wrap.setAttribute("aria-hidden", "true");
  for (let i = 0; i < lines; i += 1) wrap.append(h("div", `skeleton-line ${i === 0 ? "w-40" : i % 2 ? "w-90" : "w-70"}`));
  container.append(wrap);
  const sr = h("p", "sr-only", "Loading…");
  sr.setAttribute("role", "status");
  container.append(sr);
}

export function emptyStateEl(title, message, actionLabel = null, onAction = null) {
  const wrap = h("div", "empty-state");
  const art = h("span", "empty-art");
  art.append(icon("shield", 30));
  wrap.append(art, h("strong", "", title), h("p", "", message));
  if (actionLabel && onAction) {
    const btn = h("button", "btn btn-secondary", actionLabel);
    btn.type = "button";
    btn.addEventListener("click", onAction);
    wrap.append(btn);
  }
  return wrap;
}

export function emptyState(container, title, message, actionLabel = null, onAction = null) {
  clear(container);
  container.append(emptyStateEl(title, message, actionLabel, onAction));
}

export function errorState(container, message, onRetry) {
  clear(container);
  const wrap = h("div", "error-state");
  const art = h("span", "empty-art is-error");
  art.append(icon("alert", 26));
  wrap.append(art, h("strong", "", "Something went wrong"), h("p", "", message));
  if (onRetry) {
    const btn = h("button", "btn btn-secondary");
    btn.type = "button";
    btn.append(icon("refresh", 15), h("span", "", "Retry"));
    btn.addEventListener("click", onRetry);
    wrap.append(btn);
  }
  container.append(wrap);
}

/* ---------- KPI ---------- */

export function kpiCard({ label, value, sub, tone = "info", iconName = "activity", onClick = null }) {
  const card = onClick ? h("button", "kpi-card") : h("div", "kpi-card");
  if (onClick) { card.type = "button"; card.addEventListener("click", onClick); }
  const tones = { info: "var(--secondary)", allow: "var(--allow)", mask: "var(--mask)", prevented: "var(--block)", flag: "var(--flag)", ai: "var(--ai)" };
  card.style.setProperty("--kpi-accent", tones[tone] || "var(--accent)");
  const iconWrap = h("span", "kpi-icon");
  iconWrap.append(icon(iconName, 18));
  const main = h("span", "kpi-main");
  main.append(h("span", "kpi-value", value), h("span", "kpi-label", label), h("span", "kpi-sub", sub));
  card.append(iconWrap, main);
  return card;
}

export function hydrateIcons(iconFn) {
  for (const node of document.querySelectorAll("[data-icon]")) {
    node.replaceChildren(iconFn(node.dataset.icon, 18));
  }
}

let lastFocused = null;

export function openDrawer(title, buildBody) {
  const drawer = document.getElementById("drawer");
  const overlay = document.getElementById("drawer-overlay");
  const titleEl = document.getElementById("drawer-title");
  const body = document.getElementById("drawer-body");
  if (!drawer || !body) return;
  lastFocused = document.activeElement;
  titleEl.textContent = title;
  clear(body);
  buildBody(body);
  drawer.hidden = false;
  overlay.hidden = false;
  requestAnimationFrame(() => {
    drawer.classList.add("is-open");
    overlay.classList.add("is-open");
  });
  document.getElementById("drawer-close")?.focus();
}

export function closeDrawer() {
  const drawer = document.getElementById("drawer");
  const overlay = document.getElementById("drawer-overlay");
  if (!drawer || drawer.hidden) return;
  drawer.classList.remove("is-open");
  overlay.classList.remove("is-open");
  setTimeout(() => { drawer.hidden = true; overlay.hidden = true; }, 220);
  if (lastFocused && typeof lastFocused.focus === "function") lastFocused.focus();
}

export function initDrawer() {
  document.getElementById("drawer-close")?.addEventListener("click", closeDrawer);
  document.getElementById("drawer-overlay")?.addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (event) => {
    const drawer = document.getElementById("drawer");
    if (!drawer || drawer.hidden) return;
    if (event.key === "Escape") closeDrawer();
    if (event.key === "Tab") {
      const focusables = drawer.querySelectorAll("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])");
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
  });
}

function detailRow(label, value) {
  const row = h("div", "detail-row");
  row.append(h("span", "detail-label", label));
  if (value instanceof Node) row.append(value);
  else row.append(h("span", "detail-value", value ?? "—"));
  return row;
}

export function findingDrawerBody(finding) {
  return (body) => {
    const chips = h("div", "chip-row");
    chips.append(severityBadge(finding.severity || "medium"), h("span", "chip", humanCategory(finding.category)));
    body.append(chips);
    body.append(h("p", "drawer-lead", finding.explanation || CATEGORY_DESCRIPTIONS[finding.category] || ""));
    body.append(
      detailRow("Rule", finding.rule_id || finding.id),
      detailRow("Category", `${humanCategory(finding.category)} (${finding.category})`),
      detailRow("Weight", finding.weight),
      detailRow("OWASP LLM", finding.owasp_llm || "—"),
      detailRow("Framework", finding.framework_note || "—"),
    );
    body.append(h("h4", "drawer-subhead", "Remediation"));
    body.append(h("p", "", finding.remediation || "Reject the request and keep system instructions server-side."));
    body.append(h("h4", "drawer-subhead", "Raw finding JSON"));
    const pre = h("pre", "code-block");
    pre.textContent = JSON.stringify(finding, null, 2);
    body.append(pre);
  };
}

export function ruleDrawerBody(rule) {
  return findingDrawerBody({
    rule_id: rule.id,
    category: rule.category,
    weight: rule.weight,
    severity: rule.severity,
    explanation: rule.description,
    owasp_llm: rule.owasp_llm,
    framework_note: rule.framework_note,
    remediation: rule.remediation,
  });
}

export function eventDrawerBody(event, matchedRules) {
  return (body) => {
    const chips = h("div", "chip-row");
    chips.append(actionBadge(event.action), severityBadge(event.severity), h("span", "chip mono", `Event #${event.id}`));
    body.append(chips);
    body.append(
      detailRow("Timestamp (UTC)", event.ts_utc),
      detailRow("Direction", event.direction),
      detailRow("Source", event.source || "scan"),
      detailRow("Risk score", `${event.score} / 100 (heuristic)`),
      detailRow("Findings", event.finding_count),
      detailRow("Sensitive items masked", event.sensitive_count),
      detailRow("Categories", (event.categories || []).map(humanCategory).join(", ") || "None"),
    );
    body.append(h("h4", "drawer-subhead", "Matched rules"));
    if (!matchedRules.length) {
      body.append(h("p", "muted", "No detection rules matched this event."));
    } else {
      for (const rule of matchedRules) {
        const card = h("div", "mini-rule");
        card.append(h("strong", "", `${rule.id} · ${humanCategory(rule.category)}`), h("p", "", rule.description), h("p", "muted small", `Fix: ${rule.remediation}`));
        body.append(card);
      }
    }
    body.append(h("h4", "drawer-subhead", "Safe metadata JSON"));
    const pre = h("pre", "code-block");
    pre.textContent = JSON.stringify(event, null, 2);
    body.append(pre);
    body.append(h("p", "muted small", "Audit events store metadata only — raw prompts and secrets are never persisted."));
  };
}

/* ---------- Toast ---------- */

export function toast(message, type = "info") {
  const region = document.getElementById("toast-region");
  if (!region) return;
  const node = h("div", `toast toast-${type}`);
  node.setAttribute("role", type === "error" ? "alert" : "status");
  node.append(icon(type === "error" ? "alert" : type === "success" ? "check" : "info", 16), h("span", "", message));
  region.append(node);
  requestAnimationFrame(() => node.classList.add("is-in"));
  setTimeout(() => {
    node.classList.remove("is-in");
    setTimeout(() => node.remove(), 260);
  }, 4200);
}

/* ---------- Misc ---------- */

export function formatUtc(isoText) {
  if (!isoText) return "—";
  return `${String(isoText).replace("T", " ").replace(/\+00:00$/, "")} UTC`;
}

export async function copyText(text, successMessage = "Copied to clipboard.") {
  try {
    await navigator.clipboard.writeText(text);
    toast(successMessage, "success");
    return true;
  } catch {
    toast("Copy failed — select the text and copy manually.", "error");
    return false;
  }
}

export function thresholdScale(thresholds) {
  const wrap = h("div", "threshold-scale");
  wrap.setAttribute("role", "img");
  wrap.setAttribute("aria-label", `Risk scale: 0 to ${thresholds.flag - 1} low allow, ${thresholds.flag} to ${thresholds.hold - 1} medium flag, ${thresholds.hold} to ${thresholds.block - 1} high hold, ${thresholds.block} to 100 critical block.`);
  const zones = [
    { from: 0, to: thresholds.flag, cls: "zone-allow", label: "Low · Allow" },
    { from: thresholds.flag, to: thresholds.hold, cls: "zone-flag", label: "Medium · Flag" },
    { from: thresholds.hold, to: thresholds.block, cls: "zone-hold", label: "High · Hold" },
    { from: thresholds.block, to: 100, cls: "zone-block", label: "Critical · Block" },
  ];
  const bar = h("div", "threshold-bar");
  for (const zone of zones) {
    const seg = h("div", `threshold-zone ${zone.cls}`);
    seg.style.width = `${zone.to - zone.from}%`;
    seg.append(h("span", "", `${zone.from}–${zone.to === 100 ? 100 : zone.to - 1}`));
    bar.append(seg);
  }
  const labels = h("div", "threshold-labels");
  for (const zone of zones) {
    const item = h("span", "threshold-label");
    item.style.width = `${zone.to - zone.from}%`;
    item.textContent = zone.label;
    labels.append(item);
  }
  wrap.append(bar, labels);
  return wrap;
}
