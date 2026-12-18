// Settings (v3.0.0): real preferences (theme, motion, chart tables)
// persisted only in this browser, plus live engine information.

import { api } from "../api.js";
import { clear, errorState, h, skeleton } from "../components.js";
import { icon } from "../icons.js";
import { state } from "../state.js";
import { chartTablesDefault, motionPreference, setChartTablesDefault, setMotionPreference, setThemePreference, themePreference } from "../theme.js";

function segmented(options, current, onChange, label) {
  const wrap = h("div", "segmented");
  wrap.setAttribute("role", "group");
  wrap.setAttribute("aria-label", label);
  for (const [value, text] of options) {
    const btn = h("button", "", text);
    btn.type = "button";
    btn.dataset.value = value;
    btn.setAttribute("aria-pressed", value === current ? "true" : "false");
    btn.addEventListener("click", () => {
      for (const b of wrap.querySelectorAll("button")) b.setAttribute("aria-pressed", b.dataset.value === value ? "true" : "false");
      onChange(value);
    });
    wrap.append(btn);
  }
  return wrap;
}

function toggle(initial, onChange, label) {
  const btn = h("button", "switch");
  btn.type = "button";
  btn.setAttribute("role", "switch");
  btn.setAttribute("aria-checked", initial ? "true" : "false");
  btn.setAttribute("aria-label", label);
  btn.append(h("span", "switch-knob"));
  btn.addEventListener("click", () => {
    const next = btn.getAttribute("aria-checked") !== "true";
    btn.setAttribute("aria-checked", next ? "true" : "false");
    onChange(next);
  });
  return btn;
}

function settingRow(title, desc, control) {
  const row = h("div", "setting-row");
  const main = h("div", "setting-main");
  main.append(h("strong", "", title), h("p", "", desc));
  row.append(main, control);
  return row;
}

function infoRow(label, value) {
  const row = h("div", "info-row");
  row.append(h("span", "", label), h("span", "", value));
  return row;
}

export async function settingsActivated() {
  const root = document.getElementById("settings-root");
  if (!root) return;
  skeleton(root, 6);
  try {
    const status = await api.status();
    state.status = status;
    clear(root);
    const view = h("div", "view");
    const head = h("div", "page-head");
    const titleWrap = h("div");
    const title = h("h1", "", "Settings");
    title.id = "settings-title";
    titleWrap.append(h("span", "eyebrow", "System"), title, h("p", "page-sub", "Preferences are stored only in this browser. Engine information below comes from live backend probes."));
    head.append(titleWrap);
    view.append(head);

    const appearance = h("section", "panel");
    const aHead = h("div", "panel-head");
    aHead.append(h("h2", "", "Appearance"));
    appearance.append(aHead);
    appearance.append(
      settingRow("Theme", "Dark, light, or follow your system. Stored as pf-theme in this browser only.", segmented([["dark", "Dark"], ["light", "Light"], ["system", "System"]], themePreference(), (v) => setThemePreference(v), "Theme")),
      settingRow("Reduce motion", "Turns off transitions and animations across the console.", toggle(motionPreference() === "reduced", (v) => setMotionPreference(v ? "reduced" : "full"), "Reduce motion")),
      settingRow("Chart data tables", "Show the data table under charts by default (screen-reader and audit friendly).", toggle(chartTablesDefault(), (v) => setChartTablesDefault(v), "Show chart data tables by default")),
    );
    view.append(appearance);

    const grid = h("div", "grid-2");
    const engine = h("section", "panel");
    const eHead = h("div", "panel-head");
    eHead.append(h("h2", "", "Engine"));
    engine.append(eHead);
    engine.append(
      infoRow("Engine", `${status.engine_type} — ${status.engine_detail}`),
      infoRow("Version", `v${status.version}`),
      infoRow("Detection rules", `${status.rules_loaded} rules · rules v${status.rules_version}`),
      infoRow("Policy", `v${status.policy_version}`),
      infoRow("Database", status.database.status === "ok" ? "Healthy" : "Unavailable"),
      infoRow("Database path", status.database.storage),
      infoRow("Audit storage", status.database.stores),
    );
    const platform = status.platform || {};
    engine.append(
      infoRow("Edition", status.edition || "AI Security Platform"),
      infoRow("Platform database", platform.database_status === "ok" ? "Healthy" : "Unavailable"),
      infoRow("Demo mode", platform.demo_mode ? "On (local only — disable for production)" : "Off"),
      infoRow("Managed gateway", platform.gateway_enabled ? `Enabled (${platform.gateway_model})` : "Disabled (feature flag)"),
      infoRow("AI-assisted detection", platform.ai_detector?.enabled ? "Enabled" : "Off — interface only, rules authoritative"),
    );
    grid.append(engine);

    const privacy = h("section", "panel");
    const pHead = h("div", "panel-head");
    pHead.append(h("h2", "", "Privacy & AI tools"));
    privacy.append(pHead);
    const privNote = h("p", "muted small");
    privNote.textContent = "The audit log stores timestamps, direction, score, severity, action, category names, finding counts and source — never the submitted text or secret values. Sanitized text exists only in the scan response for allow/mask decisions.";
    privacy.append(privNote);
    const granite = status.granite || {};
    privacy.append(
      infoRow("Ollama (optional)", granite.available ? "Reachable on loopback" : "Not reachable (optional)"),
      infoRow("Granite model", granite.model || "granite4.2:3b"),
      infoRow("Granite available", granite.available ? "Yes" : "No"),
    );
    privacy.append(h("p", "muted small", "Granite is an optional local developer tool for manual review notes. Runtime detection is deterministic rules only — no AI model decides allow/block."));
    const docsBtn = h("a", "btn btn-secondary btn-sm");
    docsBtn.href = "#/about";
    docsBtn.append(icon("book", 14), h("span", "", "About & limitations"));
    privacy.append(docsBtn);
    grid.append(privacy);
    view.append(grid);
    root.append(view);
  } catch (error) {
    errorState(root, error.message, settingsActivated);
  }
}

export function mountSettings() {
  settingsActivated();
}
