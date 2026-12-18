// Security Policies (v3.0.0): read-only view of the actual loaded
// configuration — thresholds, priority order, masking kinds and the
// full rule catalogue. No edit/save controls exist because the
// backend policy is intentionally read-only.

import { api } from "../api.js";
import {
  clear, errorState, h, humanCategory, openDrawer, ruleDrawerBody,
  severityBadge, skeleton, thresholdScale,
} from "../components.js";
import { state } from "../state.js";

let ruleQuery = "";
let categoryFilter = "";
let severityFilter = "";

function renderRules() {
  const host = document.getElementById("pol-rules");
  if (!host) return;
  clear(host);
  const q = ruleQuery.trim().toLowerCase();
  const rules = (state.rules || []).filter((rule) => {
    if (categoryFilter && rule.category !== categoryFilter) return false;
    if (severityFilter && rule.severity !== severityFilter) return false;
    if (q && !`${rule.id} ${rule.category} ${humanCategory(rule.category)} ${rule.description}`.toLowerCase().includes(q)) return false;
    return true;
  });
  host.append(h("p", "muted small", `${rules.length} of ${(state.rules || []).length} rules shown.`));
  if (!rules.length) {
    host.append(h("p", "muted", "No rules match the current search and filters."));
    return;
  }
  const grid = h("div", "rule-grid");
  for (const rule of rules) {
    const card = h("button", "rule-card");
    card.type = "button";
    const head = h("span", "rule-card-head");
    head.append(h("span", "rule-id", rule.id), severityBadge(rule.severity), h("span", "chip", humanCategory(rule.category)));
    if (rule.explicit_block) head.append(h("span", "chip", "Explicit block"));
    card.append(head, h("p", "", rule.description));
    const meta = h("span", "rule-meta");
    meta.append(h("span", "", `Weight ${rule.weight}`), h("span", "", rule.owasp_llm || ""), h("span", "", rule.framework_note || ""));
    card.append(meta);
    card.addEventListener("click", () => openDrawer(`Rule ${rule.id}`, ruleDrawerBody(rule)));
    grid.append(card);
  }
  host.append(grid);
}

export async function policiesActivated() {
  const root = document.getElementById("pol-root");
  if (!root) return;
  skeleton(root, 6);
  try {
    const [policies, rulesData] = await Promise.all([api.policies(), api.rules()]);
    state.policies = policies;
    state.rules = rulesData.rules;
    clear(root);
    const view = h("div", "view");
    const head = h("div", "page-head");
    const titleWrap = h("div");
    const title = h("h1", "", "Security Policies");
    title.id = "pol-title";
    titleWrap.append(h("span", "eyebrow", "Security"), title, h("p", "page-sub", `Read-only view of the loaded policy configuration (policy v${policies.policy_version}, rules v${policies.rules_version}). Values come from the actual config files — the UI cannot drift from behaviour.`));
    head.append(titleWrap);
    view.append(head);

    const scalePanel = h("section", "panel");
    const sHead = h("div", "panel-head");
    const sTitle = h("div");
    sTitle.append(h("h2", "", "Risk thresholds"), h("p", "", "Heuristic score 0–100 (not a probability). Flag, hold and block never reach the protected application — fail-closed by design."));
    sHead.append(sTitle);
    scalePanel.append(sHead, thresholdScale(policies.thresholds));
    const cards = h("div", "policy-cards");
    cards.style.marginTop = "16px";
    for (const band of policies.bands) {
      const card = h("div", "policy-card");
      card.append(h("span", "policy-range", `Score ${band.range}`), h("strong", "", band.severity[0].toUpperCase() + band.severity.slice(1)), h("span", "muted small", band.action));
      cards.append(card);
    }
    scalePanel.append(cards);
    view.append(scalePanel);

    const grid = h("div", "grid-2");
    const priorityPanel = h("section", "panel");
    const pHead = h("div", "panel-head");
    pHead.append(h("h2", "", "Decision priority"));
    priorityPanel.append(pHead);
    const steps = h("div", "priority-steps");
    for (const step of policies.priority_order) {
      const item = h("div", "priority-step");
      item.append(h("span", "priority-num", step.step));
      const main = h("div");
      main.append(h("strong", "", step.name), h("p", "muted small", step.detail));
      item.append(main);
      steps.append(item);
    }
    priorityPanel.append(steps);
    priorityPanel.append(h("p", "muted small", `Explicit-block rules: ${(policies.explicit_block_rules || []).join(", ") || "none"}. Proceeding actions: ${(policies.proceeding_actions || []).join(", ")}.`));
    grid.append(priorityPanel);

    const maskPanel = h("section", "panel");
    const mHead = h("div", "panel-head");
    const mTitle = h("div");
    mTitle.append(h("h2", "", "Sensitive-data masking"), h("p", "", "Below the flag threshold, these patterns downgrade allow → mask. Only sanitized text proceeds; findings report kinds and counts, never raw values."));
    mHead.append(mTitle);
    maskPanel.append(mHead);
    const kinds = h("div", "chip-row");
    for (const kind of policies.masking_kinds || []) kinds.append(h("span", "chip mono", kind));
    maskPanel.append(kinds);
    maskPanel.append(h("p", "muted small", "Input and output are both scanned. Output scanning additionally flags system-prompt echo and secret leakage in AI responses."));
    grid.append(maskPanel);
    view.append(grid);

    const rulesPanel = h("section", "panel");
    const rHead = h("div", "panel-head");
    const rTitle = h("div");
    rTitle.append(h("h2", "", `Detection rules (${policies.rule_count})`), h("p", "", "Patterns stay server-side; descriptions, weights and framework mappings are public. Select a rule for remediation guidance."));
    rHead.append(rTitle);
    rulesPanel.append(rHead);
    const toolbar = h("div", "toolbar");
    const searchField = h("div", "field grow");
    const searchLabel = h("label", "", "Search rules");
    searchLabel.htmlFor = "pol-search";
    const search = h("input", "input");
    search.id = "pol-search";
    search.type = "search";
    search.placeholder = "Rule id, category or keyword…";
    search.addEventListener("input", () => { ruleQuery = search.value; renderRules(); });
    searchField.append(searchLabel, search);
    const catField = h("div", "field");
    const catLabel = h("label", "", "Category");
    catLabel.htmlFor = "pol-category";
    const catSelect = h("select", "select");
    catSelect.id = "pol-category";
    const allOpt = h("option", "", "All categories"); allOpt.value = "";
    catSelect.append(allOpt);
    for (const category of Object.keys(policies.categories || {})) {
      const opt = h("option", "", `${humanCategory(category)} (${policies.categories[category]})`);
      opt.value = category;
      catSelect.append(opt);
    }
    catSelect.addEventListener("change", () => { categoryFilter = catSelect.value; renderRules(); });
    catField.append(catLabel, catSelect);
    const sevField = h("div", "field");
    const sevLabel = h("label", "", "Severity");
    sevLabel.htmlFor = "pol-severity";
    const sevSelect = h("select", "select");
    sevSelect.id = "pol-severity";
    for (const [value, text] of [["", "All severities"], ["low", "Low"], ["medium", "Medium"], ["high", "High"], ["critical", "Critical"]]) {
      const opt = h("option", "", text); opt.value = value; sevSelect.append(opt);
    }
    sevSelect.addEventListener("change", () => { severityFilter = sevSelect.value; renderRules(); });
    sevField.append(sevLabel, sevSelect);
    toolbar.append(searchField, catField, sevField);
    rulesPanel.append(toolbar);
    const rulesHost = h("div");
    rulesHost.id = "pol-rules";
    rulesHost.style.marginTop = "14px";
    rulesPanel.append(rulesHost);
    view.append(rulesPanel);
    root.append(view);
    renderRules();
  } catch (error) {
    errorState(root, error.message, policiesActivated);
  }
}

export function mountPolicies() {
  policiesActivated();
}
