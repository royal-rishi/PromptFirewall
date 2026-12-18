// Threat Analytics, API Usage and Plans & Limits (v4.0.0).
// All numbers come from the platform backend; charts always have a
// data-table alternative.

import { platformApi } from "../api.js";
import { clear, h, skeleton } from "../components.js";
import {
  decisionBadge, emptyCard, errorCard, field, pageHead, requireOrg,
  selectInput, statCard,
} from "../platform.js";
import { table } from "./platform-apps.js";

function barRow(label, value, max, kind = "") {
  const row = h("div", "pf-bar-row");
  const track = h("div", "pf-bar-track");
  const fill = h("div", `pf-bar-fill ${kind}`.trim());
  fill.style.width = `${max ? Math.round((value / max) * 100) : 0}%`;
  track.append(fill);
  row.append(h("span", "pf-bar-label", label), track, h("strong", "", String(value)));
  return row;
}

export async function mountAnalytics() {
  const root = document.getElementById("analytics-root");
  if (!root) return;
  const org = requireOrg(root);
  if (!org) return;
  clear(root);
  root.append(pageHead("Threat Analytics", `Security outcomes for ${org.name}. Metadata only — no raw prompts.`));
  const body = h("div", "");
  root.append(body);

  async function load(days = 30) {
    skeleton(body, 5);
    try {
      const data = await platformApi.orgAnalytics(org.id, days);
      clear(body);
      const range = selectInput("analytics-range", [["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"]], String(days));
      range.addEventListener("change", () => load(Number(range.value)));
      body.append(field("Range", range));

      const byAction = data.by_action;
      const total = data.total_scans;
      const stats = h("div", "pf-grid-4");
      stats.append(
        statCard("Total scans", String(total)),
        statCard("Allowed", String(byAction.allow)),
        statCard("Masked", String(byAction.mask)),
        statCard("Prevented", String(byAction.flag + byAction.hold + byAction.block),
          `${byAction.flag} flagged · ${byAction.hold} held · ${byAction.block} blocked`),
      );
      body.append(stats);

      if (!total) {
        body.append(emptyCard("No security events in this range", "Run scans through the Playground or your API keys and they will appear here."));
        return;
      }

      const decisions = h("div", "card");
      decisions.append(h("h3", "", "Decision distribution"));
      const maxDecision = Math.max(...Object.values(byAction), 1);
      for (const [name, value] of Object.entries(byAction)) {
        decisions.append(barRow(name, value, maxDecision, `is-${name}`));
      }
      const decisionTable = table(["Decision", "Count"], Object.entries(byAction).map(([k, v]) => [decisionBadge(k), String(v)]));
      const decisionDetails = h("details", "pf-data-table");
      decisionDetails.append(h("summary", "", "View as data table"), decisionTable);
      decisions.append(decisionDetails);
      body.append(decisions);

      const categoryEntries = Object.entries(data.categories).sort((a, b) => b[1] - a[1]);
      const categories = h("div", "card");
      categories.append(h("h3", "", "Top threat categories"));
      if (!categoryEntries.length) {
        categories.append(h("p", "", "No threat categories recorded in this range."));
      } else {
        const maxCat = Math.max(...categoryEntries.map(([, count]) => count), 1);
        for (const [category, count] of categoryEntries) {
          categories.append(barRow(category.replaceAll("_", " "), count, maxCat));
        }
        const catTable = table(["Category", "Events"], categoryEntries.map(([c, n]) => [c, String(n)]));
        const details = h("details", "pf-data-table");
        details.append(h("summary", "", "View as data table"), catTable);
        categories.append(details);
      }
      body.append(categories);

      const series = h("div", "card");
      series.append(h("h3", "", "Daily activity"));
      const maxDay = Math.max(...data.series.map((s) => s.total), 1);
      for (const point of data.series) {
        series.append(barRow(point.date, point.total, maxDay));
      }
      const seriesTable = table(
        ["Date", "Total", "Prevented"],
        data.series.map((s) => [s.date, String(s.total), String(s.flag + s.hold + s.block)]),
      );
      const seriesDetails = h("details", "pf-data-table");
      seriesDetails.append(h("summary", "", "View as data table"), seriesTable);
      series.append(seriesDetails);
      body.append(series);
    } catch (error) {
      errorCard(body, error, () => load(days));
    }
  }
  load();
}

export async function mountUsage() {
  const root = document.getElementById("usage-root");
  if (!root) return;
  const org = requireOrg(root);
  if (!org) return;
  clear(root);
  root.append(pageHead("API Usage", "Monthly scan usage against your plan quota."));
  const body = h("div", "");
  root.append(body);
  skeleton(body, 4);
  try {
    const data = await platformApi.orgUsage(org.id);
    clear(body);
    const limit = data.plan.monthly_scan_limit;
    const used = data.totals.scans;
    const pct = limit ? Math.round((used / limit) * 100) : 0;
    const reset = new Date(data.period_start);
    reset.setUTCMonth(reset.getUTCMonth() + 1);
    const stats = h("div", "pf-grid-3");
    stats.append(
      statCard("Plan", data.plan.name),
      statCard("Scans this month", `${used} / ${limit.toLocaleString()}`, `${pct}% of quota`),
      statCard("Quota resets", reset.toISOString().slice(0, 10)),
    );
    body.append(stats);
    const progress = h("div", "card");
    progress.append(h("h3", "", "Monthly quota"));
    progress.append(barRow("Used", used, limit, pct >= 90 ? "is-block" : "is-allow"));
    if (pct >= 90) progress.append(h("p", "field-error", "You are close to your monthly quota. Upgrade your plan or wait for the reset."));
    body.append(progress);

    const totals = h("div", "pf-grid-4");
    totals.append(
      statCard("Scans", String(data.totals.scans)),
      statCard("Gateway calls", String(data.totals.gateway)),
      statCard("Rate limited", String(data.totals.rate_limited)),
      statCard("Errors", String(data.totals.errors)),
    );
    body.append(totals);

    body.append(h("h3", "pf-section-title", "Per-application usage (this month)"));
    if (!data.per_application.length) {
      body.append(emptyCard("No usage recorded yet", "API scans will appear here per application."));
    } else {
      body.append(table(
        ["Application", "Kind", "Count"],
        data.per_application.map((a) => [a.application_name, a.kind, String(a.count)]),
      ));
    }
  } catch (error) {
    errorCard(body, error, () => mountUsage());
  }
}

export async function mountPlans() {
  const root = document.getElementById("plans-root");
  if (!root) return;
  const org = requireOrg(root);
  if (!org) return;
  clear(root);
  root.append(pageHead("Plans & Limits", "Plan quotas are enforced by the backend. Payment integration is not enabled in this edition."));
  const body = h("div", "");
  root.append(body);
  skeleton(body, 3);
  try {
    const data = await platformApi.plans();
    const usage = await platformApi.orgUsage(org.id);
    clear(body);
    const grid = h("div", "pf-grid-4");
    for (const plan of data.plans) {
      const card = h("div", `card pf-plan${plan.code === usage.plan.code ? " is-current" : ""}`);
      card.append(h("h3", "", plan.name));
      if (plan.code === usage.plan.code) card.append(h("span", "pf-badge is-allow", "Current plan"));
      const list = h("ul", "pf-plan-features");
      list.append(
        h("li", "", `${plan.monthly_scan_limit.toLocaleString()} scans / month`),
        h("li", "", plan.monthly_gateway_limit ? `${plan.monthly_gateway_limit.toLocaleString()} gateway calls / month` : "Gateway not included"),
        h("li", "", `${plan.max_applications} applications`),
        h("li", "", `${plan.max_members} team members`),
      );
      card.append(list);
      grid.append(card);
    }
    body.append(grid);
    body.append(h("p", "pf-legal-note", "To change plans in this local edition, a platform administrator updates your subscription in the Super Admin portal. Online payments are disabled (feature flag: payments)."));
  } catch (error) {
    errorCard(body, error, () => mountPlans());
  }
}
