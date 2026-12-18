// Threat Logs (v3.0.0): security event explorer with search, filters,
// sortable columns, pagination, CSV export and a metadata drawer.
// Only safe audit metadata is ever shown — no raw prompts or secrets.

import { api } from "../api.js";
import {
  actionBadge, clear, emptyState, errorState, eventDrawerBody,
  formatUtc, h, humanCategory, openDrawer, severityBadge, skeleton, toast,
} from "../components.js";
import { icon } from "../icons.js";
import { rulesForCategories, state } from "../state.js";

const PAGE_SIZE = 15;
let filters = { q: "", action: "", direction: "", severity: "", category: "", range: "all", source: "", sort: "created_desc", offset: 0 };
let lastTotal = 0;
let searchTimer = null;

function params() {
  const p = { limit: PAGE_SIZE, offset: filters.offset, sort: filters.sort, range: filters.range };
  if (filters.q) p.q = filters.q;
  if (filters.action) p.action = filters.action;
  if (filters.direction) p.direction = filters.direction;
  if (filters.severity) p.severity = filters.severity;
  if (filters.category) p.category = filters.category;
  if (filters.source) p.source = filters.source;
  return p;
}

function hasActiveFilters() {
  return Boolean(filters.q || filters.action || filters.direction || filters.severity || filters.category || filters.source || filters.range !== "all");
}

function sortHeader(label, key) {
  const th = h("th", "sortable", label);
  th.setAttribute("scope", "col");
  const active = filters.sort.startsWith(key);
  th.setAttribute("aria-sort", active ? (filters.sort.endsWith("asc") ? "ascending" : "descending") : "none");
  if (active) th.append(h("span", "sort-arrow", filters.sort.endsWith("asc") ? "▲" : "▼"));
  th.addEventListener("click", () => {
    if (filters.sort === `${key}_desc`) filters.sort = `${key}_asc`;
    else filters.sort = `${key}_desc`;
    filters.offset = 0;
    refresh();
  });
  return th;
}

async function refresh() {
  const host = document.getElementById("logs-results");
  if (!host) return;
  skeleton(host, 5);
  try {
    const data = await api.logs(params());
    lastTotal = data.total;
    renderTable(data);
    renderPagination();
  } catch (error) {
    errorState(host, error.message, refresh);
  }
}

function renderTable(data) {
  const host = document.getElementById("logs-results");
  clear(host);
  const countLine = h("p", "muted small", `${data.total} event${data.total === 1 ? "" : "s"} match the current filters.`);
  host.append(countLine);
  if (!data.events.length) {
    if (hasActiveFilters()) {
      emptyState(host, "No events match these filters", "Try widening the date range or clearing a filter — the events themselves are still recorded.", "Clear all filters", clearFilters);
    } else {
      emptyState(host, "No threat events yet", "Run a scan or the Demo Lab simulation and security events will be recorded here (metadata only).");
    }
    return;
  }
  const scroller = h("div", "table-scroll");
  scroller.setAttribute("role", "region");
  scroller.setAttribute("aria-label", "Threat events table");
  const table = h("table", "data-table");
  table.append(h("caption", "sr-only", "Security audit events, metadata only"));
  const thead = h("thead");
  const headRow = h("tr");
  headRow.append(
    sortHeader("Time (UTC)", "created"),
    h("th", "", "Event ID"),
    h("th", "", "Direction"),
    h("th", "", "Threat category"),
    sortHeader("Risk", "score"),
    h("th", "", "Decision"),
    h("th", "", "Details"),
  );
  thead.append(headRow);
  const tbody = h("tbody");
  for (const event of data.events) {
    const tr = h("tr");
    const risk = h("td");
    risk.append(h("span", "mono", event.score), document.createTextNode(" "), severityBadge(event.severity));
    const decision = h("td"); decision.append(actionBadge(event.action));
    const details = h("td");
    const btn = h("button", "btn btn-ghost btn-sm", "Details");
    btn.type = "button";
    btn.addEventListener("click", () => openDrawer(`Event #${event.id}`, eventDrawerBody(event, rulesForCategories(event.categories))));
    details.append(btn);
    tr.append(
      h("td", "mono", formatUtc(event.ts_utc)),
      h("td", "mono", `#${event.id}`),
      h("td", "", event.direction),
      h("td", "", (event.categories || []).map(humanCategory).join(", ") || "—"),
      risk, decision, details,
    );
    tbody.append(tr);
  }
  table.append(thead, tbody);
  scroller.append(table);
  host.append(scroller);
}

function renderPagination() {
  const info = document.getElementById("logs-page-info");
  const prev = document.getElementById("logs-prev");
  const next = document.getElementById("logs-next");
  if (!info) return;
  const page = Math.floor(filters.offset / PAGE_SIZE) + 1;
  const pages = Math.max(1, Math.ceil(lastTotal / PAGE_SIZE));
  info.textContent = `Page ${page} of ${pages} · ${lastTotal} events`;
  prev.disabled = filters.offset <= 0;
  next.disabled = filters.offset + PAGE_SIZE >= lastTotal;
}

function clearFilters() {
  filters = { q: "", action: "", direction: "", severity: "", category: "", range: "all", source: "", sort: "created_desc", offset: 0 };
  for (const id of ["logs-q", "logs-action", "logs-direction", "logs-severity", "logs-category", "logs-source"]) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  const rangeEl = document.getElementById("logs-range");
  if (rangeEl) rangeEl.value = "all";
  refresh();
}

async function exportCsv() {
  try {
    const data = await api.logs({ ...params(), limit: 200, offset: 0 });
    const header = "id,ts_utc,direction,score,severity,action,categories,finding_count,sensitive_count,source";
    const lines = data.events.map((e) => [e.id, e.ts_utc, e.direction, e.score, e.severity, e.action, `"${(e.categories || []).join(";")}"`, e.finding_count, e.sensitive_count, e.source].join(","));
    const blob = new Blob([[header, ...lines].join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "promptfirewall-threat-logs.csv";
    a.click();
    URL.revokeObjectURL(url);
    toast(`Exported ${data.events.length} events (metadata only).`, "success");
  } catch (error) {
    toast(error.message, "error");
  }
}

function selectField(id, label, options) {
  const field = h("div", "field");
  const lab = h("label", "", label);
  lab.htmlFor = id;
  const select = h("select", "select");
  select.id = id;
  for (const [value, text] of options) {
    const opt = h("option", "", text);
    opt.value = value;
    select.append(opt);
  }
  field.append(lab, select);
  return { field, select };
}

export function mountThreatLogs() {
  const root = document.getElementById("logs-root");
  if (!root) return;
  clear(root);
  const view = h("div", "view");
  const head = h("div", "page-head");
  const titleWrap = h("div");
  const title = h("h1", "", "Threat Logs");
  title.id = "logs-title";
  titleWrap.append(h("span", "eyebrow", "Security"), title, h("p", "page-sub", "Every scan decision, recorded as safe metadata. Search, filter and inspect — raw prompts are never stored."));
  head.append(titleWrap);
  view.append(head);

  const panel = h("section", "panel");
  const toolbar = h("div", "toolbar");
  const searchField = h("div", "field grow");
  const searchLabel = h("label", "", "Search");
  searchLabel.htmlFor = "logs-q";
  const search = h("input", "input");
  search.id = "logs-q";
  search.type = "search";
  search.placeholder = "Category, action, direction or event ID…";
  search.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => { filters.q = search.value.trim(); filters.offset = 0; refresh(); }, 300);
  });
  searchField.append(searchLabel, search);
  toolbar.append(searchField);

  const actionF = selectField("logs-action", "Decision", [["", "All decisions"], ["allow", "Allowed"], ["mask", "Masked"], ["flag", "Flagged"], ["hold", "Held"], ["block", "Blocked"]]);
  actionF.select.addEventListener("change", () => { filters.action = actionF.select.value; filters.offset = 0; refresh(); });
  const dirF = selectField("logs-direction", "Direction", [["", "All"], ["input", "Input"], ["output", "Output"], ["demo", "Demo"]]);
  dirF.select.addEventListener("change", () => { filters.direction = dirF.select.value; filters.offset = 0; refresh(); });
  const sevF = selectField("logs-severity", "Severity", [["", "All"], ["low", "Low"], ["medium", "Medium"], ["high", "High"], ["critical", "Critical"]]);
  sevF.select.addEventListener("change", () => { filters.severity = sevF.select.value; filters.offset = 0; refresh(); });
  const catField = h("div", "field");
  const catLabel = h("label", "", "Category");
  catLabel.htmlFor = "logs-category";
  const catInput = h("input", "input");
  catInput.id = "logs-category";
  catInput.placeholder = "e.g. instruction_override";
  catInput.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => { filters.category = catInput.value.trim(); filters.offset = 0; refresh(); }, 300);
  });
  catField.append(catLabel, catInput);
  const rangeF = selectField("logs-range", "Date", [["all", "All time"], ["today", "Today (UTC)"], ["7d", "Last 7 days"]]);
  rangeF.select.addEventListener("change", () => { filters.range = rangeF.select.value; filters.offset = 0; refresh(); });
  const sourceF = selectField("logs-source", "Source", [["", "All sources"], ["scan", "Scan"], ["demo", "Demo"], ["simulate", "Simulate"], ["seed", "Seed"]]);
  sourceF.select.addEventListener("change", () => { filters.source = sourceF.select.value; filters.offset = 0; refresh(); });
  toolbar.append(actionF.field, dirF.field, sevF.field, catField, rangeF.field, sourceF.field);

  const clearBtn = h("button", "btn btn-secondary");
  clearBtn.type = "button";
  clearBtn.append(icon("x", 14), h("span", "", "Clear filters"));
  clearBtn.addEventListener("click", clearFilters);
  const exportBtn = h("button", "btn btn-secondary");
  exportBtn.type = "button";
  exportBtn.append(icon("download", 14), h("span", "", "Export CSV"));
  exportBtn.addEventListener("click", exportCsv);
  const btnWrap = h("div", "btn-row");
  btnWrap.append(clearBtn, exportBtn);
  toolbar.append(btnWrap);
  panel.append(toolbar);

  const results = h("div");
  results.id = "logs-results";
  results.style.marginTop = "16px";
  panel.append(results);

  const pagination = h("div", "pagination");
  const prev = h("button", "btn btn-secondary btn-sm", "Previous");
  prev.type = "button"; prev.id = "logs-prev";
  prev.addEventListener("click", () => { filters.offset = Math.max(0, filters.offset - PAGE_SIZE); refresh(); });
  const info = h("span", "", "");
  info.id = "logs-page-info";
  const next = h("button", "btn btn-secondary btn-sm", "Next");
  next.type = "button"; next.id = "logs-next";
  next.addEventListener("click", () => { filters.offset += PAGE_SIZE; refresh(); });
  pagination.append(prev, info, next);
  panel.append(pagination);

  view.append(panel);
  root.append(view);
  logsActivated();
}

export function logsActivated() {
  if (state.pendingLogFilters) {
    const pending = state.pendingLogFilters;
    state.pendingLogFilters = null;
    filters = { ...filters, ...pending, offset: 0 };
    const actionEl = document.getElementById("logs-action");
    if (actionEl && pending.action) actionEl.value = pending.action;
    const catEl = document.getElementById("logs-category");
    if (catEl && pending.category) catEl.value = pending.category;
  }
  refresh();
}
