// Applications + API Keys views (v4.0.0).

import { platformApi } from "../api.js";
import { clear, h, skeleton, toast } from "../components.js";
import {
  badge, confirmDialog, copyButton, decisionBadge, emptyCard, errorCard,
  field, formatDate, pageHead, requireOrg, selectInput, textInput,
} from "../platform.js";
import { navigate } from "../router.js";

function statusBadge(status) {
  const kinds = { active: "is-allow", disabled: "is-flag", archived: "is-muted", revoked: "is-block" };
  return badge(status, kinds[status] || "");
}

function table(headers, rows) {
  const wrap = h("div", "pf-table-wrap card");
  const tbl = h("table", "pf-table");
  const thead = h("thead", "");
  const headRow = h("tr", "");
  for (const header of headers) headRow.append(h("th", "", header));
  thead.append(headRow);
  const tbody = h("tbody", "");
  for (const cells of rows) {
    const tr = h("tr", "");
    for (const cell of cells) {
      const td = h("td", "");
      if (cell instanceof Node) td.append(cell);
      else td.textContent = String(cell ?? "—");
      tr.append(td);
    }
    tbody.append(tr);
  }
  tbl.append(thead, tbody);
  wrap.append(tbl);
  return wrap;
}

export { table, statusBadge };

/* ---------------- Applications ---------------- */

export async function mountApplications() {
  const root = document.getElementById("apps-root");
  if (!root) return;
  const org = requireOrg(root);
  if (!org) return;
  clear(root);
  const createBtn = h("button", "btn btn-primary", "Create application");
  createBtn.type = "button";
  root.append(pageHead("Applications", `AI applications registered in ${org.name}.`, [createBtn]));
  const body = h("div", "");
  root.append(body);
  skeleton(body, 4);

  const renderCreate = () => {
    clear(body);
    const form = h("div", "card pf-form-card");
    form.append(h("h3", "", "Register an AI application"));
    const name = textInput("app-name", { placeholder: "e.g. Support Chatbot" });
    const desc = textInput("app-desc", { placeholder: "What does this app do?" });
    const type = selectInput("app-type", [["chatbot", "Chatbot"], ["copilot", "Copilot"], ["agent", "AI agent"], ["api", "API service"], ["other", "Other"]], "chatbot");
    const env = selectInput("app-env", [["development", "Development"], ["testing", "Testing"], ["production", "Production"]], "development");
    const mode = selectInput("app-mode", [["api", "Scanning API (Mode A)"], ["gateway", "Managed gateway (Mode B)"]], "api");
    const website = textInput("app-site", { placeholder: "https://example.com (optional)" });
    form.append(
      field("Application name", name), field("Description", desc),
      field("Application type", type), field("Environment", env),
      field("Integration mode", mode), field("Website (optional)", website),
    );
    const row = h("div", "btn-row");
    const save = h("button", "btn btn-primary", "Create application");
    save.type = "button";
    const cancel = h("button", "btn btn-secondary", "Cancel");
    cancel.type = "button";
    cancel.addEventListener("click", load);
    save.addEventListener("click", async () => {
      save.disabled = true;
      try {
        await platformApi.createApplication(org.id, {
          name: name.value, description: desc.value, app_type: type.value,
          environment: env.value, integration_mode: mode.value, website: website.value,
        });
        toast("Application created.", "success");
        load();
      } catch (error) {
        toast(error.message, "error");
        save.disabled = false;
      }
    });
    row.append(save, cancel);
    form.append(row);
    body.append(form);
    name.focus();
  };
  createBtn.addEventListener("click", renderCreate);

  async function load() {
    skeleton(body, 4);
    try {
      const data = await platformApi.applications(org.id);
      clear(body);
      if (!data.applications.length) {
        body.append(emptyCard("No applications yet", "Register your first AI application to generate API keys and start scanning.", "Create application", renderCreate));
        return;
      }
      const rows = data.applications.map((app) => {
        const actions = h("div", "btn-row");
        const open = h("button", "btn btn-secondary btn-sm", "Open");
        open.type = "button";
        open.addEventListener("click", () => renderDetail(app.id));
        actions.append(open);
        return [
          app.name, app.environment, statusBadge(app.status),
          String(app.scan_count), String(app.active_api_keys),
          formatDate(app.last_activity), actions,
        ];
      });
      body.append(table(["Application", "Environment", "Status", "Scans", "Active keys", "Last activity", ""], rows));
    } catch (error) {
      errorCard(body, error, load);
    }
  }

  async function renderDetail(appId) {
    skeleton(body, 5);
    try {
      const data = await platformApi.application(org.id, appId);
      const app = data.application;
      clear(body);
      const back = h("button", "btn btn-ghost btn-sm", "← All applications");
      back.type = "button";
      back.addEventListener("click", load);
      body.append(back);
      body.append(pageHead(app.name, app.description || "No description."));
      const meta = h("div", "pf-grid-3");
      const info = h("div", "card");
      info.append(h("h3", "", "Overview"));
      for (const [label, value] of [
        ["Environment", app.environment], ["Type", app.app_type],
        ["Integration", app.integration_mode], ["Status", app.status],
        ["Scans", String(app.scan_count)], ["Active keys", String(app.active_api_keys)],
        ["Policy version", data.effective_policy.version ? `v${data.effective_policy.version}` : "built-in default"],
      ]) {
        const row = h("div", "info-row");
        row.append(h("span", "", label), h("span", "", value));
        info.append(row);
      }
      meta.append(info);

      const actions = h("div", "card");
      actions.append(h("h3", "", "Actions"));
      const mkBtn = (label, handler, kind = "btn-secondary") => {
        const btn = h("button", `btn ${kind} btn-sm`, label);
        btn.type = "button";
        btn.addEventListener("click", handler);
        return btn;
      };
      const actionRow = h("div", "btn-row pf-stack");
      actionRow.append(
        mkBtn("Generate API key", () => navigate("api-keys"), "btn-primary"),
        mkBtn("View threat logs", () => navigate("threat-logs")),
        mkBtn("Edit policy", () => navigate("policy-studio")),
        mkBtn(app.status === "active" ? "Disable application" : "Enable application", async () => {
          await platformApi.updateApplication(org.id, app.id, {
            status: app.status === "active" ? "disabled" : "active",
          });
          toast("Application updated.", "success");
          renderDetail(app.id);
        }),
        mkBtn("Archive application", () => {
          confirmDialog("Archive application?", "Archived applications stop accepting API scans. This can be reversed by re-enabling.", "Archive", async () => {
            await platformApi.updateApplication(org.id, app.id, { status: "archived" });
            toast("Application archived.", "success");
            load();
          });
        }, "btn-danger"),
      );
      actions.append(actionRow);
      meta.append(actions);

      const policyCard = h("div", "card");
      policyCard.append(h("h3", "", "Effective policy"));
      const thresholds = data.effective_policy.config.thresholds;
      policyCard.append(h("p", "", `Flag ≥ ${thresholds.flag} · Hold ≥ ${thresholds.hold} · Block ≥ ${thresholds.block}`));
      policyCard.append(h("p", "", data.effective_policy.config.masking_enabled ? "Sensitive-data masking enabled." : "Masking disabled (sensitive data flags instead)."));
      meta.append(policyCard);
      body.append(meta);

      body.append(h("h3", "pf-section-title", "Recent security events"));
      if (!data.recent_events.length) {
        body.append(emptyCard("No events yet", "Run a scan with this application's API key or the Security Playground.", "Open Playground", () => navigate("playground")));
      } else {
        body.append(table(
          ["Time", "Direction", "Score", "Decision", "Categories"],
          data.recent_events.map((e) => [
            formatDate(e.created_at), e.direction, String(e.score),
            decisionBadge(e.action), (e.categories || []).join(", ") || "—",
          ]),
        ));
      }
    } catch (error) {
      errorCard(body, error, load);
    }
  }

  load();
}

/* ---------------- API Keys ---------------- */

export async function mountApiKeys() {
  const root = document.getElementById("keys-root");
  if (!root) return;
  const org = requireOrg(root);
  if (!org) return;
  clear(root);
  const createBtn = h("button", "btn btn-primary", "Generate API key");
  createBtn.type = "button";
  root.append(pageHead("API Keys", "Keys authenticate your applications to the /api/v1 scanning API. Secrets are shown once and stored only as digests.", [createBtn]));
  const body = h("div", "");
  root.append(body);

  function secretDialog(secret, warning) {
    const overlay = h("div", "modal-overlay");
    const modal = h("div", "modal");
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    modal.setAttribute("aria-label", "Your new API key");
    modal.append(
      h("h2", "", "Your new API key"),
      h("p", "", warning),
      h("code", "mono pf-token", secret),
    );
    const row = h("div", "btn-row");
    const done = h("button", "btn btn-primary", "I saved my key");
    done.type = "button";
    done.addEventListener("click", () => overlay.remove());
    row.append(copyButton(() => secret, "Copy key"), done);
    modal.append(row);
    overlay.append(modal);
    document.body.append(overlay);
    done.focus();
  }

  async function renderCreate() {
    clear(body);
    let apps = [];
    try {
      apps = (await platformApi.applications(org.id)).applications;
    } catch (error) {
      errorCard(body, error, load);
      return;
    }
    if (!apps.length) {
      body.append(emptyCard("Create an application first", "API keys belong to an application. Register one, then generate its key.", "Go to Applications", () => navigate("applications")));
      return;
    }
    const form = h("div", "card pf-form-card");
    form.append(h("h3", "", "Generate API key"));
    const appSelect = selectInput("key-app", apps.map((a) => [a.id, `${a.name} (${a.environment})`]), apps[0].id);
    const name = textInput("key-name", { placeholder: "e.g. production server" });
    const scopeScan = h("input", "");
    scopeScan.type = "checkbox";
    scopeScan.checked = true;
    scopeScan.id = "key-scope-scan";
    const scopeGateway = h("input", "");
    scopeGateway.type = "checkbox";
    scopeGateway.id = "key-scope-gateway";
    const scopeRow = h("div", "pf-check-row");
    const scanLabel = h("label", "pf-check");
    scanLabel.append(scopeScan, h("span", "", "scan"));
    const gwLabel = h("label", "pf-check");
    gwLabel.append(scopeGateway, h("span", "", "gateway"));
    scopeRow.append(scanLabel, gwLabel);
    const expiry = selectInput("key-expiry", [["", "No expiry"], ["30", "30 days"], ["90", "90 days"], ["365", "365 days"]], "");
    form.append(
      field("Application", appSelect),
      field("Key name", name),
      field("Scopes", scopeRow, "scan = /api/v1/scan endpoints · gateway = Mode B chat completions"),
      field("Expiry", expiry),
    );
    const row = h("div", "btn-row");
    const save = h("button", "btn btn-primary", "Generate key");
    save.type = "button";
    const cancel = h("button", "btn btn-secondary", "Cancel");
    cancel.type = "button";
    cancel.addEventListener("click", load);
    save.addEventListener("click", async () => {
      const scopes = [];
      if (scopeScan.checked) scopes.push("scan");
      if (scopeGateway.checked) scopes.push("gateway");
      if (!scopes.length) {
        toast("Select at least one scope.", "error");
        return;
      }
      save.disabled = true;
      try {
        const data = await platformApi.createApiKey(org.id, appSelect.value, {
          name: name.value, scopes,
          expires_in_days: expiry.value ? Number(expiry.value) : null,
        });
        secretDialog(data.secret, data.warning);
        load();
      } catch (error) {
        toast(error.message, "error");
        save.disabled = false;
      }
    });
    row.append(save, cancel);
    form.append(row);
    body.append(form);
  }
  createBtn.addEventListener("click", renderCreate);

  async function load() {
    skeleton(body, 4);
    try {
      const data = await platformApi.apiKeys(org.id);
      clear(body);
      if (!data.api_keys.length) {
        body.append(emptyCard("No API keys yet", "Generate a key to call the scanning API from your application.", "Generate API key", renderCreate));
        return;
      }
      const rows = data.api_keys.map((key) => {
        const actions = h("div", "btn-row");
        if (key.status === "active") {
          const rotate = h("button", "btn btn-secondary btn-sm", "Rotate");
          rotate.type = "button";
          rotate.addEventListener("click", () => {
            confirmDialog("Rotate this key?", "The current secret stops working immediately and a new one is issued.", "Rotate key", async () => {
              const rotated = await platformApi.rotateApiKey(org.id, key.id);
              secretDialog(rotated.secret, rotated.warning);
              load();
            });
          });
          const revoke = h("button", "btn btn-danger btn-sm", "Revoke");
          revoke.type = "button";
          revoke.addEventListener("click", () => {
            confirmDialog("Revoke this key?", "Requests using this key will fail immediately. This cannot be undone.", "Revoke key", async () => {
              await platformApi.revokeApiKey(org.id, key.id);
              toast("API key revoked.", "success");
              load();
            });
          });
          actions.append(rotate, revoke);
        }
        return [
          key.name || "—",
          h("code", "mono", `${key.prefix}…`),
          key.application_name,
          (key.scopes || []).join(", "),
          statusBadge(key.status),
          formatDate(key.last_used_at),
          formatDate(key.expires_at),
          actions,
        ];
      });
      body.append(table(["Name", "Key", "Application", "Scopes", "Status", "Last used", "Expires", ""], rows));
    } catch (error) {
      errorCard(body, error, load);
    }
  }

  load();
}
