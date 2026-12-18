// Super Admin portal (v4.0.0): aggregate platform metrics only.
// No access to customer secrets, raw prompts or full API keys.

import { platformApi } from "../api.js";
import { clear, h, skeleton, toast } from "../components.js";
import {
  badge, confirmDialog, emptyCard, errorCard, formatDate, pageHead,
  selectInput, statCard,
} from "../platform.js";
import { state } from "../state.js";
import { table } from "./platform-apps.js";

export async function mountAdmin() {
  const root = document.getElementById("admin-root");
  if (!root) return;
  clear(root);
  if (!state.user?.is_platform_admin) {
    root.append(emptyCard(
      "Platform administrator access required",
      "This portal is restricted to the platform super admin. Provision one with PF_SUPERADMIN_EMAIL / PF_SUPERADMIN_PASSWORD on first run (see deployment docs).",
    ));
    return;
  }
  root.append(pageHead("Super Admin", "Aggregate platform oversight. Customer secrets and raw prompts are never exposed here."));
  const body = h("div", "");
  root.append(body);

  async function load() {
    skeleton(body, 6);
    try {
      const overview = await platformApi.adminOverview();
      clear(body);
      const decisions = overview.decisions;
      const prevented = decisions.flag + decisions.hold + decisions.block;
      const stats = h("div", "pf-grid-4");
      stats.append(
        statCard("Users", String(overview.users)),
        statCard("Organizations", String(overview.organizations),
          `${overview.organizations - overview.active_organizations} suspended`),
        statCard("Active applications", String(overview.active_applications)),
        statCard("API usage this month", String(overview.api_usage_this_month),
          `${prevented} prevented (all time)`),
      );
      body.append(stats);

      const health = h("div", "card");
      health.append(h("h3", "", "System health"));
      for (const [label, value] of [
        ["Version", overview.system.version],
        ["Platform database", overview.system.platform_db_healthy ? "Healthy" : "Unavailable"],
        ["Managed gateway", overview.system.gateway_enabled ? "Enabled" : "Disabled"],
        ["Demo mode", overview.system.demo_mode ? "On (local)" : "Off"],
      ]) {
        const row = h("div", "info-row");
        row.append(h("span", "", label), h("span", "", String(value)));
        health.append(row);
      }
      body.append(health);

      body.append(h("h3", "pf-section-title", "Organizations"));
      const orgs = (await platformApi.adminOrganizations()).organizations;
      const plans = (await platformApi.adminPlans()).plans;
      body.append(table(
        ["Organization", "Plan", "Status", "Apps", "Scans (month)", "Actions"],
        orgs.map((org) => {
          const actions = h("div", "btn-row");
          const planSelect = selectInput(`plan-${org.id}`, plans.map((p) => [p.code, p.name]), org.plan);
          planSelect.setAttribute("aria-label", `Plan for ${org.name}`);
          planSelect.addEventListener("change", async () => {
            try {
              await platformApi.adminSetOrgPlan(org.id, planSelect.value);
              toast("Plan updated.", "success");
              load();
            } catch (error) {
              toast(error.message, "error");
            }
          });
          actions.append(planSelect);
          if (org.status === "active") {
            const suspend = h("button", "btn btn-danger btn-sm", "Suspend");
            suspend.type = "button";
            suspend.addEventListener("click", () => {
              confirmDialog("Suspend organization?", "Its API keys stop working immediately. This is audit-logged.", "Suspend", async () => {
                await platformApi.adminSetOrgStatus(org.id, "suspended");
                toast("Organization suspended.", "success");
                load();
              });
            });
            actions.append(suspend);
          } else {
            const restore = h("button", "btn btn-secondary btn-sm", "Restore");
            restore.type = "button";
            restore.addEventListener("click", async () => {
              await platformApi.adminSetOrgStatus(org.id, "active");
              toast("Organization restored.", "success");
              load();
            });
            actions.append(restore);
          }
          return [
            org.name, org.plan || "—", badge(org.status, org.status === "active" ? "is-allow" : "is-block"),
            String(org.applications), String(org.scans_this_month), actions,
          ];
        }),
      ));

      body.append(h("h3", "pf-section-title", "Feature flags"));
      const flags = (await platformApi.adminFlags()).feature_flags;
      const flagCard = h("div", "card");
      for (const flag of flags) {
        const row = h("div", "info-row");
        row.append(h("span", "", `${flag.key} — ${flag.description}`));
        const toggle = h("button", `btn btn-sm ${flag.enabled ? "btn-primary" : "btn-secondary"}`, flag.enabled ? "Enabled" : "Disabled");
        toggle.type = "button";
        toggle.setAttribute("aria-pressed", String(flag.enabled));
        toggle.addEventListener("click", async () => {
          await platformApi.adminSetFlag(flag.key, !flag.enabled);
          toast(`Feature ${flag.key} ${flag.enabled ? "disabled" : "enabled"}.`, "success");
          load();
        });
        row.append(toggle);
        flagCard.append(row);
      }
      body.append(flagCard);

      body.append(h("h3", "pf-section-title", "Users"));
      const users = (await platformApi.adminUsers()).users;
      body.append(table(
        ["Name", "Email", "Platform admin", "Active", "Joined"],
        users.map((u) => [
          u.full_name || "—", u.email, u.is_platform_admin ? "yes" : "no",
          u.is_active ? "yes" : "no", formatDate(u.created_at),
        ]),
      ));

      body.append(h("h3", "pf-section-title", "Administrative audit log"));
      const logs = (await platformApi.adminAuditLogs()).audit_logs;
      if (!logs.length) {
        body.append(h("p", "", "No administrative actions recorded yet."));
      } else {
        body.append(table(
          ["Time", "Action", "Target", "Detail"],
          logs.map((l) => [formatDate(l.created_at), l.action, l.target || "—", l.detail || "—"]),
        ));
      }
    } catch (error) {
      errorCard(body, error, load);
    }
  }
  load();
}
