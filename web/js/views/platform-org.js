// Team Members, Organization Settings and Profile (v4.0.0).

import { platformApi } from "../api.js";
import { clear, h, skeleton, toast } from "../components.js";
import {
  badge, confirmDialog, copyButton, errorCard, field, formatDate,
  pageHead, refreshOrganizations, requireAuth, requireOrg, selectInput,
  textInput,
} from "../platform.js";
import { currentOrg, state } from "../state.js";
import { table } from "./platform-apps.js";

const ROLES = ["owner", "admin", "developer", "security_analyst", "viewer"];
const ROLE_OPTIONS = ROLES.map((r) => [r, r.replaceAll("_", " ")]);

export async function mountTeam() {
  const root = document.getElementById("team-root");
  if (!root) return;
  const org = requireOrg(root);
  if (!org) return;
  clear(root);
  root.append(pageHead("Team Members", `People with access to ${org.name}. Roles are enforced by the backend.`));
  const body = h("div", "");
  root.append(body);

  async function load() {
    skeleton(body, 4);
    try {
      const data = await platformApi.members(org.id);
      clear(body);
      const myRole = org.role;
      const canManage = ["owner", "admin"].includes(myRole);

      const rows = data.members.map((member) => {
        const actions = h("div", "btn-row");
        if (canManage && member.role !== "owner") {
          const roleSelect = selectInput(`role-${member.id}`, ROLE_OPTIONS, member.role);
          roleSelect.setAttribute("aria-label", `Role for ${member.email}`);
          roleSelect.addEventListener("change", async () => {
            try {
              await platformApi.updateMember(org.id, member.id, { role: roleSelect.value });
              toast("Role updated.", "success");
              load();
            } catch (error) {
              toast(error.message, "error");
              load();
            }
          });
          const keys = h("button", "btn btn-secondary btn-sm", member.can_manage_keys ? "Keys: allowed" : "Keys: denied");
          keys.type = "button";
          keys.addEventListener("click", async () => {
            try {
              await platformApi.updateMember(org.id, member.id, { can_manage_keys: !member.can_manage_keys });
              toast("Key permission updated.", "success");
              load();
            } catch (error) {
              toast(error.message, "error");
            }
          });
          const remove = h("button", "btn btn-danger btn-sm", "Remove");
          remove.type = "button";
          remove.addEventListener("click", () => {
            confirmDialog("Remove member?", `${member.email} loses access to this organization immediately.`, "Remove", async () => {
              await platformApi.removeMember(org.id, member.id);
              toast("Member removed.", "success");
              load();
            });
          });
          actions.append(roleSelect, keys, remove);
        }
        return [
          member.full_name || "—", member.email, badge(member.role, "is-mask"),
          member.can_manage_keys ? "yes" : "no", formatDate(member.joined_at), actions,
        ];
      });
      body.append(table(["Name", "Email", "Role", "Can manage keys", "Joined", ""], rows));

      if (canManage) {
        const invite = h("div", "card pf-form-card");
        invite.append(h("h3", "", "Invite a teammate"));
        const email = textInput("invite-email", { type: "email", placeholder: "teammate@company.com" });
        const role = selectInput("invite-role", ROLE_OPTIONS.filter(([v]) => v !== "owner"), "developer");
        invite.append(field("Email", email), field("Role", role));
        const tokenBox = h("div", "pf-token-box");
        tokenBox.hidden = true;
        const send = h("button", "btn btn-primary", "Send invitation");
        send.type = "button";
        send.addEventListener("click", async () => {
          send.disabled = true;
          try {
            const result = await platformApi.inviteMember(org.id, { email: email.value, role: role.value });
            if (result.demo_invite_token) {
              clear(tokenBox);
              tokenBox.append(
                h("p", "", "Local demo mode — share this invite token with your teammate (production emails it):"),
                h("code", "mono pf-token", result.demo_invite_token),
                copyButton(() => result.demo_invite_token, "Copy invite token"),
              );
              tokenBox.hidden = false;
            }
            toast("Invitation created.", "success");
            // No full reload here: it would wipe the one-time token box.
            email.value = "";
          } catch (error) {
            toast(error.message, "error");
          } finally {
            send.disabled = false;
          }
        });
        invite.append(send, tokenBox);
        body.append(invite);

        const accept = h("div", "card pf-form-card");
        accept.append(h("h3", "", "Accept an invitation"));
        accept.append(h("p", "", "Paste an invite token you received to join its organization."));
        const token = textInput("accept-token", { placeholder: "Invite token" });
        const acceptBtn = h("button", "btn btn-secondary", "Accept invitation");
        acceptBtn.type = "button";
        acceptBtn.addEventListener("click", async () => {
          acceptBtn.disabled = true;
          try {
            await platformApi.acceptInvite(token.value.trim());
            await refreshOrganizations();
            toast("Invitation accepted. Use the organization switcher to open it.", "success");
            load();
          } catch (error) {
            toast(error.message, "error");
          } finally {
            acceptBtn.disabled = false;
          }
        });
        accept.append(field("Invite token", token), acceptBtn);
        body.append(accept);
      }
    } catch (error) {
      errorCard(body, error, load);
    }
  }
  load();
}

export async function mountOrganization() {
  const root = document.getElementById("org-root");
  if (!root) return;
  const org = requireOrg(root);
  if (!org) return;
  clear(root);
  root.append(pageHead("Organization Settings", `Settings for ${org.name}.`));
  const body = h("div", "");
  root.append(body);
  skeleton(body, 3);
  try {
    const policies = (await platformApi.policies(org.id)).policies;
    clear(body);
    const form = h("div", "card pf-form-card");
    form.append(h("h3", "", "Organization"));
    const name = textInput("org-name", { value: org.name });
    const retention = textInput("org-retention", { type: "number", value: String(org.retention_days) });
    const defaultPolicy = selectInput(
      "org-default-policy",
      [["", "Built-in default (Balanced)"], ...policies.map((p) => [p.id, p.name])],
      org.default_policy_id || "",
    );
    form.append(
      field("Organization name", name),
      field("Event retention (days)", retention, "1–3650 days. Metadata only; raw prompts are never stored."),
      field("Default policy", defaultPolicy),
    );
    const save = h("button", "btn btn-primary", "Save settings");
    save.type = "button";
    save.addEventListener("click", async () => {
      save.disabled = true;
      try {
        await platformApi.updateOrganization(org.id, {
          name: name.value,
          retention_days: Number(retention.value),
          default_policy_id: defaultPolicy.value || null,
        });
        await refreshOrganizations();
        toast("Organization settings saved.", "success");
      } catch (error) {
        toast(error.message, "error");
      } finally {
        save.disabled = false;
      }
    });
    form.append(save);
    body.append(form);

    const info = h("div", "card");
    info.append(h("h3", "", "Workspace details"));
    for (const [label, value] of [
      ["Slug", org.slug], ["Plan", org.plan], ["Status", org.status],
      ["Your role", org.role], ["Created", formatDate(org.created_at)],
    ]) {
      const row = h("div", "info-row");
      row.append(h("span", "", label), h("span", "", value));
      info.append(row);
    }
    body.append(info);
  } catch (error) {
    errorCard(body, error, () => mountOrganization());
  }
}

export async function mountProfile() {
  const root = document.getElementById("profile-root");
  if (!root) return;
  if (!requireAuth(root)) return;
  clear(root);
  root.append(pageHead("Profile", "Your account details and password."));
  const user = state.user;
  const card = h("div", "card pf-form-card");
  card.append(h("h3", "", "Account"));
  const name = textInput("profile-name", { value: user.full_name || "" });
  card.append(field("Full name", name), field("Email", textInput("profile-email", { value: user.email, disabled: true })));
  const save = h("button", "btn btn-primary", "Save profile");
  save.type = "button";
  save.addEventListener("click", async () => {
    save.disabled = true;
    try {
      const data = await platformApi.updateProfile({ full_name: name.value });
      state.user = data.user;
      toast("Profile saved.", "success");
    } catch (error) {
      toast(error.message, "error");
    } finally {
      save.disabled = false;
    }
  });
  card.append(save);
  root.append(card);

  const passwordCard = h("div", "card pf-form-card");
  passwordCard.append(h("h3", "", "Change password"));
  const current = textInput("profile-current", { type: "password", autocomplete: "current-password" });
  const next = textInput("profile-next", { type: "password", autocomplete: "new-password" });
  passwordCard.append(field("Current password", current), field("New password", next));
  const change = h("button", "btn btn-secondary", "Change password");
  change.type = "button";
  change.addEventListener("click", async () => {
    change.disabled = true;
    try {
      await platformApi.changePassword({ current_password: current.value, new_password: next.value });
      toast("Password changed.", "success");
      current.value = "";
      next.value = "";
    } catch (error) {
      toast(error.message, "error");
    } finally {
      change.disabled = false;
    }
  });
  passwordCard.append(change);
  root.append(passwordCard);
}
