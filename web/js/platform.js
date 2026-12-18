// Platform context (v4.0.0): session bootstrap, organization switcher,
// shared guards and small UI builders for the SaaS views. Session auth
// rides in an HttpOnly cookie — no token ever touches JS storage.

import { platformApi } from "./api.js";
import { clear, h, toast } from "./components.js";
import { icon } from "./icons.js";
import { navigate } from "./router.js";
import { currentOrg, emitStateChange, state } from "./state.js";

export async function bootstrapPlatform() {
  try {
    const session = await platformApi.session();
    state.user = session.authenticated ? session.user : null;
    if (state.user) {
      const data = await platformApi.organizations();
      state.organizations = data.organizations || [];
      if (!state.currentOrgId && state.organizations.length) {
        state.currentOrgId = state.organizations[0].id;
      }
    } else {
      state.organizations = [];
      state.currentOrgId = null;
    }
  } catch {
    state.user = null;
    state.organizations = [];
  }
  state.platformReady = true;
  renderUserChip();
  renderOrgSwitcher();
  emitStateChange();
}

export async function refreshOrganizations() {
  if (!state.user) return;
  const data = await platformApi.organizations();
  state.organizations = data.organizations || [];
  if (!state.organizations.some((org) => org.id === state.currentOrgId)) {
    state.currentOrgId = state.organizations[0]?.id || null;
  }
  renderOrgSwitcher();
  emitStateChange();
}

export function renderUserChip() {
  const chip = document.getElementById("user-chip");
  if (!chip) return;
  clear(chip);
  if (state.user) {
    const label = h("span", "user-chip-name", state.user.full_name || state.user.email);
    const profile = h("button", "btn btn-ghost btn-sm", "Profile");
    profile.type = "button";
    profile.addEventListener("click", () => navigate("profile"));
    const logout = h("button", "btn btn-ghost btn-sm", "Sign out");
    logout.type = "button";
    logout.addEventListener("click", async () => {
      try {
        await platformApi.logout();
      } catch {
        /* session cookie cleared server-side on success only */
      }
      state.user = null;
      state.organizations = [];
      state.currentOrgId = null;
      renderUserChip();
      renderOrgSwitcher();
      emitStateChange();
      toast("Signed out.", "success");
      navigate("welcome");
    });
    chip.append(label, profile, logout);
  } else {
    const signIn = h("button", "btn btn-ghost btn-sm", "Sign in");
    signIn.type = "button";
    signIn.addEventListener("click", () => navigate("login"));
    const getStarted = h("button", "btn btn-primary btn-sm", "Get started");
    getStarted.type = "button";
    getStarted.addEventListener("click", () => navigate("register"));
    chip.append(signIn, getStarted);
  }
}

export function renderOrgSwitcher() {
  const wrap = document.getElementById("org-switcher-wrap");
  if (!wrap) return;
  clear(wrap);
  const label = h("label", "org-switcher-label", "Organization");
  label.htmlFor = "org-switcher";
  const select = h("select", "select org-switcher");
  select.id = "org-switcher";
  select.setAttribute("aria-label", "Active organization");
  if (!state.user) {
    const opt = h("option", "", "Sign in to use organizations");
    opt.value = "";
    select.append(opt);
    select.disabled = true;
  } else if (!state.organizations.length) {
    const opt = h("option", "", "No organization yet");
    opt.value = "";
    select.append(opt);
  } else {
    for (const org of state.organizations) {
      const opt = h("option", "", `${org.name} (${org.role})`);
      opt.value = org.id;
      if (org.id === state.currentOrgId) opt.selected = true;
      select.append(opt);
    }
  }
  select.addEventListener("change", () => {
    state.currentOrgId = select.value || null;
    emitStateChange();
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  });
  wrap.append(label, select);
  const org = currentOrg();
  const footOrg = document.getElementById("sidebar-org-text");
  if (footOrg) {
    footOrg.textContent = org
      ? `${org.name} · ${org.status}`
      : state.user
        ? "No organization selected"
        : "Local demo mode";
  }
}

/* ---------- Shared guards & builders ---------- */

export function requireAuth(root) {
  if (state.user) return true;
  clear(root);
  const card = h("div", "card pf-empty");
  card.append(
    h("h2", "", "Sign in required"),
    h("p", "", "This workspace needs an account. Create one free, or sign in to continue."),
  );
  const row = h("div", "btn-row");
  const signIn = h("button", "btn btn-primary", "Sign in");
  signIn.type = "button";
  signIn.addEventListener("click", () => navigate("login"));
  const register = h("button", "btn btn-secondary", "Create account");
  register.type = "button";
  register.addEventListener("click", () => navigate("register"));
  row.append(signIn, register);
  card.append(row);
  root.append(card);
  return false;
}

export function requireOrg(root) {
  if (!requireAuth(root)) return null;
  const org = currentOrg();
  if (org) return org;
  clear(root);
  const card = h("div", "card pf-empty");
  card.append(
    h("h2", "", "Create your organization"),
    h("p", "", "Organizations hold your applications, API keys, policies and security events. Set one up in under a minute."),
  );
  const row = h("div", "btn-row");
  const start = h("button", "btn btn-primary", "Start onboarding");
  start.type = "button";
  start.addEventListener("click", () => navigate("onboarding"));
  row.append(start);
  card.append(row);
  root.append(card);
  return null;
}

export function pageHead(title, subtitle, actions = []) {
  const head = h("div", "pf-page-head");
  const main = h("div", "");
  main.append(h("h2", "pf-page-title", title));
  if (subtitle) main.append(h("p", "pf-page-sub", subtitle));
  head.append(main);
  if (actions.length) {
    const row = h("div", "btn-row");
    row.append(...actions);
    head.append(row);
  }
  return head;
}

export function field(labelText, control, hint = "") {
  const wrap = h("div", "field");
  const label = h("label", "", labelText);
  if (control.id) label.htmlFor = control.id;
  wrap.append(label, control);
  if (hint) wrap.append(h("p", "field-hint", hint));
  return wrap;
}

export function textInput(id, { type = "text", value = "", placeholder = "", autocomplete = "" } = {}) {
  const input = h("input", "input");
  input.id = id;
  input.type = type;
  input.value = value;
  input.placeholder = placeholder;
  if (autocomplete) input.autocomplete = autocomplete;
  return input;
}

export function selectInput(id, options, value = "") {
  const select = h("select", "select");
  select.id = id;
  for (const [val, label] of options) {
    const opt = h("option", "", label);
    opt.value = val;
    if (val === value) opt.selected = true;
    select.append(opt);
  }
  return select;
}

export function badge(text, kind = "") {
  return h("span", `pf-badge ${kind}`.trim(), text);
}

export function decisionBadge(action) {
  const kinds = { allow: "is-allow", mask: "is-mask", flag: "is-flag", hold: "is-hold", block: "is-block" };
  return badge(action, kinds[action] || "");
}

export function errorCard(root, error, retry) {
  clear(root);
  const card = h("div", "card pf-empty");
  card.append(h("h2", "", "Something went wrong"), h("p", "", error.message || "Request failed."));
  if (retry) {
    const btn = h("button", "btn btn-secondary", "Retry");
    btn.type = "button";
    btn.addEventListener("click", retry);
    card.append(btn);
  }
  root.append(card);
}

export function emptyCard(title, message, actionLabel, onAction) {
  const card = h("div", "card pf-empty");
  card.append(h("h3", "", title), h("p", "", message));
  if (actionLabel && onAction) {
    const btn = h("button", "btn btn-primary", actionLabel);
    btn.type = "button";
    btn.addEventListener("click", onAction);
    card.append(btn);
  }
  return card;
}

export function statCard(label, value, sub = "") {
  const card = h("div", "card pf-stat");
  card.append(h("span", "pf-stat-label", label), h("strong", "pf-stat-value", String(value)));
  if (sub) card.append(h("span", "pf-stat-sub", sub));
  return card;
}

export function confirmDialog(title, message, confirmLabel, onConfirm) {
  const overlay = h("div", "modal-overlay");
  const modal = h("div", "modal");
  modal.setAttribute("role", "dialog");
  modal.setAttribute("aria-modal", "true");
  modal.setAttribute("aria-label", title);
  modal.append(h("h2", "", title), h("p", "", message));
  const row = h("div", "btn-row");
  const cancel = h("button", "btn btn-secondary", "Cancel");
  cancel.type = "button";
  const confirm = h("button", "btn btn-danger", confirmLabel);
  confirm.type = "button";
  const close = () => overlay.remove();
  cancel.addEventListener("click", close);
  confirm.addEventListener("click", async () => {
    confirm.disabled = true;
    try {
      await onConfirm();
      close();
    } catch (error) {
      toast(error.message, "error");
      confirm.disabled = false;
    }
  });
  overlay.addEventListener("click", (event) => {
    if (event.target === overlay) close();
  });
  row.append(cancel, confirm);
  modal.append(row);
  overlay.append(modal);
  document.body.append(overlay);
  confirm.focus();
}

export function copyButton(getText, label = "Copy") {
  const btn = h("button", "btn btn-secondary btn-sm");
  btn.type = "button";
  const ic = h("span", "");
  ic.append(icon("copy"));
  btn.append(ic, document.createTextNode(label));
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(getText());
      toast("Copied to clipboard.", "success");
    } catch {
      toast("Copy failed — select the text manually.", "error");
    }
  });
  return btn;
}

export function formatDate(iso) {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}
