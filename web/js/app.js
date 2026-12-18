// PromptFirewall console boot (v3.0.0): theme, shell interactions,
// status polling, data bootstrap and routing.

import { api } from "./api.js";
import { h, hydrateIcons, initDrawer } from "./components.js";
import { icon } from "./icons.js";
import { initPalette, openPalette } from "./palette.js";
import { initRouter, navigate, PROTECTED_ROUTES, ROUTE_LABELS } from "./router.js";
import { state } from "./state.js";
import { initTheme, onThemeChange, setThemePreference, themePreference } from "./theme.js";
import { mountOverview, overviewActivated, overviewError, refreshOverview } from "./views/overview.js";
import { mountPlayground, playgroundActivated } from "./views/playground.js";
import { mountDemoLab } from "./views/demo-lab.js";
import { logsActivated, mountThreatLogs } from "./views/threat-logs.js";
import { mountPolicies, policiesActivated } from "./views/policies.js";
import { mountApiIntegration } from "./views/api-integration.js";
import { mountSettings, settingsActivated } from "./views/settings.js";
import { mountAbout } from "./views/about.js";
import { evaluationActivated, mountEvaluation } from "./views/evaluation.js";
import { bootstrapPlatform } from "./platform.js";
import { landingActivated, mountLanding, mountLegal } from "./views/landing.js";
import { mountForgot, mountLogin, mountRegister } from "./views/auth.js";
import { mountOnboarding } from "./views/onboarding.js";
import { mountApiKeys, mountApplications } from "./views/platform-apps.js";
import { mountAnalytics, mountPlans, mountUsage } from "./views/platform-insights.js";
import { mountOrganization, mountProfile, mountTeam } from "./views/platform-org.js";
import { mountPolicyStudio } from "./views/policy-studio.js";
import { mountAdmin } from "./views/admin.js";

function renderEnginePill(status) {
  const pill = document.getElementById("engine-pill");
  const dot = document.getElementById("engine-dot");
  const text = document.getElementById("engine-pill-text");
  const sidebarStatus = document.getElementById("local-status-text");
  if (status) {
    state.status = status;
    dot.className = "status-dot is-online";
    text.textContent = `Engine online · v${status.version}`;
    pill.setAttribute("aria-label", `Engine online, version ${status.version}`);
    document.getElementById("local-status-dot").className = "status-dot is-online";
    sidebarStatus.textContent = `Engine online · ${status.rules_loaded} rules`;
  } else {
    dot.className = "status-dot is-offline";
    text.textContent = "Engine offline";
    document.getElementById("local-status-dot").className = "status-dot is-offline";
    sidebarStatus.textContent = "Engine offline";
  }
}

async function pollStatus() {
  try {
    renderEnginePill(await api.status());
  } catch {
    renderEnginePill(null);
  }
}

function showError(message) {
  const banner = document.getElementById("error-banner");
  document.getElementById("error-banner-text").textContent = message;
  banner.hidden = false;
}

function hideError() {
  document.getElementById("error-banner").hidden = true;
}

async function boot() {
  hideError();
  try {
    const [status, policies, rulesData, samplesData] = await Promise.all([
      api.status(), api.policies(), api.rules(), api.samples(),
    ]);
    state.status = status;
    state.policies = policies;
    state.rules = rulesData.rules;
    state.samples = samplesData.samples;
    renderEnginePill(status);
    mountOverview();
    mountPlayground();
    mountDemoLab();
    mountThreatLogs();
    mountPolicies();
    mountApiIntegration();
    mountSettings();
    mountAbout();
    mountEvaluation();
    mountLanding();
    mountLegal();
    await bootstrapPlatform();
    // Session is known now: re-apply routing so the entry page and
    // protected-route redirects reflect the real auth state.
    applyRoute();
    await refreshOverview();
  } catch (error) {
    showError(`Could not reach the PromptFirewall engine (${error.message}). Make sure the server is running, then retry.`);
    overviewError(error.message);
    renderEnginePill(null);
  }
}

function syncThemeSwitch(preference) {
  for (const btn of document.querySelectorAll("[data-theme-pref]")) {
    btn.setAttribute("aria-pressed", btn.dataset.themePref === preference ? "true" : "false");
  }
}

function initShell() {
  hydrateIcons(icon);
  initDrawer();
  initPalette();
  initTheme();
  syncThemeSwitch(themePreference());
  onThemeChange(syncThemeSwitch);
  for (const btn of document.querySelectorAll("[data-theme-pref]")) {
    btn.addEventListener("click", () => setThemePreference(btn.dataset.themePref));
  }
  document.getElementById("palette-open").addEventListener("click", () => openPalette());

  const shell = document.querySelector(".shell");
  const collapseBtn = document.getElementById("sidebar-collapse");
  collapseBtn.addEventListener("click", () => {
    const collapsed = shell.classList.toggle("is-collapsed");
    collapseBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    collapseBtn.setAttribute("aria-label", collapsed ? "Expand sidebar" : "Collapse sidebar");
  });

  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("nav-backdrop");
  const navToggle = document.getElementById("nav-toggle");
  const closeNav = () => {
    sidebar.classList.remove("is-open");
    backdrop.hidden = true;
    navToggle.setAttribute("aria-expanded", "false");
  };
  navToggle.addEventListener("click", () => {
    const open = sidebar.classList.toggle("is-open");
    backdrop.hidden = !open;
    navToggle.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) sidebar.querySelector("a")?.focus();
  });
  backdrop.addEventListener("click", closeNav);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeNav();
  });
  for (const link of sidebar.querySelectorAll("a")) link.addEventListener("click", closeNav);

  const helpOverlay = document.getElementById("help-overlay");
  const helpBtn = document.getElementById("help-link");
  helpBtn.addEventListener("click", () => {
    helpOverlay.hidden = false;
    document.getElementById("help-close").focus();
  });
  const closeHelp = () => { helpOverlay.hidden = true; helpBtn.focus(); };
  document.getElementById("help-close").addEventListener("click", closeHelp);
  document.getElementById("help-open-playground").addEventListener("click", () => { closeHelp(); navigate("playground"); });
  helpOverlay.addEventListener("click", (event) => { if (event.target === helpOverlay) closeHelp(); });
  helpOverlay.addEventListener("keydown", (event) => { if (event.key === "Escape") closeHelp(); });

  document.getElementById("error-banner-retry").addEventListener("click", boot);
}

function onRoute(route) {
  document.title = `${ROUTE_LABELS[route] || "Overview"} · PromptFirewall`;
  if (route === "overview") overviewActivated();
  if (route === "playground") playgroundActivated();
  if (route === "threat-logs") logsActivated();
  if (route === "policies") policiesActivated();
  if (route === "settings") settingsActivated();
  if (route === "evaluation") evaluationActivated();
  if (route === "welcome") landingActivated();
  if (route === "login") mountLogin();
  if (route === "register") mountRegister();
  if (route === "forgot") mountForgot();
  if (route === "onboarding") mountOnboarding();
  if (route === "applications") mountApplications();
  if (route === "analytics") mountAnalytics();
  if (route === "policy-studio") mountPolicyStudio();
  if (route === "api-keys") mountApiKeys();
  if (route === "usage") mountUsage();
  if (route === "team") mountTeam();
  if (route === "organization") mountOrganization();
  if (route === "plans") mountPlans();
  if (route === "admin") mountAdmin();
  if (route === "profile") mountProfile();
  if (["privacy", "terms", "acceptable-use"].includes(route)) mountLegal();
}

// Entry-flow guard (v4.1.0): root opens the landing for signed-out
// visitors and the dashboard for signed-in users. Protected platform
// routes bounce to sign-in and remember where the visitor was headed.
const routeGuard = {
  ready() {
    return state.platformReady;
  },
  defaultRoute() {
    return state.user ? "overview" : "welcome";
  },
  check(route) {
    if (!state.platformReady) return null;
    if (state.user && (route === "login" || route === "register")) return "overview";
    if (!state.user && PROTECTED_ROUTES.has(route)) {
      state.returnTo = route;
      return "login";
    }
    return null;
  },
};

initShell();
const applyRoute = initRouter(onRoute, routeGuard);
boot();
setInterval(pollStatus, 15000);
