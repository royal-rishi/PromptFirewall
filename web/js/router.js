// Hash router (v4.1.0): legacy console routes + platform routes.
// Legacy v2.0.0 routes redirect to their modern equivalents.
// Entry flow: the site root opens the public landing for signed-out
// visitors and the dashboard for signed-in users; protected platform
// routes redirect to sign-in (the guard lives in app.js).

export const ROUTES = [
  "welcome",
  "login",
  "register",
  "forgot",
  "onboarding",
  "overview",
  "applications",
  "playground",
  "demo-lab",
  "threat-logs",
  "analytics",
  "policies",
  "policy-studio",
  "api-keys",
  "api",
  "usage",
  "team",
  "organization",
  "plans",
  "admin",
  "profile",
  "settings",
  "about",
  "evaluation",
  "privacy",
  "terms",
  "acceptable-use",
];

export const PAGE_TITLES = {
  welcome: "Product Site",
  login: "Sign in",
  register: "Create account",
  forgot: "Reset password",
  onboarding: "Get started",
  overview: "Security Command Center",
  applications: "Applications",
  playground: "Security Playground",
  "demo-lab": "Demo Lab",
  "threat-logs": "Threat Logs",
  analytics: "Threat Analytics",
  policies: "Security Policies",
  "policy-studio": "Policy Studio",
  "api-keys": "API Keys",
  api: "API Integration",
  usage: "API Usage",
  team: "Team Members",
  organization: "Organization Settings",
  plans: "Plans & Limits",
  admin: "Super Admin",
  profile: "Profile",
  settings: "Settings",
  about: "About",
  evaluation: "Evaluation",
  privacy: "Privacy Policy",
  terms: "Terms of Service",
  "acceptable-use": "Acceptable Use Policy",
};

export const ROUTE_GROUPS = {
  welcome: "Product",
  login: "Account",
  register: "Account",
  forgot: "Account",
  onboarding: "Account",
  overview: "Workspace",
  applications: "Workspace",
  playground: "Workspace",
  "demo-lab": "Workspace",
  "threat-logs": "Security",
  analytics: "Security",
  policies: "Security",
  "policy-studio": "Security",
  "api-keys": "Developer",
  api: "Developer",
  usage: "Developer",
  team: "Organization",
  organization: "Organization",
  plans: "Organization",
  admin: "Platform",
  profile: "System",
  settings: "System",
  about: "System",
  evaluation: "Workspace",
  privacy: "Legal",
  terms: "Legal",
  "acceptable-use": "Legal",
};

const LEGACY_REDIRECTS = {
  scan: "playground",
  events: "threat-logs",
  rules: "policies",
  demo: "demo-lab",
};

// Public pages render without the dashboard chrome (sidebar/topbar);
// they carry their own slim header and calls to action.
export const PUBLIC_ROUTES = new Set([
  "welcome", "login", "register", "forgot",
  "privacy", "terms", "acceptable-use",
]);

// Platform workspace routes need a signed-in account. The local
// console routes (overview, playground, demo-lab, threat-logs,
// policies, api, settings, about, evaluation) stay reachable in
// local demo mode.
export const PROTECTED_ROUTES = new Set([
  "onboarding", "applications", "analytics", "policy-studio",
  "api-keys", "usage", "team", "organization", "plans",
  "admin", "profile",
]);

function rawRoute() {
  return window.location.hash.replace(/^#\/?/, "").split("?")[0].trim().toLowerCase();
}

export function currentRoute() {
  const raw = rawRoute();
  if (LEGACY_REDIRECTS[raw]) return LEGACY_REDIRECTS[raw];
  // null = no explicit route in the URL; the guard picks the entry
  // page (landing when signed out, dashboard when signed in).
  return ROUTES.includes(raw) ? raw : null;
}

export function navigate(route) {
  const target = `#/${route}`;
  if (window.location.hash === target) {
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  } else {
    window.location.hash = target;
  }
}

export function initRouter(onRoute, guard = null) {
  const apply = () => {
    const raw = rawRoute();
    if (LEGACY_REDIRECTS[raw]) {
      history.replaceState(null, "", `#/${LEGACY_REDIRECTS[raw]}`);
    }
    let route = currentRoute();
    if (route === null) {
      route = guard?.defaultRoute?.() || "welcome";
      // Only pin the default into the URL once the session is known;
      // writing it earlier would make a pre-session guess look like
      // an explicit deep link after bootstrap re-applies routing.
      if (guard?.ready?.() !== false) {
        history.replaceState(null, "", `#/${route}`);
      }
    }
    const redirect = guard?.check?.(route);
    if (redirect && redirect !== route) {
      route = redirect;
      history.replaceState(null, "", `#/${route}`);
    }
    document.body.classList.toggle("is-public", PUBLIC_ROUTES.has(route));
    for (const section of document.querySelectorAll("[data-view]")) {
      section.hidden = section.dataset.view !== route;
    }
    for (const link of document.querySelectorAll("[data-route]")) {
      const active = link.dataset.route === route;
      link.classList.toggle("is-active", active);
      if (active) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    const title = document.getElementById("page-title");
    if (title) title.textContent = PAGE_TITLES[route] || "PromptFirewall";
    const crumb = document.getElementById("breadcrumb-current");
    if (crumb) crumb.textContent = PAGE_TITLES[route] || "PromptFirewall";
    const crumbGroup = document.getElementById("breadcrumb-group");
    if (crumbGroup) crumbGroup.textContent = ROUTE_GROUPS[route] || "Workspace";
    document.title = `${PAGE_TITLES[route] || "PromptFirewall"} — PromptFirewall`;
    onRoute(route);
  };
  window.addEventListener("hashchange", apply);
  apply();
  return apply;
}

export const ROUTE_LABELS = { ...PAGE_TITLES };
