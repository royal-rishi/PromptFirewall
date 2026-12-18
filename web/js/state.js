// Minimal shared store: views read from here, app.js refreshes it.
// Kept deliberately tiny — this UI has one operator and one API.

export const state = {
  health: null,
  status: null,
  policies: null,
  analytics: null,
  rules: [],
  samples: [],
  evaluation: null,
  recentEvents: [],
  route: "overview",
  apiOnline: true,
  // One-shot handoff: Overview's getting-started CTA stores a sample
  // here; the Playground consumes it on activation WITHOUT submitting.
  pendingSample: null,
  pendingLogFilters: null,
  // v4.0.0 platform context (session cookie auth; no secrets in JS state).
  user: null,
  organizations: [],
  currentOrgId: null,
  platformReady: false,
  // v4.1.0 entry flow: protected route the visitor asked for before
  // being sent to sign-in; consumed once after a successful login.
  returnTo: null,
};

export function currentOrg() {
  return state.organizations.find((org) => org.id === state.currentOrgId) || null;
}

const listeners = new Set();

export function onStateChange(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function emitStateChange() {
  for (const listener of listeners) {
    try {
      listener(state);
    } catch {
      // A broken listener must not break the rest of the UI.
    }
  }
}

export function ruleById(ruleId) {
  return state.rules.find((rule) => rule.id === ruleId) || null;
}

export function rulesForCategories(categories) {
  const wanted = new Set(categories || []);
  return state.rules.filter((rule) => wanted.has(rule.category));
}
