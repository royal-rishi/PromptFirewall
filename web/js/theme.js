// Theme + motion preferences (v3.0.0).
// Persisted keys (documented, UI-only, no security data):
//   pf-theme  : "dark" | "light" | "system"
//   pf-motion : "auto" | "reduced"
//   pf-chart-tables : "1" when chart data tables show by default.

const THEME_KEY = "pf-theme";
const MOTION_KEY = "pf-motion";
const TABLES_KEY = "pf-chart-tables";

function stored(key) {
  try { return window.localStorage.getItem(key); } catch { return null; }
}
function store(key, value) {
  try { window.localStorage.setItem(key, value); } catch { /* private mode: preference just won't persist */ }
}

export function themePreference() {
  const value = stored(THEME_KEY);
  return ["dark", "light", "system"].includes(value) ? value : "dark";
}

export function resolvedTheme() {
  const pref = themePreference();
  if (pref !== "system") return pref;
  return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export function applyTheme() {
  document.documentElement.dataset.theme = resolvedTheme();
  document.documentElement.dataset.themePref = themePreference();
}

export function setThemePreference(pref) {
  if (!["dark", "light", "system"].includes(pref)) return;
  store(THEME_KEY, pref);
  applyTheme();
  window.dispatchEvent(new CustomEvent("pf-theme-change", { detail: { pref, resolved: resolvedTheme() } }));
}

export function onThemeChange(listener) {
  window.addEventListener("pf-theme-change", (event) => listener(event.detail.pref));
}

export function motionPreference() {
  return stored(MOTION_KEY) === "reduced" ? "reduced" : "auto";
}

export function applyMotion() {
  document.documentElement.dataset.motion = motionPreference();
}

export function setMotionPreference(pref) {
  store(MOTION_KEY, pref === "reduced" ? "reduced" : "auto");
  applyMotion();
}

export function chartTablesDefault() {
  return stored(TABLES_KEY) === "1";
}

export function setChartTablesDefault(on) {
  store(TABLES_KEY, on ? "1" : "0");
}

export function initTheme() {
  applyTheme();
  applyMotion();
  window.matchMedia("(prefers-color-scheme: light)").addEventListener?.("change", () => {
    if (themePreference() === "system") applyTheme();
  });
}
