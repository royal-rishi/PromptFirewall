// Pre-paint theme application (loaded synchronously in <head> so the
// saved theme applies without a flash; external file keeps the strict
// CSP `script-src 'self'` intact — no inline scripts anywhere).
(function () {
  try {
    var pref = localStorage.getItem("pf-theme") || "dark";
    var resolved = pref === "system"
      ? (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
      : pref;
    document.documentElement.dataset.theme = resolved;
    document.documentElement.dataset.themePref = pref;
    if (localStorage.getItem("pf-motion") === "reduced") {
      document.documentElement.dataset.motion = "reduced";
    }
  } catch (e) { /* storage unavailable: dark default stays */ }
})();
