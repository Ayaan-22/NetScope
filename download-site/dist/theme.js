(() => {
  "use strict";

  const storageKey = "netscope-download-theme";
  const systemTheme = matchMedia("(prefers-color-scheme: light)");
  const root = document.documentElement;
  const themeColor = document.querySelector('meta[name="theme-color"]');
  let preference;

  try {
    const saved = localStorage.getItem(storageKey);
    if (saved === "light" || saved === "dark") preference = saved;
  } catch {
    // The system theme still works when browser storage is unavailable.
  }

  function applyTheme() {
    const theme = preference ?? (systemTheme.matches ? "light" : "dark");
    root.dataset.theme = theme;
    themeColor.content = theme === "light" ? "#f3f7f0" : "#0b110f";

    const toggle = document.querySelector("#theme-toggle");
    if (!toggle) return;
    const label = theme === "light" ? "Switch to dark mode" : "Switch to light mode";
    toggle.setAttribute("aria-label", label);
    toggle.title = label;
    toggle.querySelector("use").setAttribute("href", theme === "light" ? "#theme-moon" : "#theme-sun");
  }

  applyTheme();
  systemTheme.addEventListener("change", applyTheme);

  document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.querySelector("#theme-toggle");
    applyTheme();
    toggle.hidden = false;
    toggle.addEventListener("click", () => {
      preference = root.dataset.theme === "light" ? "dark" : "light";
      try {
        localStorage.setItem(storageKey, preference);
      } catch {
        // Keep the selection for this visit even without browser storage.
      }
      applyTheme();
    });
  });
})();
