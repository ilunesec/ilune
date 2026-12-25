// Applies the saved theme before the app loads, so a dark choice does not flash light first. Light
// is the default. Keep this in step with src/theme.ts, which owns the key and the values.
try {
  if (localStorage.getItem("ilune-theme") === "dark") {
    document.documentElement.dataset.theme = "dark";
  }
} catch {
  // Storage is blocked, for example in private mode, so the page opens light by default.
}
