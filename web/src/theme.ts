export type Theme = "light" | "dark";

/** public/theme.js reads the same storage key before the first paint, so change both together. */
export const THEME_KEY = "ilune-theme";

/** Returns light if nothing usable is saved or storage is blocked. */
export function savedTheme(storage?: Pick<Storage, "getItem">): Theme {
  try {
    // A browser that blocks site data throws on naming localStorage, so name it in here.
    return (storage ?? localStorage).getItem(THEME_KEY) === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

/** Shows the theme and remembers it for the next visit, when storage allows. */
export function applyTheme(
  theme: Theme,
  root: HTMLElement = document.documentElement,
  storage?: Pick<Storage, "setItem">,
): void {
  if (theme === "dark") {
    root.dataset["theme"] = "dark";
  } else {
    delete root.dataset["theme"];
  }
  try {
    (storage ?? localStorage).setItem(THEME_KEY, theme);
  } catch {
    // Blocked storage only means the choice lasts until the page closes.
  }
}
