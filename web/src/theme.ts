export type Theme = "light" | "dark";

/** public/theme.js reads the same storage key before the first paint, so change both together. */
export const THEME_KEY = "ilune-theme";

/** Returns light if nothing usable is saved or storage is blocked. */
export function savedTheme(storage: Pick<Storage, "getItem"> = localStorage): Theme {
  try {
    return storage.getItem(THEME_KEY) === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

/** Shows the theme and remembers it for the next visit, when storage allows. */
export function applyTheme(
  theme: Theme,
  root: HTMLElement = document.documentElement,
  storage: Pick<Storage, "setItem"> = localStorage,
): void {
  if (theme === "dark") {
    root.dataset["theme"] = "dark";
  } else {
    delete root.dataset["theme"];
  }
  try {
    storage.setItem(THEME_KEY, theme);
  } catch {
    // Blocked storage only means the choice lasts until the page closes.
  }
}
