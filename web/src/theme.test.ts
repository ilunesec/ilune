import { describe, expect, it, vi } from "vitest";

import { THEME_KEY, applyTheme, savedTheme } from "@/theme";

/** As in a browser that blocks site data, where even naming localStorage throws. */
function blockStorageOnce() {
  vi.spyOn(window, "localStorage", "get").mockImplementationOnce(() => {
    throw new DOMException("denied", "SecurityError");
  });
}

const blocked = {
  getItem: () => {
    throw new DOMException("denied", "SecurityError");
  },
  setItem: () => {
    throw new DOMException("denied", "SecurityError");
  },
};

describe("savedTheme", () => {
  it("opens light when nothing is saved", () => {
    localStorage.clear();
    expect(savedTheme()).toBe("light");
  });

  it("returns a saved dark theme", () => {
    localStorage.setItem(THEME_KEY, "dark");
    expect(savedTheme()).toBe("dark");
  });

  it("ignores a value it does not know", () => {
    localStorage.setItem(THEME_KEY, "sepia");
    expect(savedTheme()).toBe("light");
  });

  it("opens light when storage is blocked", () => {
    expect(savedTheme(blocked)).toBe("light");
  });

  it("opens light when the browser refuses the storage itself", () => {
    blockStorageOnce();
    expect(savedTheme()).toBe("light");
  });
});

describe("applyTheme", () => {
  it("marks the page dark and remembers it", () => {
    const root = document.createElement("html");
    applyTheme("dark", root);
    expect(root.dataset["theme"]).toBe("dark");
    expect(localStorage.getItem(THEME_KEY)).toBe("dark");
    applyTheme("light", root);
    expect(root.dataset["theme"]).toBeUndefined();
    expect(localStorage.getItem(THEME_KEY)).toBe("light");
  });

  it("still switches when storage is blocked", () => {
    const root = document.createElement("html");
    applyTheme("dark", root, blocked);
    expect(root.dataset["theme"]).toBe("dark");
  });

  it("still switches when the browser refuses the storage itself", () => {
    blockStorageOnce();
    const root = document.createElement("html");
    applyTheme("dark", root);
    expect(root.dataset["theme"]).toBe("dark");
  });
});
