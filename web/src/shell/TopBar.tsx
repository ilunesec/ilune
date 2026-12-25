import type { ReactNode } from "react";
import { Link } from "react-router";

import { IluneSymbol } from "@/shell/icons";
import { ThemeSwitch } from "@/shell/ThemeSwitch";

/**
 * The bar on every screen, with the brand symbol, the screen's own items and the theme switch.
 * The word "ilune" is live text in the UI font, so it matches the interface.
 */
export function TopBar({ children, tools }: { children?: ReactNode; tools?: ReactNode }) {
  return (
    <header className="top">
      <Link to="/" className="wordmark" aria-label="Ilune, go to the overview">
        <IluneSymbol className="sym" />
        <span className="word">ilune</span>
      </Link>
      {children}
      <div className="top-tools">
        {tools}
        <ThemeSwitch />
      </div>
    </header>
  );
}
