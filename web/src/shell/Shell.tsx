import { useEffect, useRef } from "react";
import { Link, Outlet, useLocation } from "react-router";

import { useCan, useMe } from "@/access/access";
import type { OperationId } from "@/access/roles";
import { AccountMenu } from "@/shell/AccountMenu";
import { TopBar } from "@/shell/TopBar";

/**
 * The top-bar sections. A role sees a section only if it may call `needs`. `also` lists other
 * addresses that belong to the section.
 */
const SECTIONS: readonly {
  to: string;
  label: string;
  end: boolean;
  needs?: OperationId;
  also?: readonly string[];
}[] = [
  { to: "/", label: "Overview", end: true },
  { to: "/identities", label: "Identities", end: false },
  { to: "/reports", label: "Reports", end: false },
  {
    to: "/scans",
    label: "Scanner & Sources",
    end: false,
    also: ["/sources", "/history", "/runs", "/scanners"],
  },
  { to: "/access", label: "User management", end: false, needs: "createToken" },
];

function belongs(section: (typeof SECTIONS)[number], pathname: string): boolean {
  if (section.end) return pathname === section.to;
  // Match whole path segments, so /sourcesfoo is not part of Sources.
  return [section.to, ...(section.also ?? [])].some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
}

function currentSection(pathname: string): string | undefined {
  return SECTIONS.find((section) => belongs(section, pathname))?.to;
}

/** The app's frame, with the top bar and the current page. */
export function Shell() {
  const me = useMe();
  const can = useCan();
  const sections = SECTIONS.filter((section) => section.needs === undefined || can(section.needs));
  const nav = useRef<HTMLElement>(null);
  const current = currentSection(useLocation().pathname);
  // On a narrow screen the sections scroll sideways, so keep the current one in view.
  useEffect(() => {
    nav.current
      ?.querySelector(`a[href="${current}"]`)
      ?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }, [current]);
  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <TopBar tools={<AccountMenu me={me} />}>
        <nav aria-label="Main" ref={nav}>
          {sections.map((section) => (
            <Link
              key={section.to}
              to={section.to}
              aria-current={current === section.to ? "page" : undefined}
            >
              {section.label}
            </Link>
          ))}
        </nav>
      </TopBar>
      <main id="main" tabIndex={-1}>
        <Outlet />
      </main>
    </>
  );
}
