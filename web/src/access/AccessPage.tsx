import type { ReactNode } from "react";
import { NavLink, Navigate } from "react-router";

import { useCan } from "@/access/access";
import { AuditTab } from "@/access/AuditTab";
import { SignInTab } from "@/access/SignInTab";
import { TokensTab } from "@/access/TokensTab";
import { UsersTab } from "@/access/UsersTab";
import { useDocumentTitle } from "@/screens/Screen";

type Tab = "users" | "sign-in" | "tokens" | "audit";

interface TabInfo {
  tab: Tab;
  to: string;
  label: string;
  what: string;
  view: (props: { what: string }) => ReactNode;
}

const TABS: readonly TabInfo[] = [
  {
    tab: "users",
    to: "/access/users",
    label: "Users",
    what: "Everyone who can sign in, their role, and the local accounts Ilune manages.",
    view: UsersTab,
  },
  {
    tab: "sign-in",
    to: "/access/sign-in",
    label: "Sign-in",
    what: "How people sign in: local accounts, and your organization's sign-in providers.",
    view: SignInTab,
  },
  {
    tab: "tokens",
    to: "/access/tokens",
    label: "Tokens",
    what: "Everyone's tokens: API tokens call Ilune's API with the role shown, and scanner tokens only report and upload for one scanner.",
    view: TokensTab,
  },
  {
    tab: "audit",
    to: "/access/audit",
    label: "Audit log",
    what: "Who changed what in Ilune, and the requests it recorded as refused, newest first.",
    view: AuditTab,
  },
];

/**
 * The user management pages, with one address for each tab. Only an Administrator sees them.
 * Others have their own tokens in Settings, so the Tokens address sends them there.
 */
export function AccessPage({ tab }: { tab?: Tab }) {
  const can = useCan();
  const current = TABS.find((entry) => entry.tab === tab);
  useDocumentTitle(current?.label ?? "User management");
  if (!can("listUsers")) return <Navigate to={tab === "tokens" ? "/settings" : "/"} replace />;
  if (current === undefined) return <Navigate to="/access/users" replace />;
  return (
    <div className="page access">
      <div className="page-head">
        <div>
          <h1>User management</h1>
          <p className="lede">Who can sign in, how they sign in, and every token in use.</p>
        </div>
      </div>
      <nav className="subtabs" aria-label="User management">
        {TABS.map((entry) => (
          <NavLink key={entry.tab} to={entry.to} end>
            {entry.label}
          </NavLink>
        ))}
      </nav>
      <current.view what={current.what} />
    </div>
  );
}
