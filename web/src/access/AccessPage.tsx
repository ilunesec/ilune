import type { ReactNode } from "react";
import { NavLink, Navigate } from "react-router";

import { useCan } from "@/access/access";
import type { OperationId } from "@/access/roles";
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
  /** A role sees the tab only if it may call this operation. */
  needs: OperationId;
  view: (props: { what: string }) => ReactNode;
}

const TABS: readonly TabInfo[] = [
  {
    tab: "users",
    to: "/access/users",
    label: "Users",
    what: "Everyone who can sign in, their role, and the local accounts Ilune manages.",
    needs: "listUsers",
    view: UsersTab,
  },
  {
    tab: "sign-in",
    to: "/access/sign-in",
    label: "Sign-in",
    what: "How people sign in: local accounts, and your organization's sign-in providers.",
    needs: "listSignInProviders",
    view: SignInTab,
  },
  {
    tab: "tokens",
    to: "/access/tokens",
    label: "Tokens",
    what: "The tokens that scripts and scanners use to call Ilune's API.",
    needs: "createToken",
    view: TokensTab,
  },
  {
    tab: "audit",
    to: "/access/audit",
    label: "Audit log",
    what: "Who changed what in Ilune, and the requests it recorded as refused, newest first.",
    needs: "listAudit",
    view: AuditTab,
  },
];

/**
 * The user management pages, with one address for each tab. A role sees only the tabs it may
 * use. An address without such a tab opens the first one the role may see.
 */
export function AccessPage({ tab }: { tab?: Tab }) {
  const can = useCan();
  const tabs = TABS.filter((entry) => can(entry.needs));
  const current = tabs.find((entry) => entry.tab === tab);
  useDocumentTitle(current?.label ?? "User management");
  const first = tabs[0];
  if (first === undefined) return <Navigate to="/" replace />;
  if (current === undefined) return <Navigate to={first.to} replace />;
  return (
    <div className="page access">
      <div className="page-head">
        <div>
          <h1>User management</h1>
          <p className="lede">
            {can("listUsers")
              ? "Who can sign in, how they sign in, and every token in use."
              : "Your API tokens, for scripts that call Ilune's API."}
          </p>
        </div>
      </div>
      <nav className="subtabs" aria-label="User management">
        {tabs.map((entry) => (
          <NavLink key={entry.tab} to={entry.to} end>
            {entry.label}
          </NavLink>
        ))}
      </nav>
      <current.view what={current.what} />
    </div>
  );
}
