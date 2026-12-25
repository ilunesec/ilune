import type { MouseEvent } from "react";
import { Link } from "react-router";

import type { Me } from "@/api/client";
import { ROLE_LABELS } from "@/access/roles";
import { useServices } from "@/app/context";
import { ChevronIcon, PersonIcon } from "@/shell/icons";

/** Following a link does not close the menu, so close it here. */
function closeMenu(event: MouseEvent<HTMLElement>) {
  const menu = event.currentTarget.closest<HTMLElement>("[popover]");
  if (menu !== null && typeof menu.hidePopover === "function") menu.hidePopover();
}

/** The menu with who is signed in, their role, a link to Settings and Sign out. */
export function AccountMenu({ me }: { me: Me }) {
  const { session } = useServices();
  const role = me.role === undefined ? "Waiting for a role" : ROLE_LABELS[me.role];
  return (
    <>
      <button
        type="button"
        className="who"
        popoverTarget="account"
        aria-label={`${me.name} · ${role}, account menu`}
      >
        <span className="who-label">
          {me.name} · {role}
        </span>
        <PersonIcon className="who-person" />
        <ChevronIcon className="who-chevron" />
      </button>
      <div id="account" popover="auto" className="account">
        <p className="account-name">{me.name}</p>
        <p className="account-role">{role}</p>
        <Link className="account-link" to="/settings" onClick={closeMenu}>
          Your settings
        </Link>
        <button type="button" className="btn" onClick={() => void session.signOut()}>
          Sign out
        </button>
      </div>
    </>
  );
}
