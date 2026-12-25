import { useState } from "react";

import { signsInWith } from "@/access/actors";
import { type User, useDeleteUser, useSetRole } from "@/access/queries";
import { ROLES, ROLE_LABELS, type Role } from "@/access/roles";
import { daysAgo } from "@/identities/format";

function firstSeen(user: User): string {
  if (user.first_seen_at === undefined) return "has not signed in yet";
  return `first signed in ${daysAgo(user.first_seen_at).toLowerCase()}`;
}

/**
 * A person waiting for a role. Grant gives them the chosen role. Remove takes them off the list.
 */
export function PendingPerson({ user }: { user: User }) {
  const [role, setRole] = useState<Role>("viewer");
  const [removing, setRemoving] = useState(false);
  const grant = useSetRole();
  const remove = useDeleteUser();
  const busy = grant.isPending || remove.isPending;
  return (
    <div className="pending-person">
      <div>
        <strong>{user.name}</strong>
        <div className="muted">
          {signsInWith(user)} · {firstSeen(user)}
        </div>
      </div>
      {removing ? (
        <div className="inline">
          <span className="muted">
            {user.local
              ? `${user.name}'s local account is deleted, so they cannot sign in again.`
              : `${user.name} leaves this list. If they sign in again, they wait here again.`}
          </span>
          <button
            type="button"
            className="btn danger"
            disabled={busy}
            onClick={() => remove.mutate(user)}
          >
            Remove
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={() => {
              remove.reset();
              setRemoving(false);
            }}
          >
            Cancel
          </button>
        </div>
      ) : (
        <div className="inline">
          <select
            aria-label={`Role for ${user.name}`}
            value={role}
            disabled={busy}
            onChange={(event) => {
              grant.reset();
              setRole(event.currentTarget.value as Role);
            }}
          >
            {ROLES.map((option) => (
              <option key={option} value={option}>
                {ROLE_LABELS[option]}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn primary"
            disabled={busy}
            onClick={() => grant.mutate({ ...user, role })}
          >
            Grant
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={() => {
              grant.reset();
              setRemoving(true);
            }}
          >
            Remove
          </button>
        </div>
      )}
      {grant.isError ? (
        <p className="form-error" role="alert">
          Not granted: {grant.error.message}
        </p>
      ) : null}
      {remove.isError ? (
        <p className="form-error" role="alert">
          Not removed: {remove.error.message}
        </p>
      ) : null}
    </div>
  );
}
