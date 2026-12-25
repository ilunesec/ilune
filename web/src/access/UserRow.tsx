import { useState } from "react";

import { useMe } from "@/access/access";
import { actorName, isMe, signsInWith } from "@/access/actors";
import { type User, useSetRole } from "@/access/queries";
import { ROLES, ROLE_LABELS, type Role } from "@/access/roles";
import { type Asking, type RoleChange, UserPanel } from "@/access/UserPanels";
import { daysAgo, formatDate } from "@/identities/format";

function NameCell(props: { user: User; mine: boolean; people: ReadonlyMap<string, User> }) {
  const { user } = props;
  const me = useMe();
  const by = user.disabled_by;
  return (
    <>
      <strong>{user.name}</strong>
      {props.mine ? <span className="muted"> (you)</span> : null}
      {user.disabled_at === undefined ? null : (
        <div className="muted">
          Disabled on {formatDate(user.disabled_at)}
          {by === undefined ? null : <> by {disabledBy(by, props.people, me)}</>}
        </div>
      )}
    </>
  );
}

/**
 * Names who disabled an account. It uses the list of people if it can, and otherwise the name
 * the API gave.
 */
function disabledBy(
  by: NonNullable<User["disabled_by"]>,
  people: ReadonlyMap<string, User>,
  me: ReturnType<typeof useMe>,
): string {
  if (by.name === undefined || people.has(by.actor)) return actorName(by.actor, people, me);
  return by.name;
}

/**
 * A single sign-on provider asks for its own second factor. For a local account, this says
 * whether an authenticator app is set up, or that Ilune could not ask Dex.
 */
function SecondFactor({ user }: { user: User }) {
  if (!user.local) {
    return <span className="muted">Set by {user.sign_in_provider?.name ?? "the provider"}</span>;
  }
  if (user.mfa_enrolled === undefined) return <span className="muted">Unknown</span>;
  if (!user.mfa_enrolled) return <>Not set up</>;
  return (
    <>
      Authenticator app
      {user.mfa_enrolled_at === undefined ? null : (
        <div className="muted">Set up {formatDate(user.mfa_enrolled_at)}</div>
      )}
    </>
  );
}

function RoleCell(props: {
  user: User;
  mine: boolean;
  asking: Asking;
  change: RoleChange;
  onChange: (role: Role) => void;
}) {
  const { user, asking } = props;
  if (user.disabled_at !== undefined || user.role === undefined) {
    return <span className="muted">None while disabled</span>;
  }
  // The API refuses a change to your own role, so none is offered.
  if (props.mine) return ROLE_LABELS[user.role];
  return (
    <select
      aria-label={`Role for ${user.name}`}
      value={asking?.panel === "role" ? asking.role : user.role}
      disabled={(asking !== undefined && asking.panel !== "role") || props.change.isPending}
      onChange={(event) => props.onChange(event.currentTarget.value as Role)}
    >
      {ROLES.map((role) => (
        <option key={role} value={role}>
          {ROLE_LABELS[role]}
        </option>
      ))}
    </select>
  );
}

function ActionButton(props: { label: string; danger: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      className={props.danger ? "linkbtn danger" : "linkbtn"}
      onClick={props.onClick}
    >
      {props.label}
    </button>
  );
}

/** The actions an Administrator can take on a person. */
function Actions(props: {
  user: User;
  mine: boolean;
  onAsk: (asking: Asking) => void;
  onResetPassword: (() => void) | undefined;
}) {
  const { user, onAsk, onResetPassword } = props;
  const actions: { label: string; asking: Asking | "password"; danger?: boolean }[] = [];
  // While a new password waits to be copied, no other reset may replace it.
  const resets = onResetPassword !== undefined;
  // Your own row has no actions. The API refuses a change to your own role, and refuses to disable
  // or delete yourself. A password reset would end your sessions before you could copy the new
  // password.
  if (props.mine) return null;
  if (user.local && user.disabled_at !== undefined) {
    if (resets) actions.push({ label: "Reset password to enable", asking: "password" });
  } else if (user.local) {
    if (resets) actions.push({ label: "Reset password", asking: "password" });
    // Offered even if no code was confirmed, because Dex keeps a setup that was started and not
    // finished.
    actions.push({ label: "Reset authenticator", asking: { panel: "mfa" } });
    actions.push({ label: "Disable", asking: { panel: "disable" } });
  }
  actions.push({ label: "Delete", asking: { panel: "delete" }, danger: true });
  return (
    <span className="row-actions">
      {actions.map((action) => (
        <ActionButton
          key={action.label}
          label={action.label}
          danger={action.danger === true}
          onClick={() =>
            action.asking === "password" ? onResetPassword?.() : onAsk(action.asking)
          }
        />
      ))}
    </span>
  );
}

/** Drops a requested role change that no longer applies after the list reloads. */
function stillAsked(asked: Asking, user: User): Asking {
  if (asked?.panel !== "role") return asked;
  return user.role === undefined || user.role === asked.role ? undefined : asked;
}

/** The row of a person who has a role or is disabled, with any panel open below it. */
export function UserRow(props: {
  user: User;
  people: ReadonlyMap<string, User>;
  onResetPassword: (() => void) | undefined;
}) {
  const { user } = props;
  const me = useMe();
  const mine = isMe(me, user);
  const [asked, setAsking] = useState<Asking>(undefined);
  const asking = stillAsked(asked, user);
  const change = useSetRole();
  return (
    <>
      <tr className={user.disabled_at === undefined ? undefined : "absent"}>
        <td>
          <NameCell user={user} mine={mine} people={props.people} />
        </td>
        <td>{signsInWith(user)}</td>
        <td>
          <SecondFactor user={user} />
        </td>
        <td>
          <RoleCell
            user={user}
            mine={mine}
            asking={asking}
            change={change}
            onChange={(role) => {
              // A new choice clears an earlier refusal, which was about another role.
              change.reset();
              setAsking(role === user.role ? undefined : { panel: "role", role });
            }}
          />
        </td>
        <td>
          {user.last_seen_at === undefined ? (
            <span className="muted">Never signed in</span>
          ) : (
            daysAgo(user.last_seen_at)
          )}
        </td>
        <td>
          {user.granted_by === undefined ? (
            <span className="muted">None</span>
          ) : (
            actorName(user.granted_by, props.people, me)
          )}
        </td>
        <td className="r">
          {asking === undefined ? (
            <Actions
              user={user}
              mine={mine}
              onAsk={setAsking}
              onResetPassword={props.onResetPassword}
            />
          ) : null}
        </td>
      </tr>
      {asking === undefined ? null : (
        <tr className="expand">
          <td colSpan={7}>
            <UserPanel
              user={user}
              asking={asking}
              change={change}
              onClose={() => {
                change.reset();
                setAsking(undefined);
              }}
            />
          </td>
        </tr>
      )}
    </>
  );
}
