import type { ReactNode } from "react";

import { PasswordOnce } from "@/access/PasswordOnce";
import {
  type User,
  useDeleteUser,
  useDisableAccount,
  useResetMfa,
  useResetPassword,
  type useSetRole,
} from "@/access/queries";
import { ROLE_LABELS, type Role, outranks } from "@/access/roles";

/** The panel open below a person's row, if any. */
export type Asking =
  | { panel: "role"; role: Role }
  | { panel: "mfa" | "disable" | "delete" }
  | undefined;

/** The row keeps the role change, so it can disable its role list while the change is sent. */
export type RoleChange = ReturnType<typeof useSetRole>;

/** Every action that revokes a person's tokens shows this warning. */
const TOKENS_GO = "A scanner whose last usable token was theirs is retired, so its uploads stop.";

/** A confirmation panel. It says what happens and what stays, then offers the action and Cancel. */
function Confirm(props: {
  children: ReactNode;
  action: string;
  danger: boolean;
  pending: boolean;
  error: Error | null;
  refused: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <div className="note warn confirm-panel">
      <span>{props.children}</span>
      <div className="inline">
        <button
          type="button"
          className={props.danger ? "btn danger" : "btn primary"}
          disabled={props.pending}
          onClick={props.onConfirm}
        >
          {props.action}
        </button>
        <button type="button" className="btn" disabled={props.pending} onClick={props.onCancel}>
          Cancel
        </button>
      </div>
      {props.error === null ? null : (
        <p className="form-error" role="alert">
          {props.refused}: {props.error.message}
        </p>
      )}
    </div>
  );
}

function RolePanel(props: { user: User; role: Role; change: RoleChange; onClose: () => void }) {
  const { user, role, change } = props;
  const before = user.role;
  // The list may reload while the panel is open. There is then nothing to change if the person has
  // no role or already has the chosen one.
  if (before === undefined || before === role) return null;
  const lowering = outranks(before, role);
  return (
    <Confirm
      action="Change role"
      danger={false}
      pending={change.isPending}
      error={change.error}
      refused="Not changed"
      onConfirm={() => change.mutate({ ...user, role }, { onSuccess: props.onClose })}
      onCancel={props.onClose}
    >
      <strong>
        Change {user.name} from {ROLE_LABELS[before]} to {ROLE_LABELS[role]}?
      </strong>{" "}
      {lowering
        ? `Ilune revokes every token they created that acts above ${ROLE_LABELS[role]}, ` +
          `scanner tokens included. ${TOKENS_GO}`
        : "Their tokens keep the role they were created with."}
    </Confirm>
  );
}

/**
 * Resets a password and shows the new one once. Done or closing the panel drops it. The panel is
 * above the table and not in the person's row. Enabling an account moves the person to the list
 * of people waiting for a role, so a panel in the row would disappear before the password is
 * copied.
 */
export function PasswordPanel({ user, onClose }: { user: User; onClose: () => void }) {
  const reset = useResetPassword();
  const close = () => {
    reset.reset();
    onClose();
  };
  if (reset.data !== undefined) {
    return (
      <PasswordOnce
        name={user.name}
        password={reset.data.password}
        lead={user.disabled_at === undefined ? "Password reset." : "Password reset; enabled."}
        onDone={close}
      />
    );
  }
  return (
    <Confirm
      action={user.disabled_at !== undefined ? "Reset and enable" : "Reset password"}
      danger={false}
      pending={reset.isPending}
      error={reset.error}
      refused="Not reset"
      onConfirm={() => reset.mutate(user)}
      onCancel={close}
    >
      <strong>Give {user.name} a new password?</strong> Their current one stops working and their
      sign-in sessions end, though a page they already have open can keep working until its sign-in
      expires. Ilune shows the new one once, for you to pass on.
      {user.disabled_at === undefined ? null : " This also enables the account."}
    </Confirm>
  );
}

function MfaPanel({ user, onClose }: { user: User; onClose: () => void }) {
  const reset = useResetMfa();
  if (reset.isSuccess) {
    return (
      <div className="note confirm-panel" aria-live="polite">
        <span>
          <strong>Authenticator reset.</strong>{" "}
          {`If Ilune asks local accounts for a one-time code, ${user.name} sets up a new ` +
            "authenticator app at their next sign-in."}
        </span>
        <div className="inline">
          <button type="button" className="btn" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    );
  }
  return (
    <Confirm
      action="Reset authenticator"
      danger={false}
      pending={reset.isPending}
      error={reset.error}
      refused="Not reset"
      onConfirm={() => reset.mutate(user)}
      onCancel={onClose}
    >
      <strong>Reset {user.name}&apos;s authenticator?</strong> Any one-time codes they use now stop
      working. If Ilune asks local accounts for a one-time code, they set up a new authenticator app
      at their next sign-in. Use this when they lose their device.
    </Confirm>
  );
}

function DisablePanel({ user, onClose }: { user: User; onClose: () => void }) {
  const disable = useDisableAccount();
  return (
    <Confirm
      action="Disable"
      danger
      pending={disable.isPending}
      error={disable.error}
      refused="Not disabled"
      onConfirm={() => disable.mutate(user, { onSuccess: onClose })}
      onCancel={onClose}
    >
      <strong>Disable {user.name}?</strong> They lose their role, every token they created is
      revoked, their password is locked and their sign-in sessions end. {TOKENS_GO} Their history
      stays. Resetting the password enables the account again.
    </Confirm>
  );
}

function DeletePanel({ user, onClose }: { user: User; onClose: () => void }) {
  const remove = useDeleteUser();
  return (
    <Confirm
      action="Delete"
      danger
      pending={remove.isPending}
      error={remove.error}
      refused="Not deleted"
      onConfirm={() => remove.mutate(user, { onSuccess: onClose })}
      onCancel={onClose}
    >
      <strong>Delete {user.name}?</strong> Their role goes and every token they created is revoked.{" "}
      {TOKENS_GO}
      {user.local
        ? " Their local account is deleted, so they cannot sign in again."
        : " If they sign in through their provider again, they wait for a role."}{" "}
      What they did stays in the audit log.
    </Confirm>
  );
}

/** The panel an action on a person's row opened. */
export function UserPanel(props: {
  user: User;
  asking: Asking;
  change: RoleChange;
  onClose: () => void;
}) {
  const { user, asking, onClose } = props;
  if (asking === undefined) return null;
  switch (asking.panel) {
    case "role":
      return <RolePanel user={user} role={asking.role} change={props.change} onClose={onClose} />;
    case "mfa":
      return <MfaPanel user={user} onClose={onClose} />;
    case "disable":
      return <DisablePanel user={user} onClose={onClose} />;
    case "delete":
      return <DeletePanel user={user} onClose={onClose} />;
  }
}
