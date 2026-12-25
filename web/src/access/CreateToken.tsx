import { type FormEvent, useState } from "react";
import { Link } from "react-router";

import { useMe } from "@/access/access";
import { ApiError } from "@/api/client";
import { outranks, ROLE_LABELS, ROLES, type Role } from "@/access/roles";
import { useCreateToken } from "@/access/tokens";
import { CopyButton } from "@/identity/parts";
import { formatDateTime } from "@/sources/parts";
import { DAY_MS } from "@/identities/format";

/** The longest a token may last, as the API allows. */
const MAX_DAYS = 90;

/**
 * The date `days` from today, as a date field takes it. It is in UTC, like every date Ilune
 * shows.
 */
function dateIn(days: number, now: Date): string {
  return new Date(now.getTime() + days * DAY_MS).toISOString().slice(0, 10);
}

/** Whole days from today to the date in the field. Undefined if it is not a whole date. */
function daysTo(date: string, now: Date): number | undefined {
  const at = Date.parse(`${date}T00:00:00Z`);
  if (Number.isNaN(at)) return undefined;
  const today = Date.parse(`${dateIn(0, now)}T00:00:00Z`);
  return Math.round((at - today) / DAY_MS);
}

/** Says why Create token cannot be used yet. Returns undefined if it can. */
function missing(name: string, days: number | undefined): string | undefined {
  if (name.trim() === "") return "Enter a name first.";
  if (days === undefined || days < 1 || days > MAX_DAYS) {
    return `Choose an expiry date from tomorrow to ${MAX_DAYS} days ahead.`;
  }
  return undefined;
}

/**
 * Says why no token was shown. A refusal (4xx) made no token. After any other failure Ilune may
 * have made one, so the list reloads and the person checks it before trying again.
 */
function CreateRefused({ error }: { error: Error }) {
  const refused = error instanceof ApiError && error.status < 500;
  return (
    <p className="form-error" role="alert">
      {refused
        ? `No token created: ${error.message}`
        : "Ilune could not tell whether the token was created; check the list above before " +
          `trying again. (${error.message})`}
    </p>
  );
}

/** Shows a new API token. Ilune never shows it again. */
function TokenOnce(props: { name: string; value: string; expires: string; onDone: () => void }) {
  return (
    <section className="once" aria-label="New API token">
      <p className="nogap">
        <strong>
          Created <code>{props.name}</code>. Copy the token now:
        </strong>{" "}
        Ilune shows it only once and cannot show it again.
      </p>
      <div className="code">
        <pre className="secret">{props.value}</pre>
        <CopyButton value={props.value} />
      </div>
      <p className="nogap muted">
        It expires {props.expires}. Send it as <code>Authorization: Bearer &lt;token&gt;</code>.
      </p>
      <div className="inline">
        <button type="button" className="btn primary" onClick={props.onDone}>
          Done
        </button>
      </div>
    </section>
  );
}

/**
 * Returns the picked role, or the caller's own role if the picked one is above it. The caller's
 * role can be lowered while the form is open, and the list then no longer offers the higher
 * role.
 */
function upTo(picked: Role | undefined, own: Role | undefined): Role | undefined {
  return picked !== undefined && own !== undefined && outranks(picked, own) ? own : picked;
}

/** Offers only the caller's own role and the roles below it. */
function RoleField(props: {
  own: Role | undefined;
  value: Role | undefined;
  locked: boolean;
  onChange: (role: Role) => void;
}) {
  const { own } = props;
  const grantable = own === undefined ? [] : ROLES.filter((role) => !outranks(role, own));
  return (
    <label>
      Role
      <select
        value={props.value}
        disabled={props.locked}
        onChange={(event) => props.onChange(event.currentTarget.value as Role)}
      >
        {grantable.map((role) => (
          <option key={role} value={role}>
            {ROLE_LABELS[role]}
          </option>
        ))}
      </select>
      <small>A script that only reads needs Viewer.</small>
    </label>
  );
}

/**
 * The form that creates an API token. The role can be the caller's own or a lower one. The token
 * is shown once. Done clears the token and the form.
 */
export function CreateToken() {
  const me = useMe();
  const [picked, setRole] = useState<Role | undefined>(undefined);
  const role = upTo(picked ?? me.role, me.role);
  // The date limits start from today. Today is read again when a date is chosen or the form is
  // sent, so a form left open past midnight moves on to the new day.
  const [now, setNow] = useState(() => new Date());
  const [name, setName] = useState("");
  const [date, setDate] = useState(() => dateIn(MAX_DAYS, now));
  const create = useCreateToken();
  const days = daysTo(date, now);
  const blocked = missing(name, days);
  const done = () => {
    create.reset();
    const today = new Date();
    setNow(today);
    setName("");
    setRole(undefined);
    setDate(dateIn(MAX_DAYS, today));
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    // Count the days from now, so a form left open past midnight still ends on the chosen date.
    const today = new Date();
    const fresh = daysTo(date, today);
    if (missing(name, fresh) !== undefined || fresh === undefined || role === undefined) {
      // Move today on, so the date limits and the reason shown match the refusal.
      create.reset();
      setNow(today);
      return;
    }
    if (!create.isPending) create.mutate({ name: name.trim(), expires_in_days: fresh, role });
  };
  const own = me.role === undefined ? "" : ` (${ROLE_LABELS[me.role]})`;
  return (
    <section className="block" aria-labelledby="create-token-h">
      <h2 id="create-token-h">Create an API token</h2>
      <p>
        For scripts that call Ilune&apos;s API, such as a report export. A token acts with the role
        you choose, up to your own{own}, and stops working if your role is lowered below it.
        Scanners get their own token when you add them under{" "}
        <Link to="/scans">Scanner &amp; Sources</Link>.
      </p>
      {create.data === undefined ? (
        <form className="new-token" aria-label="Create an API token" onSubmit={submit}>
          <div className="form form-row">
            <label>
              Name
              <input
                value={name}
                maxLength={200}
                autoComplete="off"
                placeholder="reporting-export"
                disabled={create.isPending}
                onChange={(event) => setName(event.currentTarget.value)}
              />
            </label>
            <RoleField own={me.role} value={role} locked={create.isPending} onChange={setRole} />
            <label>
              Expires on
              <input
                type="date"
                value={date}
                min={dateIn(1, now)}
                // A form can stay open past midnight, so read today again before a date is chosen.
                onFocus={() => setNow(new Date())}
                max={dateIn(MAX_DAYS, now)}
                disabled={create.isPending}
                onChange={(event) => setDate(event.currentTarget.value)}
              />
              <small>{MAX_DAYS} days at most.</small>
            </label>
          </div>
          <div className="inline actions">
            <button
              type="submit"
              className="btn primary"
              disabled={blocked !== undefined || create.isPending}
            >
              {create.isPending ? "Creating…" : "Create token"}
            </button>
            <span className="muted" aria-live="polite">
              {blocked}
            </span>
          </div>
          {create.isError ? <CreateRefused error={create.error} /> : null}
        </form>
      ) : (
        <TokenOnce
          name={create.data.name}
          value={create.data.token}
          expires={formatDateTime(create.data.expires_at)}
          onDone={done}
        />
      )}
    </section>
  );
}
