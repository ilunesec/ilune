import { type FormEvent, useState } from "react";

import { PasswordOnce } from "@/access/PasswordOnce";
import { useCreateLocalAccount } from "@/access/queries";
import { ROLES, ROLE_LABELS, type Role } from "@/access/roles";

const EMPTY = { name: "", email: "", role: "viewer" as Role };

/** Says why Create account cannot be used yet. Returns undefined if it can. */
function missing(draft: typeof EMPTY): string | undefined {
  if (draft.name.trim() === "") return "Enter a name first.";
  if (!draft.email.includes("@")) return "Enter an email address first.";
  return undefined;
}

/**
 * The form that creates a local account. Ilune makes the password and shows it once. Done clears
 * the password and the form.
 */
export function CreateLocalAccount() {
  const [draft, setDraft] = useState(EMPTY);
  const create = useCreateLocalAccount();
  const done = () => {
    create.reset();
    setDraft(EMPTY);
  };
  const blocked = missing(draft);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (blocked !== undefined || create.isPending) return;
    create.mutate({ username: draft.name.trim(), email: draft.email.trim(), role: draft.role });
  };
  return (
    <section className="block" aria-labelledby="local-h">
      <h2 id="local-h">Create a local account</h2>
      <p className="muted">
        For people without your organization&apos;s single sign-on, such as a contributor&apos;s
        test setup.
      </p>
      {create.data === undefined ? (
        <form className="local-account" aria-label="Create a local account" onSubmit={submit}>
          <div className="form form-row">
            <label>
              Name
              <input
                value={draft.name}
                maxLength={100}
                autoComplete="off"
                disabled={create.isPending}
                onChange={(event) => setDraft({ ...draft, name: event.currentTarget.value })}
              />
            </label>
            <label>
              Email
              <input
                type="email"
                value={draft.email}
                maxLength={254}
                autoComplete="off"
                disabled={create.isPending}
                onChange={(event) => setDraft({ ...draft, email: event.currentTarget.value })}
              />
            </label>
            <label>
              Role
              <select
                value={draft.role}
                disabled={create.isPending}
                onChange={(event) =>
                  setDraft({ ...draft, role: event.currentTarget.value as Role })
                }
              >
                {ROLES.map((role) => (
                  <option key={role} value={role}>
                    {ROLE_LABELS[role]}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="inline actions">
            <button
              type="submit"
              className="btn primary"
              disabled={blocked !== undefined || create.isPending}
            >
              {create.isPending ? "Creating…" : "Create account"}
            </button>
            {blocked === undefined ? null : <span className="muted">{blocked}</span>}
          </div>
          {create.isError ? (
            <p className="form-error" role="alert">
              Not created: {create.error.message}
            </p>
          ) : null}
        </form>
      ) : (
        <PasswordOnce
          name={create.data.username}
          password={create.data.password}
          lead="Account created."
          onDone={done}
        />
      )}
    </section>
  );
}
