import { type FormEvent, useState } from "react";

import { ApiError } from "@/api/client";
import { AuthenticatorReset } from "@/settings/AuthenticatorReset";
import { type SignIn, refusalWords, useAccountCall, useSelfService } from "@/settings/selfService";

/** The control plane's only rule for a new password. */
const MIN_CHARACTERS = 15;
const MAX_BYTES = 72;

type Field = "current" | "next" | "repeat";

/** Says why the change cannot be sent, and which field to fix. Undefined if it can. */
function passwordProblem(
  current: string,
  next: string,
  repeat: string,
): { field: Field; words: string } | undefined {
  if (current === "") return { field: "current", words: "Enter your current password." };
  if ([...next].length < MIN_CHARACTERS) {
    return {
      field: "next",
      words: `The new password needs at least ${MIN_CHARACTERS} characters.`,
    };
  }
  if (new TextEncoder().encode(next).length > MAX_BYTES) {
    return {
      field: "next",
      words:
        `The new password can be at most ${MAX_BYTES} bytes: ${MAX_BYTES} plain letters, ` +
        "fewer with accents or symbols.",
    };
  }
  if (repeat !== next) return { field: "repeat", words: "The new passwords do not match." };
  return undefined;
}

function read(form: HTMLFormElement, name: Field): string {
  const value = new FormData(form).get(name);
  return typeof value === "string" ? value : "";
}

/**
 * True if Dex changed the password but could not end the sessions. The change stands, so never
 * tell the person it may not have happened, or they would retry with the old password.
 */
function sessionsKept(error: Error | undefined): boolean {
  return (
    error instanceof ApiError &&
    error.status === 500 &&
    error.message.startsWith("the password changed")
  );
}

function ChangeOutcome({ call }: { call: ReturnType<typeof useAccountCall> }) {
  const kept = call.state === "failed" && sessionsKept(call.error);
  return (
    <>
      <p className="settings-done" aria-live="polite">
        {call.state === "done" ? (
          <>
            <strong>Password changed.</strong> Your sign-in sessions have ended, so signing in again
            needs the new password. Pages already open, this one included, keep working until their
            sign-in expires.
          </>
        ) : null}
        {kept ? (
          <>
            <strong>Password changed,</strong> but Ilune could not end your other sign-in sessions.
            To end them, change it again, with the new password as the current one.
          </>
        ) : null}
      </p>
      {call.state === "failed" && call.error !== undefined && !kept ? (
        <p className="form-error" role="alert">
          {refusalWords(
            call.error,
            "Not changed",
            "Ilune could not confirm the change, so your password may or may not have changed.",
          )}
        </p>
      ) : null}
    </>
  );
}

/**
 * Changes your own password. The fields stay only in the form. They are read when it is sent and
 * emptied at once, whatever the answer, so no password stays on the page after a request.
 */
function ChangePassword() {
  const { changePassword } = useSelfService();
  const call = useAccountCall();
  const [problem, setProblem] = useState<ReturnType<typeof passwordProblem>>();
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (call.state === "pending") return;
    const form = event.currentTarget;
    const current = read(form, "current");
    const next = read(form, "next");
    const found = passwordProblem(current, next, read(form, "repeat"));
    call.reset();
    setProblem(found);
    if (found !== undefined) return;
    form.reset();
    void call.run(() => changePassword(current, next));
  };
  const invalid = (field: Field) => (problem?.field === field ? true : undefined);
  const pending = call.state === "pending";
  return (
    <form aria-label="Change your password" noValidate onSubmit={submit}>
      <div className="form">
        <label>
          Current password
          <input
            name="current"
            type="password"
            autoComplete="current-password"
            disabled={pending}
            aria-invalid={invalid("current")}
          />
        </label>
        <label>
          New password
          <input
            name="next"
            type="password"
            autoComplete="new-password"
            disabled={pending}
            aria-invalid={invalid("next")}
          />
          <small>
            {MIN_CHARACTERS} to {MAX_BYTES} characters, fewer with accents or symbols. Ilune sets no
            other rule.
          </small>
        </label>
        <label>
          Repeat new password
          <input
            name="repeat"
            type="password"
            autoComplete="new-password"
            disabled={pending}
            aria-invalid={invalid("repeat")}
          />
        </label>
      </div>
      <div className="inline actions">
        <button type="submit" className="btn primary" disabled={pending}>
          {pending ? "Changing…" : "Change password"}
        </button>
      </div>
      {problem === undefined ? null : (
        <p className="form-error" role="alert">
          {problem.words}
        </p>
      )}
      <ChangeOutcome call={call} />
    </form>
  );
}

/**
 * A local account changes its password and authenticator here, and others change them at their
 * provider. If Ilune does not know how the person signs in, the section does not show, and the
 * profile says so.
 */
export function PasswordSection({ signIn }: { signIn: SignIn }) {
  if (signIn.kind === "unknown") return null;
  return (
    <section className="block" aria-labelledby="password-h">
      <h2 id="password-h">Password and authenticator</h2>
      {signIn.kind === "local" ? (
        <>
          <ChangePassword />
          <AuthenticatorReset />
        </>
      ) : null}
      {signIn.kind === "provider" ? (
        <p className="muted settings-text">
          Your password and multi-factor sign-in are managed by {signIn.provider}, not Ilune.
        </p>
      ) : null}
    </section>
  );
}
