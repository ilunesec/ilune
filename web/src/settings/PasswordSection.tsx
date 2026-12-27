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
 * The message of a change that Dex made although a later step failed. The change stands, so never
 * tell the person it may not have happened, or they would retry with the old password.
 */
function failureAfterChange(error: Error | undefined): string | undefined {
  return error instanceof ApiError &&
    error.status === 500 &&
    error.message.startsWith("the password changed")
    ? error.message
    : undefined;
}

/** What is still open after a change that only partly worked. */
function StillOpen({ message }: { message: string }) {
  return (
    <>
      <strong>Password changed,</strong>{" "}
      {message.includes("recording the change failed")
        ? "but Ilune could not record when, so open pages may still work."
        : "but Ilune could not end your sign-in sessions. A browser with one can sign in again " +
          "without the new password."}{" "}
      Change it again, with the new password as the current one.
    </>
  );
}

function ChangeOutcome({ call }: { call: ReturnType<typeof useAccountCall> }) {
  const partly = call.state === "failed" ? failureAfterChange(call.error) : undefined;
  return (
    <>
      <p className="settings-done" aria-live="polite">
        {call.state === "done" ? (
          <>
            <strong>Password changed.</strong> You are signed out everywhere. Sign in again with the
            new password.
          </>
        ) : null}
        {partly === undefined ? null : <StillOpen message={partly} />}
      </p>
      {call.state === "failed" && call.error !== undefined && partly === undefined ? (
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
      <p className="muted settings-text">
        Changing it signs you out everywhere, this page included.
      </p>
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
