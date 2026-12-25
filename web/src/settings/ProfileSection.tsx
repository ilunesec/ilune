import { type FormEvent, useState } from "react";

import { useMe } from "@/access/access";
import { type SignIn, refusalWords, useAccountCall, useSelfService } from "@/settings/selfService";
import { UnknownSignIn } from "@/settings/UnknownSignIn";

/** A local account changes the display name that Ilune shows everywhere. */
function Rename() {
  const me = useMe();
  const { rename } = useSelfService();
  const call = useAccountCall();
  const [name, setName] = useState(me.name);
  const unchanged = name.trim() === me.name;
  const empty = name.trim() === "";
  const pending = call.state === "pending";
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (unchanged || empty || pending) return;
    void call.run(() => rename(name.trim()));
  };
  return (
    <form aria-label="Change your display name" onSubmit={submit}>
      <div className="form">
        <label>
          Display name
          <input
            value={name}
            autoComplete="name"
            disabled={pending}
            onChange={(event) => {
              setName(event.currentTarget.value);
              if (call.state !== "idle") call.reset();
            }}
          />
          <small>Ilune shows it in the top bar and on the Users tab of User management.</small>
        </label>
      </div>
      <div className="inline actions">
        <button type="submit" className="btn primary" disabled={unchanged || empty || pending}>
          {pending ? "Saving…" : "Save name"}
        </button>
        <span className="muted" aria-live="polite">
          {call.state === "done" ? "Saved." : null}
        </span>
      </div>
      {call.state === "failed" && call.error !== undefined ? (
        <p className="form-error" role="alert">
          {refusalWords(call.error, "Not saved", "Ilune could not confirm the new name.")}
        </p>
      ) : null}
    </form>
  );
}

/**
 * The name Ilune shows for the person. A local account changes it here. For anyone else it comes
 * from the provider, and Ilune takes it again at each sign-in.
 */
export function ProfileSection({ signIn }: { signIn: SignIn }) {
  const me = useMe();
  if (signIn.kind === "local") {
    return (
      <section className="block" aria-labelledby="profile-h">
        <h2 id="profile-h">Profile</h2>
        <Rename />
      </section>
    );
  }
  return (
    <section className="block" aria-labelledby="profile-h">
      <h2 id="profile-h">Profile</h2>
      <div className="perm">
        <span>Display name</span>
        <strong>{me.name}</strong>
      </div>
      {signIn.kind === "provider" ? (
        <p className="muted settings-text">
          Your name comes from {signIn.provider}. Change it there; Ilune takes the new name at your
          next sign-in.
        </p>
      ) : (
        <UnknownSignIn />
      )}
    </section>
  );
}
