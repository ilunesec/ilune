import { type FormEvent, use, useEffect, useRef, useState } from "react";

import { draftOf, missing, settingsOf } from "@/access/providerDraft";
import {
  NoticeContext,
  type SignInProvider,
  failureText,
  isGone,
  useUpdateProvider,
} from "@/access/signin";

/**
 * Says why the secret was not replaced, or may not have been. Sending the same secret again is
 * always safe.
 */
function replaceFailure(error: Error): string {
  return failureText(error, {
    refused: "Not replaced",
    unsure: "Ilune could not tell whether the secret was replaced; enter it again to be sure.",
  });
}

function Replaced(props: { provider: SignInProvider; onClose: () => void }) {
  const close = useRef<HTMLButtonElement>(null);
  // The form that had focus is gone, so move focus to Close. A screen reader then reads out the
  // result.
  useEffect(() => close.current?.focus(), []);
  return (
    <div className="note confirm-panel">
      <span id={`replaced-${props.provider.id}`}>
        <strong>Secret replaced.</strong> {props.provider.name} signs people in with the new one
        now.
      </span>
      <div className="inline">
        <button
          ref={close}
          type="button"
          className="btn"
          aria-describedby={`replaced-${props.provider.id}`}
          onClick={props.onClose}
        >
          Close
        </button>
      </div>
    </div>
  );
}

/**
 * Replaces a provider's client secret and keeps its other settings. The secret is sent once. The
 * form and the request then drop it, whether the save succeeds or not. If the provider is gone,
 * its row and this panel disappear, so a note appears above the list.
 */
export function ReplaceSecret(props: {
  provider: SignInProvider;
  onClose: () => void;
  onGone: () => void;
}) {
  const { provider } = props;
  const [secret, setSecret] = useState("");
  const [refused, setRefused] = useState<string | undefined>(undefined);
  const [replaced, setReplaced] = useState(false);
  const update = useUpdateProvider();
  const notice = use(NoticeContext);
  const field = useRef<HTMLInputElement>(null);
  useEffect(() => field.current?.focus(), []);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (secret === "" || update.isPending) return;
    const draft = { ...draftOf(provider), secret };
    setSecret("");
    // The save sends the other settings as the list has them, so a missing value would clear a
    // limit on who can sign in.
    const blocked = missing(draft, provider);
    if (blocked !== undefined) {
      setRefused(`Not replaced: ${blocked} Use Edit to complete the provider's settings.`);
      return;
    }
    const body = settingsOf(draft);
    setRefused(undefined);
    update.mutate(
      { id: provider.id, body },
      {
        onSuccess: () => setReplaced(true),
        onError: (error) => {
          if (!isGone(error)) {
            setRefused(replaceFailure(error));
            return;
          }
          notice(`${provider.name} no longer exists, so no secret was replaced.`);
          props.onGone();
        },
        onSettled: () => update.reset(),
      },
    );
  };
  if (replaced) return <Replaced provider={provider} onClose={props.onClose} />;
  return (
    <form
      className="note confirm-panel form replace-secret"
      aria-label={`Replace the client secret of ${provider.name}`}
      onSubmit={submit}
    >
      <label>
        New client secret
        <small>
          Ilune passes it to its sign-in service and does not keep it. The current one stops being
          used at once.
        </small>
        <input
          ref={field}
          type="password"
          value={secret}
          autoComplete="off"
          disabled={update.isPending}
          onChange={(event) => setSecret(event.currentTarget.value)}
        />
      </label>
      <div className="inline">
        <button type="submit" className="btn primary" disabled={secret === "" || update.isPending}>
          {update.isPending ? "Replacing…" : "Replace secret"}
        </button>
        <button type="button" className="btn" disabled={update.isPending} onClick={props.onClose}>
          Cancel
        </button>
      </div>
      {refused === undefined ? null : (
        <p className="form-error" role="alert">
          {refused}
        </p>
      )}
    </form>
  );
}
