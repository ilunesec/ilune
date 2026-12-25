import { type FormEvent, type RefObject, useEffect, useRef, useState } from "react";

import { refusalWords, useAccountCall, useSelfService } from "@/settings/selfService";

function ResetDone({
  onClose,
  closeRef,
}: {
  onClose: () => void;
  closeRef: RefObject<HTMLButtonElement | null>;
}) {
  return (
    <div className="note confirm-panel" aria-live="polite">
      <span>
        <strong>Authenticator reset.</strong> If Ilune asks for a one-time code when you sign in,
        your next sign-in shows a new QR code to scan with your authenticator app. You stay signed
        in here.
      </span>
      <button ref={closeRef} type="button" className="btn" onClick={onClose}>
        Close
      </button>
    </div>
  );
}

function ResetOffer({
  openerRef,
  onOpen,
}: {
  openerRef: RefObject<HTMLButtonElement | null>;
  onOpen: () => void;
}) {
  return (
    <div className="settings-mfa">
      <h3>Authenticator app</h3>
      <p className="muted">
        If you sign in with a one-time code and lost the device with your authenticator app, reset
        it here; your next sign-in sets up a new one.
      </p>
      <button ref={openerRef} type="button" className="btn" onClick={onOpen}>
        Reset my authenticator
      </button>
    </div>
  );
}

/**
 * Resets your own authenticator after a lost device. It asks for the current password to confirm
 * who you are. The password stays only in the form and is emptied as soon as it is sent.
 */
export function AuthenticatorReset() {
  const { resetAuthenticator } = useSelfService();
  const call = useAccountCall();
  const [asking, setAsking] = useState(false);
  const [missing, setMissing] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const field = useRef<HTMLInputElement>(null);
  const closer = useRef<HTMLButtonElement>(null);
  // Each step removes the control that had focus, so focus moves to the one that replaces it.
  const backToOpener = useRef(false);
  useEffect(() => {
    if (asking) field.current?.focus();
    if (!asking && backToOpener.current) opener.current?.focus();
    backToOpener.current = false;
  }, [asking]);
  useEffect(() => {
    if (call.state === "done") closer.current?.focus();
  }, [call.state]);
  const close = () => {
    call.reset();
    setMissing(false);
    setAsking(false);
    backToOpener.current = true;
  };
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (call.state === "pending") return;
    const form = event.currentTarget;
    const value = new FormData(form).get("current");
    const current = typeof value === "string" ? value : "";
    setMissing(current === "");
    if (current === "") return;
    form.reset();
    void call.run(() => resetAuthenticator(current));
  };
  if (call.state === "done") return <ResetDone onClose={close} closeRef={closer} />;
  if (!asking) return <ResetOffer openerRef={opener} onOpen={() => setAsking(true)} />;
  const pending = call.state === "pending";
  return (
    <form
      className="note warn confirm-panel"
      aria-label="Reset your authenticator"
      noValidate
      onSubmit={submit}
    >
      <span>
        <strong>Reset your authenticator?</strong> The one-time codes your app makes now stop
        working. If Ilune asks for a one-time code when you sign in, your next sign-in shows a new
        QR code to scan. You stay signed in here.
      </span>
      <div className="form">
        <label>
          Current password
          <input
            ref={field}
            name="current"
            type="password"
            autoComplete="current-password"
            disabled={pending}
            aria-invalid={missing ? true : undefined}
          />
          <small>Ilune asks for it so that only you can reset your authenticator.</small>
        </label>
      </div>
      <div className="inline">
        <button type="submit" className="btn primary" disabled={pending}>
          {pending ? "Resetting…" : "Reset authenticator"}
        </button>
        <button type="button" className="btn" disabled={pending} onClick={close}>
          Cancel
        </button>
      </div>
      {missing ? (
        <p className="form-error" role="alert">
          Enter your current password.
        </p>
      ) : null}
      {call.state === "failed" && call.error !== undefined ? (
        <p className="form-error" role="alert">
          {refusalWords(
            call.error,
            "Not reset",
            "Ilune could not confirm the reset, so your authenticator may or may not have been reset.",
          )}
        </p>
      ) : null}
    </form>
  );
}
