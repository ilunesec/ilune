import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";

import { useServices } from "@/app/context";
import { Screen, StatusScreen } from "@/screens/Screen";

/** The sign-in provider sends the browser back here with a code. */
export function Callback() {
  const { session } = useServices();
  const navigate = useNavigate();
  const [failure, setFailure] = useState<string>();
  const started = useRef(false);

  useEffect(() => {
    // A code can be redeemed only once. In development React runs effects twice, so block the
    // second try.
    if (started.current) return;
    started.current = true;
    session.completeSignIn().then(
      (returnTo) => void navigate(returnTo, { replace: true }),
      (error: unknown) => setFailure(error instanceof Error ? error.message : String(error)),
    );
  }, [session, navigate]);

  if (failure === undefined) return <StatusScreen message="Finishing sign-in…" />;
  return (
    <Screen
      title="Sign-in did not finish"
      lede={`The sign-in provider's answer could not be used: ${failure}`}
      actions={
        <button type="button" className="btn primary" onClick={() => void session.signIn("/")}>
          Sign in again
        </button>
      }
    />
  );
}
