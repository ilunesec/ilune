import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { Outlet, useLocation } from "react-router";

import { AccessProvider } from "@/access/access";
import { ApiError, type Me, unwrap } from "@/api/client";
import { useServices } from "@/app/context";
import { Pending } from "@/screens/Pending";
import { Screen, StatusScreen } from "@/screens/Screen";

/** There is no session in this tab, so the person has to sign in through the provider. */
class SignInNeeded extends Error {
  override name = "SignInNeeded";
}

function GateProblem({ error, retry }: { error: Error; retry: () => void }) {
  const { session } = useServices();
  if (error instanceof ApiError && error.status === 401) {
    return (
      <Screen
        title="Ilune refused the sign-in"
        lede="The sign-in provider signed you in, but the control plane did not accept the result."
        actions={
          <button type="button" className="btn" onClick={() => void session.signOut()}>
            Sign out
          </button>
        }
      >
        <p className="note">
          <strong>The control plane said:</strong> {error.message}
        </p>
        <p>
          Check that the control plane's <code>ILUNE_OIDC_ISSUER</code> is this provider's issuer,
          and that <code>ILUNE_OIDC_AUDIENCE</code> is this app's client ID.
        </p>
      </Screen>
    );
  }
  return (
    <Screen
      title="Ilune is not answering"
      lede="Your sign-in worked, but the control plane could not say who you are."
      actions={
        <button type="button" className="btn primary" onClick={retry}>
          Try again
        </button>
      }
    >
      <p className="note">
        <strong>What went wrong:</strong> {error.message}
      </p>
    </Screen>
  );
}

/**
 * Whether to send the person to sign in. That happens if there is no session, or if the control
 * plane refused a token that is not brand new, because it expired or was revoked. A refused
 * brand-new token means the setup is wrong, so an error shows instead.
 */
function needsSignIn(error: Error | null, justSignedIn: boolean): boolean {
  if (error instanceof SignInNeeded) return true;
  return error instanceof ApiError && error.status === 401 && !justSignedIn;
}

/**
 * Sends the person to the sign-in provider while `active`. If the provider cannot be reached, it
 * reports the failure instead of waiting for ever.
 */
function useSignInRedirect(active: boolean, returnTo: string) {
  const { session } = useServices();
  const [failure, setFailure] = useState<string>();
  const start = useCallback(() => {
    session.signIn(returnTo).catch((error: unknown) => {
      setFailure(error instanceof Error ? error.message : String(error));
    });
  }, [session, returnTo]);
  useEffect(() => {
    if (active) start();
  }, [active, start]);
  const retry = () => {
    setFailure(undefined);
    start();
  };
  return { failure, retry };
}

function ProviderProblem({ failure, retry }: { failure: string; retry: () => void }) {
  const { config } = useServices();
  return (
    <Screen
      title="The sign-in provider is not answering"
      lede="Ilune signs you in through its sign-in provider, which this browser could not reach."
      actions={
        <button type="button" className="btn primary" onClick={retry}>
          Try again
        </button>
      }
    >
      <p className="note">
        <strong>What went wrong:</strong> {failure}
      </p>
      <p>
        The provider is <code>{config.oidc.issuer}</code>. Check that this browser can reach it, and
        that it allows requests from <code>{window.location.origin}</code>.
      </p>
    </Screen>
  );
}

/**
 * Lets the person into the app. It signs them in if there is no session and shows
 * Pending until they have a role. Every page below can then read who they are.
 */
export function Gate() {
  const { session, api } = useServices();
  const location = useLocation();
  const here = `${location.pathname}${location.search}${location.hash}`;
  const me = useQuery<Me>({
    queryKey: ["me"],
    queryFn: async () => {
      if ((await session.token()) === undefined) throw new SignInNeeded();
      return unwrap(await api.GET("/me"));
    },
    // A failure here has its own screen with "Try again", so a retry would only delay that screen.
    retry: false,
  });
  const error = me.error;
  const redirecting = needsSignIn(error, session.justSignedIn());

  const signIn = useSignInRedirect(redirecting, here);

  if (signIn.failure !== undefined) {
    return <ProviderProblem failure={signIn.failure} retry={signIn.retry} />;
  }
  if (redirecting) return <StatusScreen message="Signing in…" />;
  if (error !== null) return <GateProblem error={error} retry={() => void me.refetch()} />;
  if (me.data === undefined) return <StatusScreen message="Loading…" />;
  if (me.data.role === undefined) return <Pending me={me.data} />;
  return (
    <AccessProvider me={me.data}>
      <Outlet />
    </AccessProvider>
  );
}
