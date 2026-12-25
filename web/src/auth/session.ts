import { UserManager, WebStorageStateStore } from "oidc-client-ts";

import { safeReturnPath } from "@/auth/returnPath";
import type { AppConfig } from "@/config";

/** A token refused this soon after sign-in points to a setup fault, not expiry. */
const FRESH_SIGN_IN_MS = 60_000;
const SIGNED_IN_AT = "ilune-signed-in-at";

export interface Session {
  /** The ID token to send as the bearer. Undefined if signed out or expired. */
  token(): Promise<string | undefined>;
  /** Signs in through the provider, then returns to `returnTo`. */
  signIn(returnTo: string): Promise<void>;
  /** Finishes the provider's redirect and returns the path to go back to. */
  completeSignIn(): Promise<string>;
  /** Ends the session here and at the provider. */
  signOut(): Promise<void>;
  /** Whether sign-in finished moments ago. A refused token is then not an expired one. */
  justSignedIn(): boolean;
}

/**
 * Signs in with the authorisation code flow and PKCE. Tokens are kept in session storage, so
 * closing the tab removes them. Nothing renews them in the background. When a token expires, the
 * person signs in through the provider again.
 */
export function createSession(config: AppConfig, origin = window.location.origin): Session {
  const store = new WebStorageStateStore({ store: window.sessionStorage });
  const manager = new UserManager({
    authority: config.oidc.issuer,
    client_id: config.oidc.clientId,
    redirect_uri: `${origin}/auth/callback`,
    post_logout_redirect_uri: `${origin}/signed-out`,
    response_type: "code",
    scope: "openid profile email",
    userStore: store,
    stateStore: store,
    automaticSilentRenew: false,
    monitorSession: false,
    loadUserInfo: false,
  });
  return {
    async token() {
      const user = await manager.getUser();
      return user && !user.expired ? user.id_token : undefined;
    },
    signIn(returnTo) {
      return manager.signinRedirect({ state: { returnTo: safeReturnPath(returnTo) } });
    },
    async completeSignIn() {
      const user = await manager.signinRedirectCallback();
      window.sessionStorage.setItem(SIGNED_IN_AT, String(Date.now()));
      const state = user.state as { returnTo?: unknown } | undefined;
      return safeReturnPath(state?.returnTo);
    },
    async signOut() {
      window.sessionStorage.removeItem(SIGNED_IN_AT);
      await manager.signoutRedirect();
    },
    justSignedIn() {
      const at = Number(window.sessionStorage.getItem(SIGNED_IN_AT));
      return Number.isFinite(at) && Date.now() - at < FRESH_SIGN_IN_MS;
    },
  };
}
