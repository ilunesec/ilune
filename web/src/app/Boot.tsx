import { type QueryClient, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import { Outlet } from "react-router";

import { createApi } from "@/api/client";
import { type Services, ServicesContext } from "@/app/context";
import { createSession } from "@/auth/session";
import { type AppConfig, loadConfig } from "@/config";
import { Screen, StatusScreen } from "@/screens/Screen";

/**
 * Creates the session and API client for this deployment's settings. If a token is refused, it
 * checks again who is signed in. The gate then signs the person in again, or explains why a
 * token was refused right after sign-in.
 */
function createServices(config: AppConfig, onRefusedToken: () => void): Services {
  const session = createSession(config);
  const api = createApi({
    apiBase: config.apiBase,
    token: () => session.token(),
    onUnauthorized: onRefusedToken,
  });
  return { config, session, api };
}

/**
 * Tells the gate to check the session again after the control plane refused a token. The gate
 * already handles a refusal of /me itself, and checking again then would loop.
 */
export function recheckSignIn(queryClient: QueryClient): void {
  if (queryClient.isFetching({ queryKey: ["me"] }) === 0) {
    void queryClient.invalidateQueries({ queryKey: ["me"] });
  }
}

/** Loads /config.json once, then provides the services to every route. */
export function Boot() {
  const config = useQuery({
    queryKey: ["config"],
    queryFn: () => loadConfig(),
    staleTime: Infinity,
    // A failure has its own screen with "Try again", so a retry would only delay that screen.
    retry: false,
  });
  const queryClient = useQueryClient();
  const services = useMemo(() => {
    if (config.data === undefined) return undefined;
    return createServices(config.data, () => recheckSignIn(queryClient));
  }, [config.data, queryClient]);
  if (config.error !== null) {
    return (
      <Screen
        title="Ilune could not start"
        lede="The web app could not read its settings from the control plane."
        actions={
          <button type="button" className="btn primary" onClick={() => void config.refetch()}>
            Try again
          </button>
        }
      >
        <p className="note">
          <strong>What went wrong:</strong> {config.error.message}
        </p>
      </Screen>
    );
  }
  if (services === undefined) return <StatusScreen message="Loading…" />;
  return (
    <ServicesContext value={services}>
      <Outlet />
    </ServicesContext>
  );
}
