import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, createContext } from "react";

import { SHOWN_ONCE } from "@/access/queries";
import { ApiError, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";

export type SignInProvider = components["schemas"]["SignInProvider"];
export type ProviderSettings = components["schemas"]["SignInProviderSettings"];

const PROVIDERS = ["sign-in-providers"] as const;

/** Local accounts and each sign-in provider, with how many people use each. */
export function useSignInProviders() {
  const { api } = useServices();
  return useQuery({
    queryKey: PROVIDERS,
    queryFn: async () => unwrap(await api.GET("/sign-in/providers")),
  });
}

/**
 * The settings can contain a client secret, which the mutation keeps as its input. So the
 * mutation leaves the cache as soon as nothing shows the form, and the caller resets it after
 * the save. Offline, it fails at once. A paused request would keep the secret and send it on
 * reconnect, after the form is gone.
 */
const HOLDS_SECRET = { ...SHOWN_ONCE, networkMode: "always" } as const;

/**
 * Reloads the list even if the change failed, because a failure that is not a refusal may happen
 * after Dex made the change.
 */
function useReload() {
  const client = useQueryClient();
  return () => {
    void client.invalidateQueries({ queryKey: PROVIDERS });
  };
}

/** Dex offers a new provider at once. */
export function useAddProvider() {
  const { api } = useServices();
  const reload = useReload();
  return useMutation({
    ...HOLDS_SECRET,
    mutationFn: async (body: ProviderSettings) =>
      unwrap(await api.POST("/sign-in/providers", { body })),
    onSettled: reload,
  });
}

/** Without a client secret, Dex keeps the one it has. */
export function useUpdateProvider() {
  const { api } = useServices();
  const reload = useReload();
  return useMutation({
    ...HOLDS_SECRET,
    mutationFn: async ({ id, body }: { id: string; body: ProviderSettings }) =>
      unwrap(await api.PUT("/sign-in/providers/{id}", { params: { path: { id } }, body })),
    onSettled: reload,
  });
}

/** The people who sign in through a removed provider keep their roles. */
export function useRemoveProvider() {
  const { api } = useServices();
  const reload = useReload();
  return useMutation({
    // Offline, fail at once. A removal sent on reconnect would happen after the person had moved
    // on.
    networkMode: "always",
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE("/sign-in/providers/{id}", { params: { path: { id } } })),
    onSettled: reload,
  });
}

/**
 * Lets a row or the form leave a note above the list, because the note must stay when they are
 * gone.
 */
export const NoticeContext = createContext<(notice: ReactNode) => void>(() => undefined);

/** A 404 means the provider was removed, by someone else or by an earlier try. */
export function isGone(error: Error): boolean {
  return error instanceof ApiError && error.status === 404;
}

/**
 * Says why a change did not succeed. A refusal (4xx) changed nothing and says why. After any
 * other failure the change may have happened, so `unsure` says what to check before trying
 * again.
 */
export function failureText(error: Error, words: { refused: string; unsure: string }): string {
  if (error instanceof ApiError && error.status < 500) return `${words.refused}: ${error.message}`;
  return `${words.unsure} (${error.message})`;
}
