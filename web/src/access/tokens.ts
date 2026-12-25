import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { SHOWN_ONCE } from "@/access/queries";
import { unwrap } from "@/api/client";
import type { Role } from "@/access/roles";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";

export type APIToken = components["schemas"]["APIToken"];

const TOKENS = ["tokens"] as const;

/** An Administrator sees every token. Others see their own. */
export function useTokens() {
  const { api } = useServices();
  return useQuery({
    queryKey: TOKENS,
    queryFn: async () => unwrap(await api.GET("/tokens")),
  });
}

/**
 * Creates an API token. Ilune refuses a role above the caller's. The response contains the token
 * value, so it leaves the mutation cache as soon as nothing shows it and is never written to a
 * query.
 */
export function useCreateToken() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    ...SHOWN_ONCE,
    // Offline, fail at once. A request sent on reconnect, after the page is gone, would create a
    // token whose value nobody sees.
    networkMode: "always",
    mutationFn: async (body: { name: string; expires_in_days: number; role: Role }) =>
      unwrap(await api.POST("/tokens", { body: { ...body, scope: "role" } })),
    // Reload even if the request failed, because Ilune may still have created the token. Health
    // counts the tokens that expire soon. Do not wait, so the token shows at once and is not lost
    // if the person leaves during a slow reload.
    onSettled: () => {
      void client.invalidateQueries({ queryKey: TOKENS });
      void client.invalidateQueries({ queryKey: ["health"] });
    },
  });
}

/**
 * Revoking a scanner's last usable token retires the scanner. So scanners, sources and health
 * reload too, because a source's next scan needs an active scanner.
 */
export function useRevokeToken() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    // Offline, fail at once. A revoke sent on reconnect would happen after the person had moved on.
    networkMode: "always",
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE("/tokens/{id}", { params: { path: { id } } })),
    // Show the token as revoked even if the reload fails. The reload then brings the time Ilune
    // recorded.
    onSuccess: (_answer, id) => {
      client.setQueryData<APIToken[]>(TOKENS, (tokens) =>
        tokens?.map((token) =>
          token.id === id ? { ...token, revoked_at: new Date().toISOString() } : token,
        ),
      );
    },
    // Do not wait for the reloads, so the panel closes as soon as the revoke ends.
    onSettled: () => {
      for (const queryKey of [TOKENS, ["scanners"], ["sources"], ["health"]]) {
        void client.invalidateQueries({ queryKey });
      }
    },
  });
}
