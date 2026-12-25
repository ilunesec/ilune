import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import type { Role } from "@/access/roles";
import { useServices } from "@/app/context";

export type User = components["schemas"]["User"];
type NewLocalAccount = components["schemas"]["NewLocalAccount"];

/** The API returns at most this many people and has no further pages. */
export const USER_LIMIT = 500;

/** The issuer and subject that identify a person in every user request. */
export type Person = Pick<User, "issuer" | "subject">;

const USERS = ["users"] as const;

/**
 * Sends only the two fields that identify a person, so no other field of theirs goes into the
 * URL.
 */
function who({ issuer, subject }: Person): Person {
  return { issuer, subject };
}

/**
 * Everyone who signed in or was given a role, pending people first, up to USER_LIMIT. Pass
 * `enabled` as false for a role that may not list people, so no request is refused.
 */
export function useUsers(enabled = true) {
  const { api } = useServices();
  return useQuery({
    queryKey: USERS,
    enabled,
    queryFn: async () =>
      unwrap(await api.GET("/users", { params: { query: { limit: USER_LIMIT } } })),
  });
}

/**
 * Use for a request whose response contains a password or token that is shown once. The response
 * leaves the mutation cache as soon as nothing shows it, so calling reset() when it is dismissed,
 * or unmounting the panel, drops it. Never write it to a query.
 */
export const SHOWN_ONCE = { gcTime: 0 } as const;

/**
 * Makes a change to one person, then reloads what it can affect, even if the request failed.
 * Lowering or removing a role revokes the person's tokens, which can retire a scanner. So
 * tokens, scanners, sources and health reload too.
 */
function usePersonCall<V extends Person, T>(call: (person: V) => Promise<T>, shownOnce = false) {
  const client = useQueryClient();
  return useMutation({
    ...(shownOnce ? SHOWN_ONCE : {}),
    mutationFn: call,
    // Do not wait for the reloads, so a password in the response shows at once. Waiting could lose
    // it if the person leaves the page during a slow reload.
    onSettled: () => {
      for (const queryKey of [USERS, ["tokens"], ["scanners"], ["sources"], ["health"]]) {
        void client.invalidateQueries({ queryKey });
      }
    },
  });
}

/** Gives or changes a role. Lowering a role revokes the person's tokens that are above it. */
export function useSetRole() {
  const { api } = useServices();
  return usePersonCall(async ({ issuer, subject, role }: Person & { role: Role }) =>
    unwrap(await api.PUT("/users/role", { body: { issuer, subject, role } })),
  );
}

/** Also deletes the person's local account, if they have one. */
export function useDeleteUser() {
  const { api } = useServices();
  return usePersonCall(async (person: Person) =>
    unwrap(await api.DELETE("/users", { params: { query: who(person) } })),
  );
}

/** Disabling removes the role, locks the password and ends the sessions. */
export function useDisableAccount() {
  const { api } = useServices();
  return usePersonCall(async (person: Person) =>
    unwrap(await api.POST("/users/disable", { params: { query: who(person) } })),
  );
}

/** The next sign-in sets up a new authenticator. */
export function useResetMfa() {
  const { api } = useServices();
  return usePersonCall(async (person: Person) =>
    unwrap(await api.POST("/users/mfa-reset", { params: { query: who(person) } })),
  );
}

/** The response contains the new password. The reset also enables the account. */
export function useResetPassword() {
  const { api } = useServices();
  return usePersonCall(
    async (person: Person) =>
      unwrap(await api.POST("/users/password", { params: { query: who(person) } })),
    true,
  );
}

/** The response contains the new password. */
export function useCreateLocalAccount() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    ...SHOWN_ONCE,
    mutationFn: async (body: NewLocalAccount) => unwrap(await api.POST("/users", { body })),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: USERS });
    },
  });
}
