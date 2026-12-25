import { useInfiniteQuery, useQuery } from "@tanstack/react-query";

import { ApiError, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";

export type IdentityDetail = components["schemas"]["IdentityDetail"];
export type ObjectDetail = components["schemas"]["ObjectDetail"];
export type Owner = components["schemas"]["Owner"];
export type ChangeEvent = components["schemas"]["ChangeEvent"];
export type Finding = components["schemas"]["Finding"];
export type HeldCredential = components["schemas"]["HeldCredential"];
export type EntryAccess = components["schemas"]["EntryAccess"];
export type ApiRecord = components["schemas"]["Record"];

/** A refusal (4xx), such as a missing object, is an answer, so it is not retried. */
const refused = (error: unknown) => error instanceof ApiError && error.status < 500;

/**
 * One identity, secret-store entry or resource: its summaries, credentials, effective access
 * and issues.
 */
export function useIdentityDetail(id: string) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["identity", id],
    queryFn: async () => unwrap(await api.GET("/identities/{id}", { params: { path: { id } } })),
    retry: (failures, error) => !refused(error) && failures < 1,
  });
}

/** Every record of the object and the relationships to and from it: grants, trusts, owners. */
export function useObjectDetail(id: string) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["object", id],
    queryFn: async () => unwrap(await api.GET("/objects/{id}", { params: { path: { id } } })),
  });
}

/** Owners from the sources and those assigned in Ilune. */
export function useOwners(id: string) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["owners", id],
    queryFn: async () =>
      unwrap(await api.GET("/objects/{id}/owners", { params: { path: { id } } })),
  });
}

/** The object's change events, newest first, a page at a time. */
export function useObjectEvents(id: string) {
  const { api } = useServices();
  return useInfiniteQuery({
    queryKey: ["events", id],
    initialPageParam: undefined as number | undefined,
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/events", {
          params: {
            query: {
              object_id: id,
              limit: 100,
              ...(pageParam === undefined ? {} : { before_id: pageParam }),
            },
          },
        }),
      ),
    getNextPageParam: (page) => page.next_before_id,
  });
}
