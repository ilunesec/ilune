import { keepPreviousData, useQueries, useQuery } from "@tanstack/react-query";

import { unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";

export type Person = components["schemas"]["Person"];

/**
 * The people that sources name as owners, those who left first. `q` searches by name or contact.
 */
export function usePeople(q: string) {
  const { api } = useServices();
  const query = q.trim();
  return useQuery({
    queryKey: ["people", query],
    queryFn: async () =>
      unwrap(
        await api.GET("/people", {
          params: { query: { limit: 200, ...(query === "" ? {} : { q: query }) } },
        }),
      ),
    placeholderData: keepPreviousData,
  });
}

/** One person, by key. Null if no source names them. */
export function usePerson(key: string) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["person", key],
    enabled: key !== "",
    queryFn: async () => {
      const people = unwrap(await api.GET("/people", { params: { query: { key, limit: 1 } } }));
      return people[0] ?? null;
    },
  });
}

/** The present identities a person owns, worst first. */
export function useOwnedIdentities(key: string) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["owned", key],
    queryFn: async () =>
      unwrap(
        await api.GET("/identities", {
          params: { query: { owner: key, sort: "attention", limit: 100, include_total: true } },
        }),
      ),
  });
}

/** The relationships of several objects at once: what each owned identity can reach. */
export function useObjects(ids: string[]) {
  const { api } = useServices();
  return useQueries({
    queries: ids.map((id) => ({
      queryKey: ["object", id],
      queryFn: async () => unwrap(await api.GET("/objects/{id}", { params: { path: { id } } })),
    })),
  });
}
