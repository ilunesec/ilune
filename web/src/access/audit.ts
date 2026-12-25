import { useInfiniteQuery, useQuery } from "@tanstack/react-query";

import { unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";

export type AuditEvent = components["schemas"]["AuditEvent"];

/** One screen of the log, so the first response stays quick. */
export const AUDIT_PAGE = 50;

/** The sources, to name the ones the log mentions by ID. */
export function useSourceList() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["sources"],
    queryFn: async () => unwrap(await api.GET("/sources")),
  });
}

/**
 * The audit log, newest first, one page at a time. It does not reload when the window regains
 * focus, because that would request every loaded page again, one by one. Opening the tab again
 * reloads it.
 */
export function useAudit() {
  const { api } = useServices();
  return useInfiniteQuery({
    queryKey: ["audit"],
    refetchOnWindowFocus: false,
    initialPageParam: undefined as number | undefined,
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/audit", {
          params: {
            query: {
              limit: AUDIT_PAGE,
              ...(pageParam === undefined ? {} : { before_id: pageParam }),
            },
          },
        }),
      ),
    getNextPageParam: (page) => page.next_before_id,
  });
}
