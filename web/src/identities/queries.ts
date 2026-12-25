import { keepPreviousData, useQuery } from "@tanstack/react-query";

import { unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";
import { type Filters, type Ordering, toQuery } from "@/identities/filters";

export type IdentitySummary = components["schemas"]["IdentitySummary"];
export type IdentityFacets = components["schemas"]["IdentityFacets"];
export type Source = components["schemas"]["Source"];
export type SourceHealth = components["schemas"]["SourceHealth"];
export type Integration = components["schemas"]["Integration"];

export const PAGE_SIZE = 50;

/**
 * One page of identities. `after` is the previous page's cursor, or undefined for the first
 * page.
 */
export function useIdentityPage(filters: Filters, ordering: Ordering, after: string | undefined) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["identities", filters, ordering, after],
    queryFn: async () =>
      unwrap(
        await api.GET("/identities", {
          params: {
            query: {
              ...toQuery(filters),
              sort: ordering.sort,
              order: ordering.order,
              limit: PAGE_SIZE,
              include_total: true,
              ...(after === undefined ? {} : { after }),
            },
          },
        }),
      ),
    // Keep the rows on screen while the next page or filter loads.
    placeholderData: keepPreviousData,
  });
}

/** Counts per filter value, for the legend. */
export function useIdentityFacets(filters: Filters) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["identity-facets", filters],
    queryFn: async () =>
      unwrap(await api.GET("/identities/facets", { params: { query: toQuery(filters) } })),
    placeholderData: keepPreviousData,
  });
}

/**
 * Sources and health stay fresh this long. Many pages read them, and /health reads every source,
 * so moving between pages reuses the data. Opening a page or returning to the window after this
 * time reloads it.
 */
const SHEETS_STALE_MS = 30_000;

/** The sources, their integrations and their latest scan health, for the sheet strip. */
export function useSheets() {
  const sources = useSources();
  const integrations = useIntegrations();
  const health = useHealth();
  return { sources, integrations, health };
}

/** For pages that need only the sources from the sheet strip. */
export function useSources() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["sources"],
    queryFn: async () => unwrap(await api.GET("/sources")),
    staleTime: SHEETS_STALE_MS,
  });
}

/** The control plane's health: the scheduler, the database and each source's latest scan. */
export function useHealth() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["health"],
    queryFn: async () => unwrap(await api.GET("/health")),
    staleTime: SHEETS_STALE_MS,
  });
}

/** The integrations Ilune has. They change only with a new release. */
export function useIntegrations() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["integrations"],
    queryFn: async () => unwrap(await api.GET("/integrations")),
    staleTime: Infinity,
  });
}
