import { useQuery } from "@tanstack/react-query";

import { type Api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";
import { DAY_MS } from "@/identities/format";

type ChangeEvent = components["schemas"]["ChangeEvent"];

/** The days the trend chart shows, which is the most the API keeps. */
export const TREND_DAYS = 90;

/** Each source's identity counts per day, for the trend and the week's changes. */
export function useDailyCounts() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["daily-counts", TREND_DAYS],
    queryFn: async () =>
      unwrap(
        await api.GET("/identities/daily-counts", { params: { query: { days: TREND_DAYS } } }),
      ),
  });
}

/** Present identities by kind and origin, and how many come from areas not fully read. */
export function useIdentityCounts() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["identity-summary"],
    queryFn: async () => unwrap(await api.GET("/identities/summary")),
  });
}

/** How identities sign in, how old they and their credentials are, and who owns the most. */
export function useBreakdown() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["identity-breakdown"],
    queryFn: async () => unwrap(await api.GET("/identities/breakdown")),
  });
}

export function useFindingCounts() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["finding-summary"],
    queryFn: async () => unwrap(await api.GET("/findings/summary")),
  });
}

/** The daily counts cover identities only, so leave secret-store entries out here too. */
const IDENTITIES_ONLY = { record_type: ["identity" as const] };

/** Present identities per owner state and use, for the ownership and use panels. */
export function useIdentityFacets() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["identity-facets", "overview"],
    queryFn: async () =>
      unwrap(await api.GET("/identities/facets", { params: { query: IDENTITIES_ONLY } })),
  });
}

const ATTENTION_ROWS = 5;

export function useNeedingAttention() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["identities", "overview-attention"],
    queryFn: async () =>
      unwrap(
        await api.GET("/identities", {
          params: {
            query: {
              ...IDENTITIES_ONLY,
              severity: ["high", "medium"],
              sort: "attention",
              order: "desc",
              limit: ATTENTION_ROWS,
            },
          },
        }),
      ),
  });
}

/** The most events the API returns in one page. */
const EVENT_PAGE = 500;
/** At most this many pages are read. Past that, the counts say "at least". */
const EVENT_PAGES = 4;

export type EventCounts = Record<ChangeEvent["event"], number>;

/** What happened to identities since a time, and whether every event since then was read. */
export interface WeekEvents {
  counts: EventCounts;
  complete: boolean;
}

/**
 * Adds a page's identity events since a time to the counts. Returns true if every event on the
 * page is older. Pages go by event ID, and events written at the same time can be slightly out
 * of time order, so one older event does not mean the rest are older.
 */
function countInto(counts: EventCounts, events: ChangeEvent[], since: number): boolean {
  let allOlder = true;
  for (const event of events) {
    if (Date.parse(event.occurred_at) < since) continue;
    allOlder = false;
    if (event.type === "identity") counts[event.event] += 1;
  }
  return allOlder;
}

/** Reads pages from `before` on until one has only events older than `since`. */
async function countPages(
  api: Api,
  since: number,
  counts: EventCounts,
  page: { number: number; before: number | undefined },
): Promise<WeekEvents> {
  if (page.number >= EVENT_PAGES) return { counts, complete: false };
  const query = page.before === undefined ? {} : { before_id: page.before };
  const result = unwrap(
    await api.GET("/events", { params: { query: { ...query, limit: EVENT_PAGE } } }),
  );
  const allOlder = countInto(counts, result.events, since);
  if (allOlder || result.next_before_id === undefined) return { counts, complete: true };
  // Each page starts where the previous one ended, so pages are read one at a time.
  return countPages(api, since, counts, { number: page.number + 1, before: result.next_before_id });
}

const WEEK_MS = 7 * DAY_MS;

/**
 * Counts the identity change events of the last 7 days, at each fetch. Events come roughly
 * newest first, so reading stops at a page with only older ones. A busy week may have more pages
 * than are read. The counts are then marked incomplete, not shown as the whole week.
 */
export function useWeekEvents() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["events", "overview"],
    queryFn: () =>
      countPages(
        api,
        Date.now() - WEEK_MS,
        { appeared: 0, changed: 0, absent: 0, reappeared: 0 },
        { number: 0, before: undefined },
      ),
  });
}
