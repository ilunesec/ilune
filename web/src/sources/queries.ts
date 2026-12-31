import {
  type QueryClient,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";

import { type Api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";

export type Source = components["schemas"]["Source"];
type NewSource = components["schemas"]["NewSource"];
export type Scanner = components["schemas"]["Scanner"];
type Run = components["schemas"]["Run"];

const POLL_MS = 10_000;

function pendingRequests(scanners: Scanner[]): string[] {
  return scanners
    .flatMap((scanner) => scanner.scan_requests)
    .filter((request) => request.state === "pending")
    .map((request) => request.id);
}

/** A scanner can pick up or finish a pending request at any moment, so ask again while one is. */
export function pollWhilePending(scanners: Scanner[]): number | false {
  return pendingRequests(scanners).length > 0 ? POLL_MS : false;
}

/** A scan cannot change these, and "scanners" is the query that noticed it ended. */
const KEPT_AFTER_A_SCAN = new Set<unknown>(["scanners", "me", "config", "integrations"]);

/**
 * Once a request is no longer pending, reloads what its scan may have changed. That can be
 * anything read from the inventory, so it names only what stays.
 */
export function reloadAfterScans(client: QueryClient, before: Scanner[], after: Scanner[]) {
  const pending = new Set(pendingRequests(after));
  if (pendingRequests(before).every((id) => pending.has(id))) return;
  void client.invalidateQueries({
    predicate: (query) => !KEPT_AFTER_A_SCAN.has(query.queryKey[0]),
  });
}

/**
 * Includes retired scanners. The lists say which sources each may scan. With `watching`, it asks
 * again even while no scan is pending, to see a scanner that has not been in contact yet.
 */
export function useScanners({ watching = false } = {}) {
  const { api } = useServices();
  const client = useQueryClient();
  return useQuery({
    queryKey: ["scanners"],
    queryFn: async () => {
      const scanners = unwrap(await api.GET("/scanners"));
      reloadAfterScans(client, client.getQueryData<Scanner[]>(["scanners"]) ?? [], scanners);
      return scanners;
    },
    refetchInterval: (query) => (watching ? POLL_MS : pollWhilePending(query.state.data ?? [])),
  });
}

/** Deleted sources not purged yet, for an Administrator. */
export function useDeletedSources() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["sources", "deleted"],
    queryFn: async () =>
      unwrap(await api.GET("/sources", { params: { query: { deleted: true } } })),
  });
}

/**
 * PUT /sources/{id} replaces every setting, so each change sends the others as Ilune last saw
 * them. Changes to one source made in this browser run one at a time, each starting from the
 * result of the one before. So an end date saved while Disable is being sent is not undone. Two
 * people editing one source within seconds can still overwrite each other. Closing that gap
 * needs a precondition in the API.
 */
function settingsScope(id: string) {
  return { id: `source-settings:${id}` };
}

type Copy = { at: number; copy: Source | undefined };

function ownCopy(client: QueryClient, id: string): Copy {
  const state = client.getQueryState<Source>(["sources", "one", id]);
  return { at: state?.dataUpdatedAt ?? 0, copy: state?.data };
}

function listedCopy(client: QueryClient, id: string): Copy {
  const state = client.getQueryState<Source[]>(["sources"]);
  return { at: state?.dataUpdatedAt ?? 0, copy: state?.data?.find((entry) => entry.id === id) };
}

/** The newest copy of the source in this browser, from its own page or from the list. */
function latest(client: QueryClient, source: Source): Source {
  const own = ownCopy(client, source.id);
  const listed = listedCopy(client, source.id);
  const [first, second] = own.at >= listed.at ? [own, listed] : [listed, own];
  return first.copy ?? second.copy ?? source;
}

/**
 * Writes a source the API returned into both copies. A read in progress could return the old
 * source, so cancel it first.
 */
async function remember(client: QueryClient, saved: Source) {
  await Promise.all([
    client.cancelQueries({ queryKey: ["sources", "one", saved.id], exact: true }),
    client.cancelQueries({ queryKey: ["sources"], exact: true }),
  ]);
  client.setQueryData<Source>(["sources", "one", saved.id], saved);
  // The list keeps its fetch time, because its other sources are only as new as that fetch.
  const fetched = client.getQueryState(["sources"])?.dataUpdatedAt;
  client.setQueryData<Source[]>(
    ["sources"],
    (list) => list?.map((entry) => (entry.id === saved.id ? saved : entry)),
    fetched === undefined ? {} : { updatedAt: fetched },
  );
}

/** One setting to change. An empty end date clears it. */
type SettingChange = { enabled: boolean } | { endsOn: string };

/** Sends the changed setting with the other settings from the newest copy. */
async function putSettings(api: Api, client: QueryClient, source: Source, change: SettingChange) {
  const fresh = latest(client, source);
  const enabled = "enabled" in change ? change.enabled : fresh.enabled;
  const endsOn = "endsOn" in change ? change.endsOn : (fresh.ends_on ?? "");
  return unwrap(
    await api.PUT("/sources/{id}", {
      params: { path: { id: source.id } },
      body: {
        enabled,
        ...(fresh.environment === undefined ? {} : { environment: fresh.environment }),
        ...(endsOn === "" ? {} : { ends_on: endsOn }),
      },
    }),
  );
}

/**
 * Does not wait for the reloads, because remember() already keeps the result the next change
 * starts from.
 */
async function settle(client: QueryClient, saved: Source) {
  await remember(client, saved);
  void refreshSource(client);
}

export function useSetEndDate(id: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    scope: settingsScope(id),
    mutationFn: ({ source, endsOn }: { source: Source; endsOn: string }) =>
      putSettings(api, client, source, { endsOn }),
    onSuccess: (saved) => settle(client, saved),
  });
}

export function usePurgeSource() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST("/sources/{id}/purge", { params: { path: { id } } })),
    onSuccess: () => client.invalidateQueries({ queryKey: ["sources", "deleted"] }),
  });
}

export function useCreateSource() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (body: NewSource) => unwrap(await api.POST("/sources", { body })),
    onSuccess: () => refreshSource(client),
  });
}

/** The entry uses the credential type asked for, or the recommended one. */
export function useScannerEntry(
  id: string | undefined,
  credentialType: string | undefined,
  values: {
    clientId?: string | undefined;
    certificateFile?: string | undefined;
    tokenEnv?: string | undefined;
  } = {},
) {
  const { clientId, certificateFile, tokenEnv } = values;
  const { api } = useServices();
  return useQuery({
    queryKey: ["scanner-entry", id, credentialType, clientId, certificateFile, tokenEnv],
    queryFn: async () =>
      unwrap(
        await api.GET("/sources/{id}/scanner-entry", {
          params: {
            path: { id: id ?? "" },
            query: {
              ...(credentialType === undefined ? {} : { credential_type: credentialType }),
              ...(clientId === undefined ? {} : { client_id: clientId }),
              ...(certificateFile === undefined ? {} : { certificate_file: certificateFile }),
              ...(tokenEnv === undefined ? {} : { token_env: tokenEnv }),
            },
          },
        }),
      ),
    enabled: id !== undefined,
  });
}

/** A deleted or unknown source answers 404. */
export function useSource(id: string) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["sources", "one", id],
    queryFn: async () => unwrap(await api.GET("/sources/{id}", { params: { path: { id } } })),
  });
}

/**
 * Counts the identities and stored entries of a source, for its page heading. By default the API
 * counts both record types, and only present records.
 */
export function useIdentityCount(id: string) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["identity-facets", { source_id: [id] }],
    queryFn: async () =>
      unwrap(await api.GET("/identities/facets", { params: { query: { source_id: [id] } } })),
    select: (facets) => facets.total,
  });
}

const RUNS_PAGE = 20;

/**
 * The scanner's newest run of the source, as a list of none or one. While there is a scanner, it
 * asks again until `settled` says that the run will not change.
 */
export function useLatestRun(
  id: string,
  scanner: string | undefined,
  settled: (run: Run | undefined) => boolean,
) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["runs", id, "latest", scanner],
    queryFn: async () => {
      const query = { source_id: id, scanner_id: scanner ?? "", limit: 1 };
      return unwrap(await api.GET("/runs", { params: { query } })).runs;
    },
    refetchInterval: (query) => (settled(query.state.data?.[0]) ? false : POLL_MS),
    enabled: scanner !== undefined,
  });
}

/** Newest first, a page at a time. Without an ID, the runs of every source. */
export function useSourceRuns(id: string | undefined) {
  const { api } = useServices();
  return useInfiniteQuery({
    queryKey: ["runs", id ?? "all"],
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/runs", {
          params: {
            query: {
              ...(id === undefined ? {} : { source_id: id }),
              limit: RUNS_PAGE,
              ...(pageParam === undefined ? {} : { after: pageParam }),
            },
          },
        }),
      ),
    getNextPageParam: (page) => page.next_after,
  });
}

/** Reloads what a change to a source's settings or scan requests can affect. */
function refreshSource(client: QueryClient) {
  return Promise.all([
    client.invalidateQueries({ queryKey: ["sources"] }),
    client.invalidateQueries({ queryKey: ["scanners"] }),
    client.invalidateQueries({ queryKey: ["health"] }),
  ]);
}

/** Keeps the source's environment and end date. */
export function useSetEnabled(id: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    scope: settingsScope(id),
    mutationFn: ({ source, enabled }: { source: Source; enabled: boolean }) =>
      putSettings(api, client, source, { enabled }),
    onSuccess: (saved) => settle(client, saved),
  });
}

/**
 * Does not wait for the reloads, so the caller can leave the page first. The source's own query
 * is left alone. Opening the page again refetches it and finds it gone.
 */
export function useDeleteSource() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE("/sources/{id}", { params: { path: { id } } })),
    onSuccess: () => {
      void Promise.all([
        client.invalidateQueries({
          queryKey: ["sources"],
          predicate: (query) => query.queryKey[1] !== "one",
        }),
        client.invalidateQueries({ queryKey: ["scanners"] }),
        client.invalidateQueries({ queryKey: ["health"] }),
        // The source's identities and runs are now hidden from every page.
        client.invalidateQueries({ queryKey: ["identities"] }),
        client.invalidateQueries({ queryKey: ["identity-facets"] }),
        client.invalidateQueries({ queryKey: ["runs"] }),
      ]);
    },
  });
}

export function useSetSchedule(id: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    scope: settingsScope(id),
    mutationFn: async (change: { id: string; enabled: boolean; intervalHours: number }) =>
      unwrap(
        await api.PUT("/sources/{id}/schedule", {
          params: { path: { id: change.id } },
          body: { enabled: change.enabled, interval_hours: change.intervalHours },
        }),
      ),
    onSuccess: (saved) => settle(client, saved),
  });
}

/** Asks every scanner that may scan the source. It can ask past the deletion threshold. */
export function useRequestScan() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationFn: async ({ id, override }: { id: string; override: boolean }) =>
      unwrap(
        await api.POST("/sources/{id}/scans", {
          params: { path: { id } },
          body: { override_deletion_threshold: override },
        }),
      ),
    onSuccess: () => client.invalidateQueries({ queryKey: ["scanners"] }),
  });
}

/** No scanner is asked for a cancelled request again. */
export function useCancelScanRequest() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST("/scan-requests/{id}/cancel", { params: { path: { id } } })),
    onSuccess: () => client.invalidateQueries({ queryKey: ["scanners"] }),
  });
}
