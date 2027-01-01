import {
  type QueryClient,
  useIsMutating,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";

import { SHOWN_ONCE } from "@/access/queries";
import { unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { useServices } from "@/app/context";
import { draftOf, settingsOf } from "@/scans/ScannerForm";
import { pollWhilePending, reloadAfterScans } from "@/sources/queries";

export type Run = components["schemas"]["Run"];

/** Run states that will not change again. */
export const FINISHED: ReadonlySet<string> = new Set([
  "complete",
  "complete_with_warnings",
  "partial",
  "failed",
  "cancelled",
]);

/** An unknown run answers 404. */
export function useRun(id: string) {
  const { api } = useServices();
  return useQuery({
    queryKey: ["runs", "one", id],
    queryFn: async () => unwrap(await api.GET("/runs/{id}", { params: { path: { id } } })),
  });
}

/** Asks one scanner to scan some of its sources, or all of them when none are named. */
export function useRequestScannerScans(scannerId: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (sources: string[] | undefined) =>
      unwrap(
        await api.POST("/scanners/{id}/scans", {
          params: { path: { id: scannerId } },
          body: {
            override_deletion_threshold: false,
            ...(sources === undefined ? {} : { sources }),
          },
        }),
      ),
    onSuccess: () => client.invalidateQueries({ queryKey: ["scanners"] }),
  });
}

type NewScanner = components["schemas"]["NewScanner"];
type Scanner = components["schemas"]["Scanner"];
export type ScannerSettings = components["schemas"]["ScannerSettings"];

/** Returns the scanner even if retired. An unknown one answers 404. */
export function useScanner(id: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useQuery({
    queryKey: ["scanners", "one", id],
    queryFn: async () => {
      const scanner = unwrap(await api.GET("/scanners/{id}", { params: { path: { id } } }));
      const before = client.getQueryData<Scanner>(["scanners", "one", id]);
      reloadAfterScans(client, before === undefined ? [] : [before], [scanner]);
      return scanner;
    },
    refetchInterval: (query) =>
      pollWhilePending(query.state.data === undefined ? [] : [query.state.data]),
  });
}

/** The response contains the scanner's first token. */
export function useAddScanner() {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    ...SHOWN_ONCE,
    mutationFn: async (body: NewScanner) => unwrap(await api.POST("/scanners", { body })),
    onSuccess: () => {
      void refreshScanners(client);
    },
  });
}

const ADD_SOURCE = ["add-source"];

/** Whether a source is being added to a scanner's list. */
export const useAddingSource = () => useIsMutating({ mutationKey: ADD_SOURCE }) > 0;

/**
 * Adds one source to a scanner's list. The API replaces the whole list, so the other sources are
 * read just before, not taken from a page that may be old. `after` is the scanner's newest run of
 * the source at that moment, or "none". The scanner may have had the source before, and that run
 * is not the result of adding it again.
 */
export function useAddSourceToScanner(id: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationKey: ADD_SOURCE,
    mutationFn: async (source: string) => {
      const query = { source_id: source, scanner_id: id, limit: 1 };
      const runs = unwrap(await api.GET("/runs", { params: { query } }));
      const now = unwrap(await api.GET("/scanners/{id}", { params: { path: { id } } }));
      const draft = draftOf(now);
      const body = settingsOf({ ...draft, sources: [...new Set([...draft.sources, source])] });
      if (body === undefined) throw new Error("Choose this scanner's environment first.");
      unwrap(await api.PUT("/scanners/{id}", { params: { path: { id } }, body }));
      return { after: runs.runs[0]?.id ?? "none" };
    },
    // Not awaited: the reload lists the source, which removes the button before its own
    // callback could run.
    onSuccess: () => {
      void refreshScanners(client);
    },
  });
}

/**
 * The response contains the new token. The earlier tokens expire within a day, or at once if one
 * has leaked.
 */
export function useReplaceScannerToken(id: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    ...SHOWN_ONCE,
    mutationFn: async ({ days, leaked }: { days: number; leaked: boolean }) =>
      unwrap(
        await api.POST("/scanners/{id}/token", {
          params: { path: { id } },
          body: { expires_in_days: days, revoke_earlier_tokens: leaked },
        }),
      ),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["scanners"] });
      void client.invalidateQueries({ queryKey: ["tokens"] });
      // The health counts the tokens that expire soon.
      void client.invalidateQueries({ queryKey: ["health"] });
    },
  });
}

export function useUpdateScanner(id: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (body: ScannerSettings) =>
      unwrap(await api.PUT("/scanners/{id}", { params: { path: { id } }, body })),
    onSuccess: async (saved) => {
      // A read already in progress could return the old settings.
      await client.cancelQueries({ queryKey: ["scanners", "one", id], exact: true });
      client.setQueryData(["scanners", "one", id], saved);
      void refreshScanners(client);
    },
  });
}

/**
 * Reloads what a change to a scanner can affect: the scanners, the health, the tokens (adding or
 * retiring a scanner creates or revokes one) and the sources, whose next scheduled scan depends
 * on which active scanner may scan them.
 */
function refreshScanners(client: QueryClient) {
  return Promise.all([
    client.invalidateQueries({ queryKey: ["scanners"] }),
    client.invalidateQueries({ queryKey: ["health"] }),
    client.invalidateQueries({ queryKey: ["sources"] }),
    client.invalidateQueries({ queryKey: ["tokens"] }),
  ]);
}

/** Retiring revokes the scanner's tokens and cancels its waiting scan requests. */
export function useRetireScanner(id: string) {
  const { api } = useServices();
  const client = useQueryClient();
  return useMutation({
    mutationFn: async () =>
      unwrap(await api.DELETE("/scanners/{id}", { params: { path: { id } } })),
    // Show the scanner as retired, without its actions, as soon as Retire ends, even if the reload
    // fails. The reload then brings the time Ilune recorded.
    onSuccess: () => {
      client.setQueryData<Scanner>(["scanners", "one", id], (scanner) =>
        scanner === undefined ? scanner : { ...scanner, retired_at: new Date().toISOString() },
      );
      void refreshScanners(client);
    },
  });
}
