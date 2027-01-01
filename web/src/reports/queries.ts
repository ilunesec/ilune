import { useMutation, useQueries, useQuery } from "@tanstack/react-query";

import { unwrap } from "@/api/client";
import { useServices } from "@/app/context";
import { saveFile } from "@/app/saveFile";
import { type ExpiryWindow, type Report, type ReportName, SHOWN_ROWS } from "@/reports/sections";

/**
 * `since` is where the changes report's period starts. `window_days` is how far ahead the
 * credential expiry report looks. The other reports take no parameters.
 */
export type ReportParams = { since?: string; window_days?: ExpiryWindow };

/** The reports the control plane offers, with their titles. */
export function useReports() {
  const { api } = useServices();
  return useQuery({
    queryKey: ["reports"],
    queryFn: async () => unwrap(await api.GET("/reports")),
  });
}

/**
 * Each report as a table, built by the control plane from the current inventory. The list needs
 * all of them for its counts, and the view shows one from the same cache. Each one holds only the
 * rows shown, with the totals of all of them.
 */
export function useReportTables(names: ReportName[], paramsOf: (name: ReportName) => ReportParams) {
  const { api } = useServices();
  return useQueries({
    queries: names.map((name) => ({
      queryKey: ["reports", name, paramsOf(name)],
      queryFn: async (): Promise<Report> => {
        const query = { ...paramsOf(name), limit: SHOWN_ROWS };
        const { sections, row_sources, ...report } = unwrap(
          await api.GET("/reports/{name}", { params: { path: { name }, query } }),
        );
        // Without them, the rows shown could pass for every row.
        if (sections === undefined || row_sources === undefined) {
          throw new Error("The control plane did not say how many rows the report has.");
        }
        return { ...report, sections, row_sources };
      },
    })),
  });
}

/** A report's file name, dated so downloads on different days do not overwrite each other. */
export function fileName(name: ReportName, now: Date): string {
  return `ilune-${name.replaceAll("_", "-")}-${now.toISOString().slice(0, 10)}.csv`;
}

/**
 * Downloads a report's CSV and returns the file name. It uses the API client, because a link
 * cannot carry the bearer token.
 */
export function useDownloadReport() {
  const { api } = useServices();
  return useMutation({
    mutationFn: async ({ name, params }: { name: ReportName; params: ReportParams }) => {
      const result = await api.GET("/reports/{name}/download", {
        params: { path: { name }, query: params },
        parseAs: "blob",
      });
      const filename = fileName(name, new Date());
      saveFile(unwrap(result), filename);
      return filename;
    },
  });
}
