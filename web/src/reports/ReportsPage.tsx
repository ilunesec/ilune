import {
  type QueryClient,
  type UseQueryResult,
  useIsFetching,
  useQueryClient,
} from "@tanstack/react-query";
import { useState } from "react";
import { useSearchParams } from "react-router";

import { ApiError } from "@/api/client";
import { CoverageNote, integrationsOf } from "@/reports/CoverageNote";
import type { Integrations } from "@/reports/cells";
import {
  type ReportParams,
  useDownloadReport,
  useReportTables,
  useReports,
} from "@/reports/queries";
import { type Pickers, ReportView } from "@/reports/ReportView";
import {
  type ExpiryWindow,
  type Period,
  type Report,
  type ReportName,
  type RowSource,
  type Section,
  rowCount,
  sectionsOf,
  sinceOf,
  sourcesOf,
} from "@/reports/sections";
import { useDocumentTitle } from "@/screens/Screen";
import { SourceMark } from "@/shell/SourceMark";

/** What each report contains. A report from a newer control plane shows only its title. */
const DESCRIPTIONS: Partial<Record<ReportName, string>> = {
  credential_expiry:
    "Credentials and secret-store entries that have expired, expire within 30, 60 or 90 days, " +
    "or never expire; and resource keys not rotated in 90 days.",
  stale_and_orphaned:
    "Identities not used in 90 days, with no owner, whose owner was removed, or whose owner's " +
    "account is disabled; and, separately, those whose last use is unknown.",
  privileged: "Every identity holding a privileged permission or role, one row per grant.",
  changes_and_coverage:
    "What appeared, changed, became absent or reappeared in a period you choose, and the areas " +
    "each source's latest scan did not read completely.",
};

type Listed = { name: ReportName; title: string };
type Loaded = UseQueryResult<Report>;

/** The view's choices are kept for the whole page, so the list's counts match the view. */
function usePickers(): Pickers & { paramsOf: (name: ReportName) => ReportParams } {
  const [window, setWindow] = useState<ExpiryWindow>(30);
  const [period, setPeriodState] = useState<{ period: Period; since: string }>(() => ({
    period: "7",
    since: sinceOf("7", new Date()),
  }));
  return {
    window,
    setWindow,
    period: period.period,
    // The start is fixed when chosen, so the view and its CSV cover the same period.
    setPeriod: (next) => setPeriodState({ period: next, since: sinceOf(next, new Date()) }),
    paramsOf: (name) => {
      if (name === "changes_and_coverage") return { since: period.since };
      if (name === "credential_expiry") return { window_days: window };
      return {};
    },
  };
}

function sectionsFor(query: Loaded): Section[] | undefined {
  if (query.data === undefined) return undefined;
  return sectionsOf(query.data);
}

function SourceMarks(props: { sources: RowSource[]; integrations: Integrations }) {
  if (props.sources.length === 0) return <span className="muted">None</span>;
  const names = props.sources.map((source) => source.name).join(", ");
  return (
    <span className="report-marks" title={names}>
      {props.sources.map((source) => (
        <SourceMark
          key={source.id ?? source.name}
          integration={props.integrations.get(source.id ?? "") ?? ""}
          className="mark"
        />
      ))}
      <span className="visually-hidden">{names}</span>
    </span>
  );
}

/** A report kept after a failed refresh is not current. */
function currentOf(
  query: Loaded,
  sections: Section[] | undefined,
): { report: Report; sections: Section[] } | undefined {
  if (query.isError) return undefined;
  if (query.data === undefined || sections === undefined) return undefined;
  return { report: query.data, sections };
}

function ReportRow(props: {
  listed: Listed;
  query: Loaded;
  sections: Section[] | undefined;
  integrations: Integrations;
  onView: () => void;
  onDownload: () => void;
  downloading: boolean;
  /** Only one download runs at a time, so the outcome shown belongs to it. */
  busy: boolean;
}) {
  const { listed, query } = props;
  const current = currentOf(query, props.sections);
  const unknown = <span className="muted">{query.isError ? "Unknown" : "Loading…"}</span>;
  return (
    <tr>
      <td>
        <strong>{listed.title}</strong>
        <div className="muted">{DESCRIPTIONS[listed.name]}</div>
      </td>
      <td className="r">
        {current === undefined ? (
          unknown
        ) : (
          <b>{rowCount(current.sections).toLocaleString("en-GB")}</b>
        )}
      </td>
      <td>
        {current === undefined ? (
          unknown
        ) : (
          <SourceMarks
            sources={sourcesOf(current.report, current.sections)}
            integrations={props.integrations}
          />
        )}
      </td>
      <td className="r report-actions">
        <button
          className="linkbtn"
          type="button"
          onClick={props.onView}
          aria-label={`View ${listed.title}`}
        >
          View
        </button>
        {" · "}
        <button
          className="linkbtn"
          type="button"
          onClick={props.onDownload}
          disabled={props.busy}
          aria-label={`${props.downloading ? "Downloading" : "Download"} CSV of ${listed.title}`}
        >
          {props.downloading ? "Downloading…" : "Download CSV"}
        </button>
      </td>
    </tr>
  );
}

/** Says why the list could not load: the role may not read reports, or something else failed. */
function ListProblem({ error }: { error: Error }) {
  const message =
    error instanceof ApiError && error.status === 403
      ? "Your role may not read reports. An Administrator can change it on the Users tab of " +
        "User management."
      : `Ilune could not load the reports: ${error.message} Try again in a moment.`;
  return (
    <p className="problem" role="alert">
      {message}
    </p>
  );
}

function DownloadStatus({ download }: { download: ReturnType<typeof useDownloadReport> }) {
  return (
    <div aria-live="polite">
      {download.isError ? (
        <p className="problem" role="alert">
          Ilune could not download the CSV: {download.error.message} Try again in a moment.
        </p>
      ) : download.isSuccess ? (
        <p className="muted fineprint">Downloaded {download.data}.</p>
      ) : null}
    </div>
  );
}

/**
 * The newest read of a report with other parameters. It shows while a new period or window
 * loads, so the view and the focus on its picker stay in place.
 */
function earlierRead(client: QueryClient, name: ReportName): Read | undefined {
  let newest: Read | undefined;
  for (const query of client.getQueryCache().findAll({ queryKey: ["reports", name] })) {
    const report = query.state.data as Report | undefined;
    const at = query.state.dataUpdatedAt;
    if (report !== undefined && (newest === undefined || at > newest.at)) newest = { report, at };
  }
  return newest;
}

type Read = { report: Report; at: number };

function ViewBlock(props: {
  query: Loaded;
  integrations: Integrations;
  pickers: Pickers;
  listed: Listed;
}) {
  const { query } = props;
  const title = props.listed.title;
  const client = useQueryClient();
  // If a new choice fails to load, keep showing the earlier read, so the picker stays and the
  // person can pick again.
  const read: Read | undefined =
    query.data === undefined
      ? earlierRead(client, props.listed.name)
      : { report: query.data, at: query.dataUpdatedAt };
  let content;
  if (read !== undefined) {
    const { report } = read;
    const sections = sectionsOf(report);
    content = (
      <>
        {query.isPending ? (
          <p className="muted fineprint">
            Loading the {props.listed.name === "credential_expiry" ? "window" : "period"} you
            picked. Until it arrives, the rows below are from the earlier one.
          </p>
        ) : null}
        {query.isError ? (
          <p className="problem" role="alert">
            Ilune could not refresh the {title} report: {query.error.message} The rows below are
            from an earlier read.
          </p>
        ) : null}
        <ReportView
          report={report}
          sections={sections}
          integrations={props.integrations}
          pickers={props.pickers}
          current={query.data !== undefined && !query.isError}
        />
      </>
    );
  } else if (query.isError) {
    content = (
      <p className="problem" role="alert">
        Ilune could not load the {title} report: {query.error.message} Try again in a moment.
      </p>
    );
  } else {
    content = <p className="nogap">Loading the {title} report…</p>;
  }
  return (
    <section id="report-view" className="block report-view" aria-label={title} tabIndex={-1}>
      {content}
    </section>
  );
}

function ReportList({ listed }: { listed: Listed[] }) {
  const [params, setParams] = useSearchParams();
  const pickers = usePickers();
  const queries = useReportTables(
    listed.map((entry) => entry.name),
    pickers.paramsOf,
  );
  const download = useDownloadReport();
  const integrations: Integrations = integrationsOf(queries);
  const sections = queries.map((query) => sectionsFor(query));
  const view = params.get("view");
  const viewIndex = listed.findIndex((entry) => entry.name === view);
  const viewed = listed[viewIndex];
  const viewedQuery = queries[viewIndex];
  const show = (name: ReportName) => {
    setParams({ view: name });
    requestAnimationFrame(() => document.getElementById("report-view")?.focus());
  };
  return (
    <>
      <CoverageNote queries={queries} />
      <section className="block report-list">
        <div className="dt-wrap">
          <table className="dt">
            <thead>
              <tr>
                <th className="caps">Report</th>
                <th className="caps r">Rows</th>
                <th className="caps">Sources</th>
                <th>
                  <span className="visually-hidden">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {listed.map((entry, index) => (
                <ReportRow
                  key={entry.name}
                  listed={entry}
                  query={queries[index] as Loaded}
                  sections={sections[index]}
                  integrations={integrations}
                  onView={() => show(entry.name)}
                  onDownload={() =>
                    download.mutate({ name: entry.name, params: pickers.paramsOf(entry.name) })
                  }
                  downloading={download.isPending && download.variables?.name === entry.name}
                  busy={download.isPending}
                />
              ))}
            </tbody>
          </table>
        </div>
        <DownloadStatus download={download} />
      </section>
      {viewed === undefined || viewedQuery === undefined ? null : (
        <ViewBlock
          query={viewedQuery}
          integrations={integrations}
          pickers={pickers}
          listed={viewed}
        />
      )}
    </>
  );
}

/** Refreshes the reports and their coverage. The page never does this on a timer. */
function RefreshReports() {
  const client = useQueryClient();
  const fetching = useIsFetching({ queryKey: ["reports"] });
  return (
    <button
      type="button"
      className="btn"
      disabled={fetching > 0}
      onClick={() => void client.refetchQueries({ type: "active", queryKey: ["reports"] })}
    >
      Refresh
    </button>
  );
}

export function ReportsPage() {
  useDocumentTitle("Reports");
  const reports = useReports();
  return (
    <div className="page reports">
      <div className="page-head">
        <div>
          <h1>Reports</h1>
          <p className="lede">
            Each report reads the inventory as the latest scans left it. The CSV holds every row of
            a report. Ilune records each download in the audit log; if that record cannot be
            written, the download still goes ahead and the server logs the failure.
          </p>
        </div>
        <RefreshReports />
      </div>
      {reports.isError ? (
        <ListProblem error={reports.error} />
      ) : reports.isPending ? (
        <p className="nogap">Loading reports…</p>
      ) : reports.data.length === 0 ? (
        <p className="note">This control plane offers no reports.</p>
      ) : (
        <ReportList listed={reports.data} />
      )}
    </div>
  );
}
