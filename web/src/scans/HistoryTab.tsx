import { Link, useSearchParams } from "react-router";

import { useCan } from "@/access/access";
import { useSheets } from "@/identities/queries";
import { TRIGGERS, Uploader } from "@/scans/RunParts";
import { type LatestScans, ScannerRequests } from "@/scans/ScannerRequests";
import type { Run } from "@/scans/queries";
import { SourceMark } from "@/shell/SourceMark";
import { finishedAt } from "@/sources/coverage";
import { Changes, OlderRuns, duration, refreshFailed } from "@/sources/RunsBlock";
import {
  type Load,
  Loaded,
  RefreshButton,
  RefreshProblem,
  StateLabel,
  formatDateTime,
  isStale,
  loadOf,
  staleNames,
} from "@/sources/parts";
import { type Source, useScanners, useSourceRuns } from "@/sources/queries";
import { RUN_STATES } from "@/sources/vocabulary";

type Runs = ReturnType<typeof useSourceRuns>;

/** The sources, which name each run's source and fill the filter. */
type Sources = { list: Source[] | undefined; load: Load };

/** Links to the run's source. It says so if the list does not have the source or has not loaded. */
function SourceCell(props: { run: Run; sources: Sources }) {
  const { list } = props.sources;
  // Until the sources load, the run's source is unknown, never absent.
  if (list === undefined) return <Loaded load={props.sources.load}>{null}</Loaded>;
  const source = list.find((entry) => entry.id === props.run.source_id);
  if (source === undefined) return <span className="muted">A source Ilune no longer lists</span>;
  return (
    <span className="src">
      <SourceMark integration={source.integration} className="mark" />
      <Link to={`/sources/${source.id}`}>{source.name}</Link>
    </span>
  );
}

function RunRow({ run, sources }: { run: Run; sources: Sources }) {
  const state = RUN_STATES[run.state] ?? { text: run.state, tone: "run" as const };
  return (
    <tr>
      <td>
        <Link to={`/runs/${run.id}`}>
          <strong>#{run.sequence}</strong>
        </Link>
        <div className="muted">{formatDateTime(run.created_at)}</div>
      </td>
      <td>
        <SourceCell run={run} sources={sources} />
      </td>
      <td>
        <StateLabel tone={state.tone}>{state.text}</StateLabel>
      </td>
      <td>{duration(run) ?? <span className="muted">–</span>}</td>
      <td>{TRIGGERS[run.trigger]}</td>
      <td>
        <Uploader run={run} />
      </td>
      <td>
        <Changes run={run} />
      </td>
    </tr>
  );
}

function RunsTable({ runs, sources }: { runs: Run[]; sources: Sources }) {
  return (
    <div className="dt-wrap">
      <table className="dt sources history">
        <thead>
          <tr>
            <th className="caps">Run</th>
            <th className="caps">Source</th>
            <th className="caps">Result</th>
            <th className="caps">Duration</th>
            <th className="caps">Why it ran</th>
            <th className="caps">Uploaded by</th>
            <th className="caps">Changes</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((run) => (
            <RunRow key={run.id} run={run} sources={sources} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** The picked source is part of the address (?source=). */
function SourceFilter(props: { sources: Sources; picked: string | undefined }) {
  const [, setParams] = useSearchParams();
  const pick = (id: string) =>
    setParams((before) => {
      const next = new URLSearchParams(before);
      if (id === "") next.delete("source");
      else next.set("source", id);
      return next;
    });
  const known = props.sources.list ?? [];
  // A source in the address that the list does not have still shows as picked.
  const missing = props.picked !== undefined && !known.some((s) => s.id === props.picked);
  return (
    <label className="inline history-filter">
      Source
      <select value={props.picked ?? ""} onChange={(event) => pick(event.currentTarget.value)}>
        <option value="">All sources</option>
        {missing ? (
          <option value={props.picked}>
            {props.sources.list === undefined
              ? "The chosen source"
              : "A source Ilune does not list"}
          </option>
        ) : null}
        {known
          .toSorted((a, b) => a.name.localeCompare(b.name))
          .map((source) => (
            <option key={source.id} value={source.id}>
              {source.name}
            </option>
          ))}
      </select>
    </label>
  );
}

/**
 * Why the list is empty. A source Ilune does not list may be deleted, and Ilune hides the runs of
 * a deleted source. So for such a source it only says that it lists no runs.
 */
function emptyText(picked: string | undefined, sources: Sources): string {
  if (picked === undefined) return "No runs yet. A run appears when a scanner uploads a scan.";
  if (sources.list?.some((source) => source.id === picked) === true) {
    return "This source has no runs yet. A run appears when a scanner uploads a scan of it.";
  }
  return "Ilune lists no runs for this source.";
}

function RunsList(props: { runs: Runs; sources: Sources; picked: string | undefined }) {
  const { runs } = props;
  if (runs.data === undefined) {
    return runs.isError ? (
      <p className="problem" role="alert">
        Ilune could not load the runs: {runs.error.message} Try again in a moment.
      </p>
    ) : (
      <p className="muted">Loading runs…</p>
    );
  }
  const list = runs.data.pages.flatMap((page) => page.runs);
  if (list.length === 0) {
    return <p className="muted">{emptyText(props.picked, props.sources)}</p>;
  }
  return (
    <>
      <RunsTable runs={list} sources={props.sources} />
      <OlderRuns runs={runs} />
    </>
  );
}

type Answered = { data: unknown; isError: boolean };

/** Names the data that History shows from an earlier load because its latest refresh failed. */
function staleParts(runs: Runs, parts: [string, Answered][]): string[] {
  const runsStale = refreshFailed(runs) && runs.data !== undefined;
  return staleNames([
    ["the runs", runsStale],
    ...parts.map(([name, query]): [string, boolean] => [name, isStale(query)]),
  ]);
}

function useHistory(picked: string | undefined) {
  const runs = useSourceRuns(picked);
  const scanners = useScanners();
  const { sources, health } = useSheets();
  const of = new Map((health.data?.sources ?? []).map((entry) => [entry.id, entry]));
  const scans: LatestScans = { load: loadOf(health), scannedAt: (id) => finishedAt(of.get(id)) };
  const stale = staleParts(runs, [
    ["the scanners", scanners],
    ["the sources", sources],
    ["the latest scans", health],
  ]);
  return {
    runs,
    scanners,
    sources: { list: sources.data, load: loadOf(sources) },
    scans,
    stale,
    queries: [runs, scanners, sources, health],
  };
}

/** A list that never loaded leaves what it would add unknown, not absent. */
function LoadProblems(props: { scanners: Load; sources: Load }) {
  return (
    <>
      {props.scanners === "failed" ? (
        <p className="problem" role="alert">
          Ilune could not load the scanners, so the scans waiting for them are unknown. Try again in
          a moment.
        </p>
      ) : null}
      {props.sources === "failed" ? (
        <p className="problem" role="alert">
          Ilune could not load the sources, so each run&apos;s source is unknown and the filter
          lists none. Try again in a moment.
        </p>
      ) : null}
    </>
  );
}

/**
 * The source ID in the address, in the form the API writes IDs. An empty or blank one means
 * every source.
 */
function pickedSource(params: URLSearchParams): string | undefined {
  return params.get("source")?.trim().toLowerCase() || undefined;
}

/** The scans waiting for a scanner, then every run, newest first. */
export function HistoryTab() {
  const can = useCan();
  const [params] = useSearchParams();
  const picked = pickedSource(params);
  const { runs, scanners, sources, scans, stale, queries } = useHistory(picked);
  return (
    <div className="history-tab">
      <div className="tab-tools">
        <SourceFilter sources={sources} picked={picked} />
        <RefreshButton queries={queries} />
      </div>
      <RefreshProblem stale={stale} />
      <LoadProblems scanners={loadOf(scanners)} sources={sources.load} />
      <ScannerRequests
        scanners={(scanners.data ?? []).filter((scanner) => scanner.retired_at === undefined)}
        sourceId={picked}
        scans={scans}
        can={{ cancel: can("cancelScanRequest"), request: can("requestScannerScans") }}
      />
      <section className="block runs">
        <h2>Runs</h2>
        <RunsList runs={runs} sources={sources} picked={picked} />
      </section>
    </div>
  );
}
