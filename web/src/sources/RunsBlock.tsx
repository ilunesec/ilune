import { Link } from "react-router";

import type { components } from "@/api/schema";
import { RefreshProblem, StateLabel, formatDateTime } from "@/sources/parts";
import { useSourceRuns } from "@/sources/queries";
import { RUN_STATES } from "@/sources/vocabulary";

type Run = components["schemas"]["Run"];

const MINUTE_MS = 60_000;

export function duration(run: Run): string | undefined {
  if (run.started_at === undefined || run.finished_at === undefined) return undefined;
  const took = new Date(run.finished_at).getTime() - new Date(run.started_at).getTime();
  if (took < MINUTE_MS) return "Under a minute";
  return `${Math.round(took / MINUTE_MS).toLocaleString("en-GB")} min`;
}

export function recordCount(run: Run): string {
  const records = run.statistics?.records;
  if (records === undefined) return "–";
  const total = Object.values(records).reduce((sum, count) => sum + count, 0);
  return total.toLocaleString("en-GB");
}

export const n = (count: number) => count.toLocaleString("en-GB");

/** The number of records a run changed. A failed run may have changed some before it stopped. */
export function changed(stats: NonNullable<Run["statistics"]>): number {
  return stats.appeared + stats.changed + stats.absent + stats.reappeared;
}

export function stopped(run: Run): boolean {
  return run.state === "failed" || run.state === "cancelled";
}

/**
 * A run that stopped applied only what it had settled by then. Records in an area that has never
 * been read completely do not count as appeared. So zero means none counted, not none stored.
 */
export function Changes({ run }: { run: Run }) {
  const stats = run.statistics;
  if (stats === undefined) {
    // Statistics are absent until a run finishes, so a stopped run without them is unknown.
    return <span className="muted">{stopped(run) ? "Unknown" : "–"}</span>;
  }
  if (stopped(run) && changed(stats) === 0) {
    return <span className="muted">None counted before it stopped</span>;
  }
  if (changed(stats) === 0) {
    // A partial run reconciled only the areas it read completely.
    const where = run.state === "partial" ? " in the areas read" : "";
    return <span className="muted">No changes counted{where}</span>;
  }
  return (
    <>
      {n(stats.appeared)} new · {n(stats.changed)} changed · {n(stats.absent)} gone
      {stats.reappeared > 0 ? ` · ${n(stats.reappeared)} back` : null}
    </>
  );
}

function RunRow({ run }: { run: Run }) {
  const state = RUN_STATES[run.state] ?? { text: run.state, tone: "run" as const };
  const took = duration(run);
  return (
    <tr>
      <td>
        <Link to={`/runs/${run.id}`}>{formatDateTime(run.finished_at ?? run.created_at)}</Link>
        {took === undefined ? null : <div className="muted">{took}</div>}
      </td>
      <td>
        <StateLabel tone={state.tone}>{state.text}</StateLabel>
      </td>
      <td className="r">{recordCount(run)}</td>
      <td>
        <Changes run={run} />
      </td>
    </tr>
  );
}

/** Whether the runs shown are from an earlier load. A failed next page has its own message. */
export function refreshFailed(runs: { isError: boolean; isFetchNextPageError: boolean }): boolean {
  return runs.isError && !runs.isFetchNextPageError;
}

type Paged = ReturnType<typeof useSourceRuns>;

/**
 * The Show older button, with why older runs did not load. It waits while the runs reload, so
 * asking for a page cannot cancel the reload. If the runs shown are from an earlier load, it
 * reloads them instead, so an older page cannot clear the notice that says so.
 */
export function OlderRuns({ runs }: { runs: Paged }) {
  const stale = refreshFailed(runs);
  return (
    <>
      {runs.hasNextPage ? (
        <button
          type="button"
          className="btn older"
          disabled={runs.isFetching}
          onClick={() => void (stale ? runs.refetch() : runs.fetchNextPage())}
        >
          {stale ? "Load the runs again" : "Show older runs"}
        </button>
      ) : null}
      {runs.isFetchNextPageError ? (
        <p className="form-error" role="alert">
          Ilune could not load older runs: {runs.error?.message}
        </p>
      ) : null}
    </>
  );
}

export function RunsBlock({ sourceId }: { sourceId: string }) {
  const runs = useSourceRuns(sourceId);
  if (runs.data === undefined) {
    return (
      <section className="block runs">
        <h2>Runs</h2>
        {runs.isError ? (
          <p className="problem" role="alert">
            Ilune could not load the runs: {runs.error.message} Try again in a moment.
          </p>
        ) : (
          <p className="muted">Loading runs…</p>
        )}
      </section>
    );
  }
  const list = runs.data.pages.flatMap((page) => page.runs);
  return (
    <section className="block runs">
      <h2>Runs</h2>
      <RefreshProblem stale={refreshFailed(runs) ? ["the runs"] : []} />
      {list.length === 0 ? (
        <p className="muted">No runs yet. A run appears when a scanner uploads a scan of it.</p>
      ) : (
        <RunsTable runs={list} />
      )}
      <OlderRuns runs={runs} />
    </section>
  );
}

function RunsTable({ runs }: { runs: Run[] }) {
  return (
    <div className="dt-wrap">
      <table className="dt sources">
        <thead>
          <tr>
            <th className="caps">When</th>
            <th className="caps">Result</th>
            <th className="caps r">Records received</th>
            <th className="caps">Changes</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((run) => (
            <RunRow key={run.id} run={run} />
          ))}
        </tbody>
      </table>
    </div>
  );
}
