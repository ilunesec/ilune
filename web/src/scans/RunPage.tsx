import type { ReactNode } from "react";
import { Link, useParams } from "react-router";

import { useCan } from "@/access/access";
import { isMissing } from "@/api/client";
import {
  AreasTable,
  OriginBlock,
  StatisticsBlock,
  TRIGGERS,
  Uploader,
  WarningsBlock,
} from "@/scans/RunParts";
import { FINISHED, type Run, useRun } from "@/scans/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { SourceMark } from "@/shell/SourceMark";
import { Changes, changed, duration, recordCount, stopped } from "@/sources/RunsBlock";
import { RefreshProblem, StateLabel, formatDateTime, isStale } from "@/sources/parts";
import { type Source, useSource } from "@/sources/queries";
import { RUN_STATES } from "@/sources/vocabulary";

function NotFound() {
  useDocumentTitle("Run not found");
  return (
    <div className="page">
      <h1>Run not found</h1>
      <p className="lede">
        Ilune has no run at this address. Deleting a source also removes its runs.{" "}
        <Link to="/sources">Go to Source configurations</Link>
      </p>
    </div>
  );
}

/** What a failed or cancelled run applied before it stopped, as far as Ilune knows. */
function stoppedSummary(run: Run): string {
  const stats = run.statistics;
  const verb = run.state === "cancelled" ? "was cancelled" : "failed";
  if (stats === undefined) {
    return `The run ${verb}, and Ilune does not know what it applied before it stopped.`;
  }
  return changed(stats) === 0
    ? `The run ${verb} before it counted any change.`
    : `The run ${verb}. It applied only what it had settled before it stopped, as counted below.`;
}

/** One sentence on what the run did to the inventory. For a stopped run, what it applied. */
function summary(run: Run): string {
  if (!FINISHED.has(run.state)) {
    return "This run has not finished. Refresh to see what it read and changed once it has.";
  }
  if (stopped(run)) return stoppedSummary(run);
  // An optional area can be skipped or partly read even when the run counts as complete.
  if (run.state === "partial" || run.coverage.some((area) => area.status !== "complete")) {
    return (
      "Some areas were not read completely. Nothing in an area that was not read is marked " +
      "gone."
    );
  }
  if (heldAreas(run).length > 0) {
    return "Every area was read completely, but the deletion threshold held some of them.";
  }
  if (run.coverage.length === 0) {
    return run.statistics === undefined
      ? "Ilune does not know which areas this run read."
      : "This run reported no areas, so it marked nothing gone.";
  }
  return "Every area was read completely, so records missing from this run are marked gone.";
}

function heldAreas(run: Run) {
  return run.coverage.filter((area) => area.reconciliation === "held_by_deletion_threshold");
}

/** The areas where the deletion threshold kept records from being marked gone. */
function HeldNote(props: { run: Run; source: Source | undefined; canScan: boolean }) {
  const { source } = props;
  const held = heldAreas(props.run);
  if (held.length === 0) return null;
  const what =
    `The deletion threshold held ${held.length === 1 ? "1 area" : `${held.length} areas`}: ` +
    "too many records would have been marked gone at once, so none were.";
  // Only people who can request a scan get an alert that tells them to. Others see a status.
  if (!props.canScan) return <p className="muted">{what}</p>;
  return (
    <p className="note warn">
      {what} If they really are gone, request a scan past the threshold from{" "}
      {source === undefined ? (
        "the source's page"
      ) : (
        <Link to={`/sources/${source.id}`}>{source.name}</Link>
      )}
      .
    </p>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <p className="sub-h caps">{label}</p>
      {children}
    </div>
  );
}

function recordTotal(run: Run): ReactNode {
  if (run.statistics === undefined) return <span className="muted">Unknown</span>;
  return recordCount(run);
}

function Facts({ run }: { run: Run }) {
  const took = duration(run);
  return (
    <div className="run-facts">
      <Fact label="Received">{formatDateTime(run.created_at)}</Fact>
      <Fact label="Why it ran">{TRIGGERS[run.trigger]}</Fact>
      <Fact label="Uploaded by">
        <Uploader run={run} />
      </Fact>
      <Fact label="Duration">{took ?? <span className="muted">Unknown</span>}</Fact>
      <Fact label="Records received">{recordTotal(run)}</Fact>
      <Fact label="Changes">
        <Changes run={run} />
      </Fact>
    </div>
  );
}

function Heading({ run, source }: { run: Run; source: Source | undefined }) {
  const state = RUN_STATES[run.state] ?? { text: run.state, tone: "run" as const };
  const name = source?.name;
  useDocumentTitle(name === undefined ? `Run ${run.sequence}` : `Run ${run.sequence} of ${name}`);
  return (
    <div className="page-head">
      <div>
        <h1>Run #{run.sequence}</h1>
        <p className="lede">
          {source === undefined ? (
            <span className="muted">Source unknown</span>
          ) : (
            <span className="src">
              <SourceMark integration={source.integration} className="mark" />
              <Link to={`/sources/${source.id}`}>{source.name}</Link>
            </span>
          )}
          <StateLabel tone={state.tone}>{state.text}</StateLabel>
        </p>
      </div>
    </div>
  );
}

function Crumbs({ run, source }: { run: Run; source: Source | undefined }) {
  return (
    <div className="crumbs">
      <Link to="/sources">Source configurations</Link>
      {" / "}
      {source === undefined ? "Source" : <Link to={`/sources/${source.id}`}>{source.name}</Link>}
      {` / Run #${run.sequence}`}
    </div>
  );
}

function SourceProblem({ error, retry }: { error: Error; retry: () => void }) {
  return (
    <p className="problem" role="alert">
      Ilune could not load this run&apos;s source: {error.message} Its name is unknown.{" "}
      <button type="button" className="linkbtn" onClick={retry}>
        Try again
      </button>
    </p>
  );
}

function RunSections({ run, integration }: { run: Run; integration: string }) {
  return (
    <>
      <section className="block">
        <h2>Areas</h2>
        <AreasTable run={run} integration={integration} />
      </section>
      {run.statistics === undefined ? null : (
        <section className="block">
          <StatisticsBlock stats={run.statistics} />
        </section>
      )}
      <section className="block">
        <h2>Warnings</h2>
        <WarningsBlock run={run} integration={integration} />
      </section>
      <section className="block">
        <h2>Where it came from</h2>
        <OriginBlock origin={run.origin} />
      </section>
    </>
  );
}

/**
 * The page never refreshes itself, so it offers Refresh for a run still going or for data that a
 * refresh could not update.
 */
function RefreshButton({ refresh }: { refresh: () => void }) {
  return (
    <>
      {" "}
      <button type="button" className="linkbtn" onClick={refresh}>
        Refresh
      </button>
    </>
  );
}

function Summary(props: { run: Run; offerRefresh: boolean; refresh: () => void }) {
  const offer = props.offerRefresh || !FINISHED.has(props.run.state);
  return (
    <p className="run-summary">
      {summary(props.run)}
      {offer ? <RefreshButton refresh={props.refresh} /> : null}
    </p>
  );
}

function RunView(props: { run: Run; runStale: boolean; refresh: () => void }) {
  const { run, runStale } = props;
  const can = useCan();
  const source = useSource(run.source_id);
  const refresh = () => {
    props.refresh();
    void source.refetch();
  };
  const known = source.data;
  const stale = [...(runStale ? ["the run"] : []), ...(isStale(source) ? ["the source"] : [])];
  return (
    <div className="page run-page">
      <Crumbs run={run} source={known} />
      <RefreshProblem stale={stale} />
      {known === undefined && source.isError ? (
        <SourceProblem error={source.error} retry={() => void source.refetch()} />
      ) : null}
      <Heading run={run} source={known} />
      <Summary run={run} offerRefresh={stale.length > 0} refresh={refresh} />
      <HeldNote run={run} source={known} canScan={can("requestScan")} />
      <Facts run={run} />
      <RunSections run={run} integration={known?.integration ?? ""} />
    </div>
  );
}

/** One run of one source: what it read, area by area, what it changed, and where it came from. */
export function RunPage() {
  const id = useParams()["id"] ?? "";
  const run = useRun(id);
  if (run.isError && isMissing(run.error)) return <NotFound />;
  if (run.data !== undefined)
    return <RunView run={run.data} runStale={isStale(run)} refresh={() => void run.refetch()} />;
  if (run.isError) {
    return (
      <div className="page">
        <p className="problem" role="alert">
          Ilune could not load this run: {run.error.message}{" "}
          <button type="button" className="linkbtn" onClick={() => void run.refetch()}>
            Try again
          </button>
        </p>
      </div>
    );
  }
  return <div className="page">Loading…</div>;
}
