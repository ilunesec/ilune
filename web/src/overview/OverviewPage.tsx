import { Link } from "react-router";

import { useCan } from "@/access/access";
import { formatDate, plural } from "@/identities/format";
import { type SourceHealth, useSheets } from "@/identities/queries";
import { AgePanel, StoredSecretsPanel, TopOwnersPanel } from "@/overview/BreakdownPanels";
import { ChangesPanel } from "@/overview/ChangesPanel";
import { type DailyCounts, utcDay } from "@/overview/counts";
import { CoverageNote } from "@/overview/CoverageNote";
import { CredentialsPanel, TopFindingsPanel } from "@/overview/FindingPanels";
import { LateScannerNote, ScannerHealthPanel, SourceHealthPanel } from "@/overview/HealthPanels";
import {
  AttentionPanel,
  BySourcePanel,
  ByTypePanel,
  OwnershipPanel,
  UsePanel,
} from "@/overview/IdentityPanels";
import { problemText } from "@/overview/panels";
import {
  useBreakdown,
  useDailyCounts,
  useFindingCounts,
  useIdentityCounts,
  useIdentityFacets,
  useNeedingAttention,
  useWeekEvents,
} from "@/overview/queries";
import { StatStrip, weekOf } from "@/overview/StatStrip";
import { TrendPanel } from "@/overview/TrendPanel";
import { useDocumentTitle } from "@/screens/Screen";
import { RefreshButton, RefreshProblem, isStale, staleNames } from "@/sources/parts";
import type { Source } from "@/sources/queries";
import { useScanners } from "@/sources/queries";

const TITLE = "Overview";

/**
 * When the latest finished scan of any source ended. Undefined if none has finished or a scan is
 * running.
 */
function latestScan(sources: SourceHealth[] | undefined): string | undefined {
  // A scan in progress hides when that source's previous scan finished, which may be the latest.
  const running = (sources ?? []).some(
    (source) => source.latest_run !== undefined && source.latest_run.finished_at === undefined,
  );
  if (running) return undefined;
  const times = (sources ?? [])
    .map((source) => source.latest_run?.finished_at)
    .filter((at) => at !== undefined)
    .toSorted();
  return times[times.length - 1];
}

function Lede(props: { sources: Source[] | undefined; health: SourceHealth[] | undefined }) {
  const parts: string[] = [];
  if (props.sources !== undefined) parts.push(plural(props.sources.length, "source"));
  if (props.health !== undefined) {
    const latest = latestScan(props.health);
    if (latest !== undefined) parts.push(`latest scan ${formatDate(latest)}`);
    else if (props.health.every((source) => source.latest_run === undefined)) {
      parts.push("no scan yet");
    }
  }
  parts.push("changes compared with 7 days ago");
  return <p className="lede">{parts.join(" · ")}</p>;
}

/** With no source there is nothing to count, so offer to add one. */
function EmptyInstall() {
  const can = useCan();
  return (
    <div className="note empty-install">
      <p>
        <strong>No sources yet.</strong> Ilune counts what its scanners read from your sources, such
        as one Microsoft Entra tenant, so this page fills in after the first scan.
      </p>
      {can("createSource") ? (
        <Link className="btn primary" to="/sources/new">
          Set up a new source
        </Link>
      ) : (
        <p className="muted">An Operator or Administrator can add one.</p>
      )}
    </div>
  );
}

function namesOf(sources: Source[] | undefined): (ids: string[]) => string {
  const byId = new Map((sources ?? []).map((source) => [source.id, source.name]));
  return (ids) => ids.map((id) => byId.get(id) ?? "a deleted source").join(", ");
}

/** Shows what needs attention across every source and what changed this week. */
export function OverviewPage() {
  useDocumentTitle(TITLE);
  const { sources, integrations, health } = useSheets();
  return (
    <div className="page overview">
      <div className="page-head">
        <div>
          <h1>{TITLE}</h1>
          <Lede sources={sources.data} health={health.data?.sources} />
        </div>
      </div>
      {/* An empty list kept after a failed refresh may be out of date, so it is not trusted. */}
      {sources.data?.length === 0 && sources.error === null ? (
        <EmptyInstall />
      ) : (
        <Dashboard sources={sources} integrations={integrations} health={health} />
      )}
    </div>
  );
}

type Sheets = ReturnType<typeof useSheets>;

type Refreshable = Parameters<typeof RefreshButton>[0]["queries"][number] & {
  data: unknown;
  isError: boolean;
};

/** Names the parts that a failed refresh left showing old data. */
function staleOf(named: [string, Refreshable][]): string[] {
  const stale = staleNames(named.map(([name, query]): [string, boolean] => [name, isStale(query)]));
  // Past a few, a list says less than one phrase, and a screen reader reads all of it.
  return stale.length > 3 ? ["most of this page"] : stale;
}

function weekFrom(rows: DailyCounts[] | undefined, sources: Source[] | undefined, today: string) {
  if (rows === undefined || sources === undefined) return undefined;
  const ids = sources.map((source) => source.id);
  return weekOf(rows, ids, today);
}

function SourcesProblem({ sources }: { sources: Sheets["sources"] }) {
  if (sources.data !== undefined || sources.error === null) return null;
  return (
    <p className="problem" role="alert">
      {problemText(sources.error, "the sources, so the counts cannot be told apart by source")}
    </p>
  );
}

function Dashboard({ sources, integrations, health }: Sheets) {
  const can = useCan();

  const daily = useDailyCounts();
  const counts = useIdentityCounts();
  const findings = useFindingCounts();
  const facets = useIdentityFacets();
  const attention = useNeedingAttention();
  const events = useWeekEvents();
  const scanners = useScanners();
  const breakdown = useBreakdown();
  const named: [string, Refreshable][] = [
    ["the sources", sources],
    ["the integrations", integrations],
    ["each source's latest scan", health],
    ["the daily counts", daily],
    ["the identities by type", counts],
    ["the findings", findings],
    ["the owners and use", facets],
    ["the identities needing attention", attention],
    ["the changes", events],
    ["the scanners", scanners],
    ["the sign-in, age and owner counts", breakdown],
  ];
  const all = named.map(([, query]) => query);
  // The day the counts were read, so a Refresh after midnight UTC moves the week too. Before the
  // counts load it is 1970-01-01, and nothing reads it then.
  const today = utcDay(new Date(daily.dataUpdatedAt));
  const week = weekFrom(daily.data, sources.data, today);
  const names = namesOf(sources.data);
  // The coverage note names the sources never scanned only after the integrations have loaded too.
  // Until then the trend names them, so no source goes unnamed.
  const scans = integrations.data === undefined ? undefined : health.data;
  return (
    <>
      <div className="overview-tools">
        <RefreshButton queries={all} />
      </div>
      <RefreshProblem stale={staleOf(named)} />
      <SourcesProblem sources={sources} />
      {can("requestScannerScans") ? <LateScannerNote scanners={scanners.data} /> : null}
      <CoverageNote health={health} integrations={integrations} counts={counts} totals />
      <StatStrip
        daily={daily}
        week={week}
        loading={daily.isPending || sources.isPending}
        names={names}
      />
      <div className="dash">
        <TrendPanel daily={daily} sources={sources} health={scans} today={today} />
        <TopFindingsPanel findings={findings} />
        <CredentialsPanel findings={findings} />
        <StoredSecretsPanel breakdown={breakdown} />
        <AgePanel breakdown={breakdown} />
        <OwnershipPanel facets={facets} health={health.data} />
        <UsePanel facets={facets} />
        <SourceHealthPanel health={health} />
        <AttentionPanel page={attention} sources={sources.data} />
        <TopOwnersPanel breakdown={breakdown} />
        <ByTypePanel counts={counts} />
        <ChangesPanel events={events} />
        <ScannerHealthPanel scanners={scanners} />
        <BySourcePanel daily={daily} sources={sources} today={today} />
      </div>
    </>
  );
}
