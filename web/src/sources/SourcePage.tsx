import { type ReactNode, useState } from "react";
import { Link, useParams } from "react-router";

import { useCan } from "@/access/access";
import { isMissing } from "@/api/client";
import { plural } from "@/identities/format";
import { useSheets } from "@/identities/queries";
import { integrationLabel } from "@/identities/vocabulary";
import { useDocumentTitle } from "@/screens/Screen";
import { SourceMark } from "@/shell/SourceMark";
import { finishedAt } from "@/sources/coverage";
import { RunsBlock } from "@/sources/RunsBlock";
import { ScanRequests, openRequestIds } from "@/sources/ScanRequests";
import { ScheduleBlock } from "@/sources/ScheduleBlock";
import { type Asking, ConfirmPanel, DisabledNote, HeadActions } from "@/sources/SourceActions";
import { AreasBlock, HealthBlock } from "@/sources/SourceHealth";
import {
  EndDateCell,
  LatestScanCell,
  type Listing,
  type Load,
  Loaded,
  ScannersCell,
  listingsBySource,
  RefreshProblem,
  isStale,
  loadOf,
  staleNames,
} from "@/sources/parts";
import { type Source, useIdentityCount, useScanners, useSource } from "@/sources/queries";
import { AVAILABLE_SOURCES } from "@/sources/vocabulary";

function NotFound() {
  useDocumentTitle("Source not found");
  return (
    <div className="page">
      <h1>Source not found</h1>
      <p className="lede">
        Ilune has no source at this address. Deleting a source also removes its inventory and
        history from every page. <Link to="/sources">Go to Source configurations</Link>
      </p>
    </div>
  );
}

/** The number of identities in the source, linked to them. A failed count reads as unknown. */
function IdentityCount({ source, count }: { source: Source; count: Count }) {
  if (count === undefined) return null;
  if (count === "failed") return <span className="muted"> · identity count unknown</span>;
  return (
    <>
      {" · "}
      <Link to={`/identities?source_id=${source.id}`}>
        {plural(count, "identity", "identities")}
      </Link>
    </>
  );
}

/** Undefined while it loads, "failed" if it could not be loaded. */
type Count = number | "failed" | undefined;

/** The heading shows `count`, the delete panel shows `identities`, and `stale` marks old data. */
function useCount(id: string) {
  const query = useIdentityCount(id);
  const count: Count = query.data ?? (query.isError ? "failed" : undefined);
  return { count, identities: query.data, stale: isStale(query) };
}

function Heading(props: { source: Source; integration: string; identities: Count }) {
  const { source } = props;
  useDocumentTitle(source.name);
  return (
    <div>
      <h1>
        <span className="src">
          <SourceMark integration={source.integration} size={24} />
          {source.name}
        </span>
        {source.enabled ? null : <span className="chip">Disabled</span>}
      </h1>
      <p className="lede">
        {props.integration}
        {source.environment === undefined ? null : ` · ${source.environment}`}
        <IdentityCount source={source} count={props.identities} />
      </p>
    </div>
  );
}

function Facts(props: {
  source: Source;
  listings: Listing[];
  scannersLoad: Load;
  latest: ReactNode;
  editable: boolean;
}) {
  return (
    <div className="source-facts">
      <div>
        <p className="sub-h caps">Configured in scanners</p>
        <Loaded load={props.scannersLoad}>
          <ScannersCell listings={props.listings} />
        </Loaded>
      </div>
      <div>
        <p className="sub-h caps">Latest scan</p>
        {props.latest}
      </div>
      <div>
        <p className="sub-h caps">End date</p>
        <EndDateCell source={props.source} editable={props.editable} />
      </div>
    </div>
  );
}

/** If the scanners did not load, who scans the source and its requests are unknown. */
function ScannersProblem({ load }: { load: Load }) {
  if (load !== "failed") return null;
  return (
    <p className="problem" role="alert">
      Ilune could not load the scanners, so which scanners scan this source and its requested scans
      are unknown. Try again in a moment.
    </p>
  );
}

/** A source that GET /health does not list is unknown, not unscanned. */
function useSourceHealth(id: string) {
  const { health, integrations } = useSheets();
  const entry = health.data?.sources.find((source) => source.id === id);
  const load = loadOf(health);
  return {
    health: entry,
    load: load === "ready" && entry === undefined ? ("failed" as const) : load,
    integrations: integrations.data,
    integrationsLoad: loadOf(integrations),
    // Only a finished scan has read the source. A failed one leaves a failed request open.
    scannedAt: finishedAt(entry),
    stale: [
      ["the latest scans", isStale(health)],
      ["the integrations", isStale(integrations)],
    ] as [string, boolean][],
  };
}

/**
 * Whether a scanner reads the source. Undefined if unknown, or if the page offers none to connect:
 * for a role that adds none, and for a source that the connect page cannot write a file for.
 */
function isScanned(mayAdd: boolean, scanners: unknown, listings: Listing[]): boolean | undefined {
  return mayAdd && scanners !== undefined ? listings.length > 0 : undefined;
}

function SourceView({ source, sourceStale }: { source: Source; sourceStale: boolean }) {
  const can = useCan();
  const [asking, setAsking] = useState<Asking>(undefined);
  const scanners = useScanners();
  const { count, identities, stale: countStale } = useCount(source.id);
  const sheet = useSourceHealth(source.id);
  const { health, load, integrations, integrationsLoad, scannedAt } = sheet;
  const stale = staleNames([
    ["the source", sourceStale],
    ["the scanners", isStale(scanners)],
    ...sheet.stale,
    ["the identity count", countStale],
  ]);
  const integration = integrations?.find((entry) => entry.id === source.integration);
  const scannerList = scanners.data ?? [];
  const listings = listingsBySource(scannerList).get(source.id) ?? [];
  return (
    <div className="page source-page">
      <div className="crumbs">
        <Link to="/sources">Source configurations</Link> / {source.name}
      </div>
      <RefreshProblem stale={stale} />
      {source.enabled ? null : <DisabledNote source={source} canEnable={can("updateSource")} />}
      <div className="page-head">
        <Heading
          source={source}
          integration={integration?.display_name ?? integrationLabel(source.integration)}
          identities={count}
        />
        <HeadActions
          source={source}
          canDisable={can("updateSource")}
          canDelete={can("deleteSource")}
          onAsk={setAsking}
          scanned={isScanned(
            can("addScanner") && AVAILABLE_SOURCES.has(source.integration),
            scanners.data,
            listings,
          )}
        />
      </div>
      <ConfirmPanel
        key={asking}
        asking={asking}
        source={source}
        identities={identities}
        onClose={() => setAsking(undefined)}
      />
      <Facts
        source={source}
        listings={listings}
        scannersLoad={loadOf(scanners)}
        latest={
          <Loaded load={load}>
            <LatestScanCell health={health} />
          </Loaded>
        }
        editable={can("updateSource")}
      />
      <ScannersProblem load={loadOf(scanners)} />
      <ScanRequests
        source={source}
        scanners={scannerList}
        scannedAt={scannedAt}
        can={{ cancel: can("cancelScanRequest"), request: can("requestScan") }}
      />
      <HealthBlock
        source={source}
        health={health}
        load={load}
        integration={integration}
        integrationLoad={integrationsLoad}
        canScan={can("requestScan")}
        openRequests={openRequestIds(scannerList, source.id)}
      />
      <ScheduleBlock
        source={source}
        scanners={listings.map((listing) => listing.scanner.name)}
        editable={can("setSchedule")}
      />
      <AreasBlock
        source={source}
        health={health}
        load={load}
        integration={integration}
        integrationLoad={integrationsLoad}
      />
      <RunsBlock sourceId={source.id} />
    </div>
  );
}

export function SourcePage() {
  const id = useParams()["id"] ?? "";
  const source = useSource(id);
  // Check this before the data, because a source deleted since it loaded answers 404 but keeps its
  // old data.
  if (source.isError && isMissing(source.error)) return <NotFound />;
  if (source.data !== undefined) {
    return <SourceView key={source.data.id} source={source.data} sourceStale={isStale(source)} />;
  }
  if (source.isError) {
    return (
      <div className="page">
        <p className="problem" role="alert">
          Ilune could not load this source: {source.error.message} Try again in a moment.
        </p>
      </div>
    );
  }
  return <div className="page">Loading…</div>;
}
