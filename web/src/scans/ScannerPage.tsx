import { useState } from "react";
import { Link, useParams } from "react-router";

import { useCan } from "@/access/access";
import { isMissing } from "@/api/client";
import { plural } from "@/identities/format";
import { useSheets } from "@/identities/queries";
import { integrationLabel } from "@/identities/vocabulary";
import { type Asking, ActionPanel, HeadActions } from "@/scans/ScannerActions";
import { ScannerRequests } from "@/scans/ScannerRequests";
import { ScannerSources, type Scans } from "@/scans/ScannerSources";
import { ContactCell, TokenCell } from "@/scans/ScannersTab";
import { useScanner } from "@/scans/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { SourceMark } from "@/shell/SourceMark";
import { finishedAt } from "@/sources/coverage";
import { RefreshButton, RefreshProblem, isStale, loadOf } from "@/sources/parts";
import type { Scanner, Source } from "@/sources/queries";

function NotFound() {
  useDocumentTitle("Scanner not found");
  return (
    <div className="page">
      <h1>Scanner not found</h1>
      <p className="lede">
        Ilune has no scanner at this address. <Link to="/scans">Go to Scanners</Link>
      </p>
    </div>
  );
}

function Heading({ scanner }: { scanner: Scanner }) {
  useDocumentTitle(scanner.name);
  return (
    <div>
      <h1>
        {scanner.name}
        {scanner.retired_at === undefined ? null : <span className="chip">Retired</span>}
      </h1>
      <p className="lede">
        {scanner.environment ?? "No environment"}
        {scanner.reported_host === undefined ? null : (
          <>
            {" · "}
            <code>{scanner.reported_host}</code>
          </>
        )}
        {" · "}
        {scanner.reported_version === undefined
          ? "version not reported yet"
          : `version ${scanner.reported_version}`}
      </p>
    </div>
  );
}

function Facts({ scanner }: { scanner: Scanner }) {
  return (
    <div className="source-facts">
      <div>
        <p className="sub-h caps">Last contact</p>
        <ContactCell scanner={scanner} />
      </div>
      <div>
        <p className="sub-h caps">Token</p>
        <TokenCell scanner={scanner} />
      </div>
      <div>
        <p className="sub-h caps">Sources</p>
        {plural(scanner.sources.length, "source")} it may scan
      </div>
    </div>
  );
}

type Reported = Scanner["not_allowed"][number];

/** "Allow it" opens Edit for a source Ilune holds. Any other source has to be added first. */
function AllowAction(props: {
  reported: Reported;
  sources: Source[] | undefined;
  onAllow: (id: string) => void;
}) {
  const { reported } = props;
  // Until the sources load, Ilune cannot say whether it holds this one, so neither action shows.
  if (props.sources === undefined) return null;
  const source = props.sources.find(
    (entry) => entry.name === reported.name && entry.integration === reported.integration,
  );
  if (source === undefined) {
    return <Link to="/sources/new">Add it as a source</Link>;
  }
  return (
    <button
      type="button"
      className="linkbtn"
      aria-label={`Allow ${reported.name}`}
      onClick={() => props.onAllow(source.id)}
    >
      Allow it…
    </button>
  );
}

/**
 * Sources that the latest check-in named but that are not on the list, so their uploads are
 * refused.
 */
function NotAllowed(props: {
  scanner: Scanner;
  sources: { data: Source[] | undefined; isError: boolean };
  canAllow: boolean;
  onAllow: (id: string) => void;
}) {
  const { scanner } = props;
  // The list comes from the latest check-in, so it can name a source allowed since then. Leave
  // those out.
  const reported = scanner.not_allowed.filter(
    (entry) =>
      !scanner.sources.some(
        (source) => source.name === entry.name && source.integration === entry.integration,
      ),
  );
  if (reported.length === 0) return null;
  return (
    <section className="block">
      <h2>
        Not allowed <span className="count">{reported.length}</span>
      </h2>
      <p className="muted">
        Its latest check-in named these sources, but they are not on its list, so its uploads of
        them are refused. Ilune never adds a source because a scanner named it.
      </p>
      {props.canAllow && props.sources.isError && props.sources.data === undefined ? (
        <p className="problem" role="alert">
          Ilune could not load the sources, so it cannot tell which of these it holds. Refresh to
          try again.
        </p>
      ) : null}
      {reported.map((entry) => (
        <div key={`${entry.integration}:${entry.name}`} className="perm">
          <span className="src">
            <SourceMark integration={entry.integration} className="mark" />
            <strong>{entry.name}</strong>{" "}
            <span className="muted">{integrationLabel(entry.integration)}</span>
          </span>
          {props.canAllow ? (
            <AllowAction reported={entry} sources={props.sources.data} onAllow={props.onAllow} />
          ) : null}
        </div>
      ))}
    </section>
  );
}

/** Runs are not listed by scanner, so the page says where to find them. */
function RunsPointer() {
  return (
    <section className="block">
      <h2>Runs</h2>
      <p className="muted">
        Runs are listed by source: each source&apos;s page holds its runs, and the{" "}
        <Link to="/history">History</Link> tab lists every run.
      </p>
    </section>
  );
}

type Query = { refetch: () => Promise<unknown>; isFetching: boolean; stale: boolean };

function useLatestScans() {
  const { sources, health } = useSheets();
  const of = new Map((health.data?.sources ?? []).map((entry) => [entry.id, entry]));
  const scans: Scans = { of, load: loadOf(health) };
  // Only a finished scan has read the source. A failed one leaves its request open.
  const scannedAt = (id: string) => finishedAt(of.get(id));
  const stale = [
    ...(isStale(health) ? ["the latest scans"] : []),
    ...(isStale(sources) ? ["the sources"] : []),
  ];
  return { sources, health, scans, scannedAt, stale };
}

function ScannerView(props: { scanner: Scanner; query: Query }) {
  const { scanner } = props;
  const can = useCan();
  const [asking, setAsking] = useState<Asking>(undefined);
  const { sources, health, scans, scannedAt, stale: shown } = useLatestScans();
  const active = scanner.retired_at === undefined;
  const stale = [...(props.query.stale ? ["the scanner"] : []), ...shown];
  return (
    <div className="page source-page scanner-page">
      <div className="crumbs">
        <Link to="/scans">Scanner &amp; Sources</Link> / {scanner.name}
      </div>
      <RefreshProblem stale={stale} />
      <div className="page-head">
        <Heading scanner={scanner} />
        <div className="head-actions">
          <RefreshButton queries={[props.query, health, sources]} />
          <HeadActions
            scanner={scanner}
            can={{
              edit: can("updateScanner"),
              token: can("replaceScannerToken"),
              retire: can("retireScanner"),
            }}
            open={asking !== undefined}
            onAsk={setAsking}
          />
        </div>
      </div>
      <ActionPanel
        key={JSON.stringify(asking ?? {})}
        asking={asking}
        scanner={scanner}
        onClose={() => setAsking(undefined)}
      />
      <Facts scanner={scanner} />
      <section className="block">
        <h2>Sources it may scan</h2>
        <ScannerSources scanner={scanner} scans={scans} canScan={can("requestScannerScans")} />
      </section>
      <NotAllowed
        scanner={scanner}
        sources={sources}
        canAllow={active && asking === undefined && can("updateScanner")}
        onAllow={(id) => setAsking({ panel: "edit", allow: id })}
      />
      <ScannerRequests
        scanners={[scanner]}
        scans={{ load: scans.load, scannedAt }}
        can={{
          cancel: active && can("cancelScanRequest"),
          request: active && can("requestScannerScans"),
        }}
      />
      <RunsPointer />
    </div>
  );
}

/** One scanner: its contact, token and sources, what it reported, and its waiting scans. */
export function ScannerPage() {
  const id = useParams()["id"] ?? "";
  const scanner = useScanner(id);
  // Check this before the data, because a scanner removed since it loaded answers 404 but keeps its
  // old data.
  if (scanner.isError && isMissing(scanner.error)) return <NotFound />;
  if (scanner.data !== undefined) {
    return (
      <ScannerView
        key={scanner.data.id}
        scanner={scanner.data}
        query={{
          refetch: scanner.refetch,
          isFetching: scanner.isFetching,
          stale: isStale(scanner),
        }}
      />
    );
  }
  if (scanner.isError) {
    return (
      <div className="page">
        <p className="problem" role="alert">
          Ilune could not load this scanner: {scanner.error.message}{" "}
          <button
            type="button"
            className="linkbtn"
            disabled={scanner.isFetching}
            onClick={() => void scanner.refetch()}
          >
            Try again
          </button>
        </p>
      </div>
    );
  }
  return <div className="page">Loading…</div>;
}
