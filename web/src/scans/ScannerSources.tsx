import { useState } from "react";
import { Link } from "react-router";

import type { components } from "@/api/schema";
import { plural } from "@/identities/format";
import { integrationLabel } from "@/identities/vocabulary";
import { useRequestScannerScans } from "@/scans/queries";
import { SourceMark } from "@/shell/SourceMark";
import { LatestScanCell, type Load, Loaded, NOT_NAMED } from "@/sources/parts";
import type { Scanner } from "@/sources/queries";

type SourceHealth = components["schemas"]["SourceHealth"];
type ScannerSource = Scanner["sources"][number];

/** The latest scans by source ID, and whether they loaded. */
export type Scans = { of: Map<string, SourceHealth>; load: Load };

/** Ilune cannot reach a scanner, so a requested scan waits for it. */
function reachNote(scanner: Scanner): string {
  const wait = "Ilune cannot reach this scanner. A requested scan waits until it next checks in";
  if (scanner.late) {
    const host = scanner.reported_host === undefined ? "" : ` ${scanner.reported_host}`;
    return `${wait}, and it is late: check the machine${host} and its schedule.`;
  }
  const hours = scanner.expected_interval_hours;
  return hours === undefined ? `${wait}.` : `${wait}, expected within ${plural(hours, "hour")}.`;
}

function SourceLine(props: {
  source: ScannerSource;
  scans: Scans;
  picked: boolean | undefined;
  onPick: (picked: boolean) => void;
}) {
  const { source } = props;
  const health = props.scans.of.get(source.id);
  // A source the loaded health does not list is unknown, never "never scanned".
  const load = props.scans.load === "ready" && health === undefined ? "failed" : props.scans.load;
  return (
    <li className="scn-src">
      {props.picked === undefined ? null : (
        <input
          type="checkbox"
          checked={props.picked}
          aria-label={`Pick ${source.name}`}
          onChange={(event) => props.onPick(event.currentTarget.checked)}
        />
      )}
      <span className="src">
        <SourceMark integration={source.integration} className="mark" />
        <Link to={`/sources/${source.id}`}>
          <strong>{source.name}</strong>
        </Link>
      </span>
      <span className="muted">{integrationLabel(source.integration)}</span>
      <span>
        <Loaded load={load}>
          <LatestScanCell health={health} />
        </Loaded>
        {source.state === "configured" ? null : <div className="muted">{NOT_NAMED}</div>}
      </span>
    </li>
  );
}

/**
 * Says what the last request did, for the live region under the buttons. The count comes from
 * the scanner the API returned, because the API leaves out sources that are disabled or past
 * their end date.
 */
function requestResult(request: ReturnType<typeof useRequestScannerScans>, asked: string[]) {
  if (request.isError) return `Not requested: ${request.error.message}`;
  if (request.data === undefined) return "";
  const waiting = request.data.scan_requests.filter(
    (entry) => entry.state === "pending" && asked.includes(entry.source_id),
  ).length;
  if (waiting === 0)
    return "No scan is waiting: Ilune leaves out sources that are disabled or past their end date.";
  return (
    `${plural(waiting, "source waits", "sources wait")} for a scan; ${request.data.name} ` +
    "picks them up when it next checks in."
  );
}

function ScanButtons({ scanner, picked }: { scanner: Scanner; picked: string[] }) {
  const request = useRequestScannerScans(scanner.id);
  const [asked, setAsked] = useState<string[]>([]);
  const ask = (sources: string[] | undefined) => {
    setAsked(sources ?? scanner.sources.map((source) => source.id));
    request.mutate(sources);
  };
  return (
    <div className="inline">
      <button
        type="button"
        className="btn primary"
        disabled={request.isPending}
        onClick={() => ask(undefined)}
      >
        Scan all {plural(scanner.sources.length, "source")}
      </button>
      <button
        type="button"
        className="btn"
        disabled={request.isPending || picked.length === 0}
        onClick={() => ask(picked)}
      >
        {picked.length === 0 ? "Scan selected" : `Scan selected (${picked.length})`}
      </button>
      <span className={request.isError ? "form-error" : "muted"} aria-live="polite">
        {requestResult(request, asked)}
      </span>
    </div>
  );
}

/** The sources on a scanner's list, their latest scans, and, for an Operator, scan buttons. */
export function ScannerSources(props: { scanner: Scanner; scans: Scans; canScan: boolean }) {
  const { scanner } = props;
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  if (scanner.sources.length === 0) {
    return (
      <p className="muted nogap">
        This scanner may scan no sources yet. A source goes on its list when an Operator adds it.
      </p>
    );
  }
  const retired = scanner.retired_at !== undefined;
  const picking = props.canScan && !retired;
  const pick = (id: string, on: boolean) => {
    const next = new Set(picked);
    if (on) next.add(id);
    else next.delete(id);
    setPicked(next);
  };
  return (
    <>
      <ul className="scn-list">
        {scanner.sources.map((source) => (
          <SourceLine
            key={source.id}
            source={source}
            scans={props.scans}
            picked={picking ? picked.has(source.id) : undefined}
            onPick={(on) => pick(source.id, on)}
          />
        ))}
      </ul>
      {retired ? (
        <p className="muted nogap">This scanner is retired, so nothing it sends is imported.</p>
      ) : (
        <ScanControls
          scanner={scanner}
          canScan={props.canScan}
          picked={scanner.sources.map((source) => source.id).filter((id) => picked.has(id))}
        />
      )}
    </>
  );
}

function ScanControls(props: { scanner: Scanner; canScan: boolean; picked: string[] }) {
  return (
    <>
      <p className="muted reach">{reachNote(props.scanner)}</p>
      {props.canScan ? (
        <ScanButtons scanner={props.scanner} picked={props.picked} />
      ) : (
        <p className="muted nogap">Requesting scans needs the Operator role.</p>
      )}
    </>
  );
}
