import { Fragment, useState } from "react";
import { Link } from "react-router";

import { useCan } from "@/access/access";
import { daysUntil, inDays, plural } from "@/identities/format";
import { AddScanner } from "@/scans/AddScanner";
import { HealthFacts } from "@/scans/HealthFacts";
import { ScannerSources, type Scans } from "@/scans/ScannerSources";
import { useHealth } from "@/identities/queries";
import { SourceMark } from "@/shell/SourceMark";
import {
  EXPIRING_DAYS,
  RefreshProblem,
  StateLabel,
  formatDateTime,
  isStale,
  loadOf,
} from "@/sources/parts";
import { type Scanner, useScanners } from "@/sources/queries";

function expectation(scanner: Scanner): string {
  const hours = scanner.expected_interval_hours;
  return hours === undefined ? "No interval set" : `Expected every ${plural(hours, "hour")}`;
}

export function ContactCell({ scanner }: { scanner: Scanner }) {
  if (scanner.retired_at !== undefined) {
    return <span className="muted">Retired {formatDateTime(scanner.retired_at)}</span>;
  }
  const last = scanner.last_contact_at;
  const when = last === undefined ? "No check-in yet" : formatDateTime(last);
  if (scanner.late) {
    return (
      <>
        <StateLabel tone="bad">Late</StateLabel>
        <div className="muted">
          {last === undefined ? when : `Last check-in ${when}`};{" "}
          {expectation(scanner).toLowerCase()}
        </div>
      </>
    );
  }
  return (
    <>
      {last === undefined ? (
        <span className="muted">{when}</span>
      ) : (
        <StateLabel tone="ok">{when}</StateLabel>
      )}
      <div className="muted">{expectation(scanner)}</div>
    </>
  );
}

/** When the newest usable token expires. Without one, every upload the scanner sends is refused. */
export function TokenCell({ scanner }: { scanner: Scanner }) {
  if (scanner.retired_at !== undefined) return <span className="muted">Revoked</span>;
  const expires = scanner.token_expires_at;
  if (expires === undefined) {
    return (
      <>
        <StateLabel tone="bad">No usable token</StateLabel>
        <div className="muted">Its uploads are refused until it gets a new token.</div>
      </>
    );
  }
  const days = daysUntil(expires);
  // The list may have loaded before the token expired. Say it expired, never "expires today".
  if (days < 0) return <StateLabel tone="bad">Expired {formatDateTime(expires)}</StateLabel>;
  const on = `Expires ${formatDateTime(expires)}`;
  return (
    <>
      {days <= EXPIRING_DAYS ? <StateLabel tone="warn">{on}</StateLabel> : on}
      <div className="muted">{inDays(days)}</div>
    </>
  );
}

/** Ilune cannot verify the host that the scanner last reported. */
function NameCell({ scanner }: { scanner: Scanner }) {
  return (
    <>
      <Link to={`/scanners/${scanner.id}`}>
        <strong>{scanner.name}</strong>
      </Link>
      {scanner.retired_at === undefined ? null : <span className="chip">Retired</span>}
      <div className="muted">
        {scanner.environment ?? "No environment"}
        {scanner.reported_host === undefined ? null : (
          <>
            {" · "}
            <code>{scanner.reported_host}</code>
          </>
        )}
      </div>
    </>
  );
}

function ScannerRow(props: { scanner: Scanner; scans: Scans; canScan: boolean }) {
  const { scanner } = props;
  const [open, setOpen] = useState(false);
  const detail = `scanner-sources-${scanner.id}`;
  return (
    <>
      <tr className={scanner.retired_at === undefined ? undefined : "absent"}>
        <td>
          <NameCell scanner={scanner} />
        </td>
        <td>
          <ContactCell scanner={scanner} />
        </td>
        <td>
          <span className="marks" aria-hidden="true">
            {scanner.sources.map((source) => (
              <SourceMark key={source.id} integration={source.integration} className="mark" />
            ))}
          </span>
          {plural(scanner.sources.length, "source")}
        </td>
        <td>{scanner.reported_version ?? <span className="muted">Not reported yet</span>}</td>
        <td>
          <TokenCell scanner={scanner} />
        </td>
        <td className="r">
          <button
            type="button"
            className="linkbtn"
            aria-expanded={open}
            aria-controls={detail}
            aria-label={`${open ? "Hide" : "Show"} sources of ${scanner.name}`}
            onClick={() => setOpen(!open)}
          >
            {open ? "Hide sources" : "Show sources"}
          </button>
        </td>
      </tr>
      <tr className="expand" id={detail} hidden={!open}>
        <td colSpan={6}>
          <ScannerSources scanner={scanner} scans={props.scans} canScan={props.canScan} />
        </td>
      </tr>
    </>
  );
}

/** A late scanner leaves requested scans waiting. Only people who can request scans are told. */
function LateNote({ scanners }: { scanners: Scanner[] }) {
  const late = scanners.filter((scanner) => scanner.late && scanner.retired_at === undefined);
  if (late.length === 0) return null;
  return (
    <div className="note warn">
      {late.map((scanner) => (
        <Fragment key={scanner.id}>
          <strong>{scanner.name} is late.</strong>{" "}
          {scanner.last_contact_at === undefined
            ? "It has never checked in"
            : `It last checked in ${formatDateTime(scanner.last_contact_at)}`}
          , so scans requested of it wait.{" "}
        </Fragment>
      ))}
    </div>
  );
}

function ScannersTable(props: { scanners: Scanner[]; scans: Scans; canScan: boolean }) {
  return (
    <div className="dt-wrap">
      <table className="dt sources scanners">
        <thead>
          <tr>
            <th className="caps">Scanner</th>
            <th className="caps">Last contact</th>
            <th className="caps">Sources</th>
            <th className="caps">Version</th>
            <th className="caps">Token</th>
            <th>
              <span className="visually-hidden">Sources it may scan</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {props.scanners.map((scanner) => (
            <ScannerRow
              key={scanner.id}
              scanner={scanner}
              scans={props.scans}
              canScan={props.canScan}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** The list of scanners, with Add a scanner open above it while `adding`. */
export function ScannersTab(props: { adding: boolean; onCloseAdd: () => void }) {
  const can = useCan();
  const scanners = useScanners();
  const health = useHealth();
  const scans: Scans = {
    of: new Map((health.data?.sources ?? []).map((entry) => [entry.id, entry])),
    load: loadOf(health),
  };
  const stale = [
    ...(isStale(scanners) ? ["the scanners"] : []),
    ...(isStale(health) ? ["the health"] : []),
  ];
  return (
    <>
      <div className="tab-tools">
        <HealthFacts health={health.data} load={scans.load} />
        <button
          type="button"
          className="btn"
          disabled={scanners.isFetching || health.isFetching}
          onClick={() => void Promise.all([scanners.refetch(), health.refetch()])}
        >
          Refresh
        </button>
      </div>
      <RefreshProblem stale={stale} />
      {props.adding ? <AddScanner onClose={props.onCloseAdd} /> : null}
      <Scanners query={scanners} scans={scans} canScan={can("requestScannerScans")} />
    </>
  );
}

/** The scanners once loaded. Until then, that they are loading or why they failed to load. */
function Scanners(props: {
  query: ReturnType<typeof useScanners>;
  scans: Scans;
  canScan: boolean;
}) {
  const { query } = props;
  if (query.data !== undefined) {
    return <ScannerList scanners={query.data} scans={props.scans} canScan={props.canScan} />;
  }
  if (query.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not load the scanners: {query.error.message} Try again in a moment.
      </p>
    );
  }
  return <p className="nogap">Loading scanners…</p>;
}

function ScannerList(props: { scanners: Scanner[]; scans: Scans; canScan: boolean }) {
  if (props.scanners.length === 0) {
    return (
      <p className="note">
        No scanners yet. A scanner is an <code>ilune</code> command that runs where it can reach its
        sources, such as a CI job or a server in another network, with a scanner token of its own.
      </p>
    );
  }
  return (
    <>
      {props.canScan ? <LateNote scanners={props.scanners} /> : null}
      <ScannersTable scanners={props.scanners} scans={props.scans} canScan={props.canScan} />
    </>
  );
}
