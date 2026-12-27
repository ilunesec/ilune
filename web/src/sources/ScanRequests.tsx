import { Requester, StateLabel, formatDateTime } from "@/sources/parts";
import { type Scanner, type Source, useCancelScanRequest, useRequestScan } from "@/sources/queries";

type Request = Scanner["scan_requests"][number];
type Open = { request: Request; scanner: Scanner };

/** The IDs of the open requests to scan the source, on any scanner. */
export function openRequestIds(scanners: Scanner[], sourceId: string): Set<string> {
  const ids = new Set<string>();
  for (const scanner of scanners) {
    for (const request of scanner.scan_requests) {
      if (request.source_id === sourceId && request.state === "pending") ids.add(request.id);
    }
  }
  return ids;
}

/**
 * The requests that still matter:
 * - each one waiting for a scanner
 * - if none is waiting, each scanner's newest request if it failed, so it can be requested again
 * Uploaded and cancelled requests are left out, and results show under Runs.
 */
function openRequests(
  scanners: Scanner[],
  sourceId: string,
  scannedAt: string | undefined,
): Open[] {
  const newest: Open[] = [];
  for (const scanner of scanners) {
    const mine = scanner.scan_requests
      .filter((request) => request.source_id === sourceId)
      .toSorted((a, b) => Date.parse(b.requested_at) - Date.parse(a.requested_at));
    const pending = mine.filter((request) => request.state === "pending");
    const latest = pending.length > 0 ? pending : mine.slice(0, 1);
    for (const request of latest) newest.push({ request, scanner });
  }
  const waiting = newest.filter((entry) => entry.request.state === "pending");
  if (waiting.length > 0) return waiting;
  // A scan that finished after the request, such as one from a pipeline, has read the source.
  return newest.filter(
    (entry) =>
      entry.request.state === "failed" &&
      (scannedAt === undefined || Date.parse(scannedAt) < Date.parse(entry.request.requested_at)),
  );
}

function contactLine(scanner: Scanner): string {
  if (scanner.last_contact_at === undefined) return "No check-in yet";
  const when = formatDateTime(scanner.last_contact_at);
  return scanner.late ? `Late: last check-in ${when}` : `Last check-in ${when}`;
}

/** How many times a scanner is sent a request before Ilune gives up on it. */
const TRIES = 3;

/** A scanner picked the request up and then fell silent, so Ilune does not know what it does. */
function LostContact({ request, scanner, since }: Open & { since: string }) {
  return (
    <>
      <StateLabel tone="warn">
        {scanner.name} picked it up, but has not been in contact since {formatDateTime(since)}
      </StateLabel>
      {request.tries < TRIES ? (
        <div className="muted">It tries again at its next check-in.</div>
      ) : null}
    </>
  );
}

export function RequestState({ request, scanner }: Open) {
  if (request.state === "failed") {
    return (
      <>
        <StateLabel tone="bad">Not scanned</StateLabel>
        <div className="muted">
          {scanner.name} did not upload a scan after {TRIES} tries
        </div>
      </>
    );
  }
  // in_progress is absent until the scanner picks the request up.
  if (request.in_progress === false && scanner.last_contact_at !== undefined) {
    return <LostContact request={request} scanner={scanner} since={scanner.last_contact_at} />;
  }
  return (
    <>
      <StateLabel tone="run">
        {request.in_progress === true
          ? `${scanner.name} is working on it`
          : `Waiting for ${scanner.name}`}
      </StateLabel>
      <div className="muted">{contactLine(scanner)}</div>
    </>
  );
}

/** `label` names the Cancel button for a screen reader, such as with the scanner or source. */
export function CancelAction({ request, label }: { request: Request; label: string }) {
  const cancel = useCancelScanRequest();
  return (
    <>
      <button
        type="button"
        className="linkbtn"
        disabled={cancel.isPending}
        aria-label={label}
        onClick={() => cancel.mutate(request.id)}
      >
        Cancel
      </button>
      {cancel.isError ? (
        <div className="form-error" role="alert">
          Not cancelled: {cancel.error.message}
        </div>
      ) : null}
    </>
  );
}

function AgainAction({ source }: { source: Source }) {
  const again = useRequestScan();
  return (
    <>
      <button
        type="button"
        className="linkbtn"
        disabled={again.isPending}
        onClick={() => again.mutate({ id: source.id, override: false })}
      >
        Request again
      </button>
      {again.isError ? (
        <div className="form-error" role="alert">
          Not requested: {again.error.message}
        </div>
      ) : null}
    </>
  );
}

function RequestRow(props: { open: Open; source: Source; can: RequestRights }) {
  const { request } = props.open;
  return (
    <tr>
      <td>
        <RequestState {...props.open} />
      </td>
      <td>
        <Requester request={request} />
        <div className="muted">{formatDateTime(request.requested_at)}</div>
      </td>
      <td className="r">
        {props.can.cancel && request.state === "pending" ? (
          <CancelAction
            request={request}
            label={`Cancel the scan requested of ${props.open.scanner.name}`}
          />
        ) : null}
        {props.can.request && request.state === "failed" ? (
          <AgainAction source={props.source} />
        ) : null}
      </td>
    </tr>
  );
}

type RequestRights = { cancel: boolean; request: boolean };

/**
 * Shows requests waiting for a scanner, which an Operator can cancel. If none is waiting, it
 * shows requests that no scanner completed, which an Operator can request again.
 */
export function ScanRequests(props: {
  source: Source;
  scanners: Scanner[];
  /** When the source's latest scan finished, if it has. */
  scannedAt: string | undefined;
  can: RequestRights;
}) {
  const open = openRequests(props.scanners, props.source.id, props.scannedAt);
  if (open.length === 0) return null;
  const title = open.length === 1 ? "Requested scan" : "Requested scans";
  return (
    <section className="block">
      <h2>
        {title} <span className="count">{open.length}</span>
      </h2>
      <p className="muted">
        Ilune cannot reach a scanner, so a requested scan waits until the scanner checks in. Its
        result then appears under Runs.
      </p>
      <div className="dt-wrap">
        <table className="dt sources">
          <thead>
            <tr>
              <th className="caps">State</th>
              <th className="caps">Requested</th>
              <th>
                <span className="visually-hidden">Action</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {open.map((entry) => (
              <RequestRow
                key={entry.request.id}
                open={entry}
                source={props.source}
                can={props.can}
              />
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
