import { Link } from "react-router";

import { useRequestScannerScans } from "@/scans/queries";
import { SourceMark } from "@/shell/SourceMark";
import { CancelAction, RequestState } from "@/sources/ScanRequests";
import { type Load, Requester, formatDateTime } from "@/sources/parts";
import type { Scanner } from "@/sources/queries";

type Request = Scanner["scan_requests"][number];
type Open = { request: Request; scanner: Scanner };

/** Whether the latest scans loaded, and when each source's latest finished scan ended. */
export type LatestScans = { load: Load; scannedAt: (sourceId: string) => string | undefined };

/** What the signed-in role may do with a request: cancel it, or request the scan again. */
type Rights = { cancel: boolean; request: boolean };

/**
 * The requests that still matter:
 * - each waiting one
 * - for a source on the list with none waiting, its newest request, if that failed and no scan
 *   of the source finished since, so it can be requested again
 * Failed requests show only after the latest scans load, because until then Ilune cannot say
 * whether a later scan read the source. Uploaded and cancelled requests are left out, and
 * results show under Runs.
 */
function openRequests(scanner: Scanner, scans: LatestScans): Request[] {
  const newest = scanner.scan_requests.toSorted(
    (a, b) => Date.parse(b.requested_at) - Date.parse(a.requested_at),
  );
  const pending = newest.filter((request) => request.state === "pending");
  if (scans.load !== "ready") return pending;
  const waiting = new Set(pending.map((request) => request.source_id));
  const listed = new Set(scanner.sources.map((source) => source.id));
  const latest = new Map<string, Request>();
  for (const request of newest) {
    if (!latest.has(request.source_id)) latest.set(request.source_id, request);
  }
  const failed = [...latest.values()].filter(
    (request) =>
      request.state === "failed" &&
      !waiting.has(request.source_id) &&
      listed.has(request.source_id) &&
      notScannedSince(request, scans),
  );
  return [...pending, ...failed];
}

function notScannedSince(request: Request, scans: LatestScans): boolean {
  const scanned = scans.scannedAt(request.source_id);
  return scanned === undefined || Date.parse(scanned) < Date.parse(request.requested_at);
}

function AgainAction({ request, scanner }: { request: Request; scanner: Scanner }) {
  const again = useRequestScannerScans(scanner.id);
  return (
    <>
      <button
        type="button"
        className="linkbtn"
        disabled={again.isPending}
        aria-label={`Request a scan of ${request.source_name} again`}
        onClick={() => again.mutate([request.source_id])}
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

function RequestRow(props: { open: Open; can: Rights }) {
  const { request, scanner } = props.open;
  const integration = scanner.sources.find((source) => source.id === request.source_id);
  return (
    <tr>
      <td>
        <span className="src">
          {integration === undefined ? null : (
            <SourceMark integration={integration.integration} className="mark" />
          )}
          <Link to={`/sources/${request.source_id}`}>
            <strong>{request.source_name}</strong>
          </Link>
        </span>
      </td>
      <td>
        <RequestState request={request} scanner={scanner} />
      </td>
      <td>
        <Requester request={request} />
        <div className="muted">{formatDateTime(request.requested_at)}</div>
      </td>
      <td className="r">
        {props.can.cancel && request.state === "pending" ? (
          <CancelAction
            request={request}
            label={`Cancel the scan requested of ${request.source_name}`}
          />
        ) : null}
        {props.can.request && request.state === "failed" ? (
          <AgainAction request={request} scanner={scanner} />
        ) : null}
      </td>
    </tr>
  );
}

/** Waiting requests first, then failed ones, newest first in each group. */
function byUrgency(a: Open, b: Open): number {
  const rank = (entry: Open) => (entry.request.state === "pending" ? 0 : 1);
  return (
    rank(a) - rank(b) || Date.parse(b.request.requested_at) - Date.parse(a.request.requested_at)
  );
}

/**
 * The scans waiting for these scanners, and those they did not pick up, with Cancel or Request
 * again.
 */
export function ScannerRequests(props: {
  scanners: Scanner[];
  scans: LatestScans;
  can: Rights;
  /** Only this source's requests, when given. */
  sourceId?: string | undefined;
}) {
  const open = props.scanners
    .flatMap((scanner) =>
      openRequests(scanner, props.scans).map((request) => ({ request, scanner })),
    )
    .filter((entry) => props.sourceId === undefined || entry.request.source_id === props.sourceId);
  // If a scan of a source is waiting on any scanner, a failed request for it need not be repeated.
  const waiting = new Set(
    open.filter((entry) => entry.request.state === "pending").map((e) => e.request.source_id),
  );
  const shown = open
    .filter((entry) => entry.request.state === "pending" || !waiting.has(entry.request.source_id))
    .toSorted(byUrgency);
  const unknown =
    props.scans.load === "failed" ? (
      <p className="problem" role="alert">
        Ilune could not load the latest scans, so scans a scanner did not pick up are not listed.
        Refresh to try again.
      </p>
    ) : null;
  if (shown.length === 0) return unknown;
  return (
    <section className="block">
      {unknown}
      <h2>
        {shown.length === 1 ? "Requested scan" : "Requested scans"}{" "}
        <span className="count">{shown.length}</span>
      </h2>
      <p className="muted">
        Ilune cannot reach a scanner, so a requested scan waits until the scanner checks in. Its
        result then appears as a run.
      </p>
      <div className="dt-wrap">
        <table className="dt sources">
          <thead>
            <tr>
              <th className="caps">Source</th>
              <th className="caps">State</th>
              <th className="caps">Requested</th>
              <th>
                <span className="visually-hidden">Action</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {shown.map((entry) => (
              <RequestRow key={entry.request.id} open={entry} can={props.can} />
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
