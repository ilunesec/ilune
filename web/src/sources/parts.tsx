import { type ReactNode, useState } from "react";
import { Link } from "react-router";

import { useMe } from "@/access/access";
import type { components } from "@/api/schema";
import { formatDate } from "@/identities/format";
import { SeverityMark } from "@/shell/icons";
import { type Area, permissionFix } from "@/sources/coverage";
import { type Scanner, type Source, useSetEndDate } from "@/sources/queries";
import { REASONS, RUN_STATES, areaLabel } from "@/sources/vocabulary";

type SourceHealth = components["schemas"]["SourceHealth"];
type Tone = "ok" | "warn" | "bad" | "run";

const dateTimeFormat = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "UTC",
});

/** Formats a time as "14 Nov 2026, 06:00 UTC". Ilune shows every date in UTC. */
export function formatDateTime(value: string): string {
  return `${dateTimeFormat.format(new Date(value))} UTC`;
}

/** A state shows as a mark and words, so colour is not the only cue. */
export function StateLabel({ tone, children }: { tone: Tone; children: ReactNode }) {
  const mark =
    tone === "bad" ? (
      <SeverityMark severity="high" className="mark" />
    ) : tone === "warn" ? (
      <SeverityMark severity="medium" className="mark" />
    ) : (
      <span className="dot" aria-hidden="true" />
    );
  return (
    <span className={`st ${tone}`}>
      {mark}
      {children}
    </span>
  );
}

/**
 * `configured` is true if the scanner's latest check-in named the source, or the scanner has
 * uploaded it since.
 */
export type Listing = { scanner: Scanner; configured: boolean };

export function listingsBySource(scanners: Scanner[]): Map<string, Listing[]> {
  const listings = new Map<string, Listing[]>();
  for (const scanner of scanners) {
    if (scanner.retired_at !== undefined) continue;
    for (const source of scanner.sources) {
      const list = listings.get(source.id) ?? [];
      list.push({ scanner, configured: source.state === "configured" });
      listings.set(source.id, list);
    }
  }
  return listings;
}

/** Whether a query the page needs has answered. */
export type Load = "loading" | "failed" | "ready";

/**
 * Shows the content once the data has loaded. Until then it says Loading or Unknown, never that
 * something is absent.
 */
export function Loaded({ load, children }: { load: Load; children: ReactNode }) {
  if (load === "ready") return children;
  return <span className="muted">{load === "loading" ? "Loading…" : "Unknown"}</span>;
}

/** Data kept from an earlier load counts as ready. */
export function loadOf(query: { data: unknown; isError: boolean }): Load {
  if (query.data !== undefined) return "ready";
  return query.isError ? "failed" : "loading";
}

/** Scanner tokens and API tokens this close to expiry, in days, are flagged. */
export const EXPIRING_DAYS = 30;

/** For a source on a scanner's list that the scanner has not shown to be in its file. */
export const NOT_NAMED = "Not in its ilune.yaml yet: no check-in or upload has named this source.";

export function ScannersCell({ listings }: { listings: Listing[] }) {
  if (listings.length === 0) {
    return <StateLabel tone="warn">On no scanner&apos;s list</StateLabel>;
  }
  return listings.map(({ scanner, configured }) => (
    <div key={scanner.id}>
      <Link to={`/scanners/${scanner.id}`}>{scanner.name}</Link>
      {scanner.late ? (
        <>
          {" "}
          <StateLabel tone="bad">Late</StateLabel>
        </>
      ) : null}
      {configured ? null : <div className="muted">{NOT_NAMED}</div>}
    </div>
  ));
}

/**
 * Who asked for a scan. The API names a person or token only by ID. So you read as "You", and
 * others as "A person" or "An API token".
 */
export function Requester({ request }: { request: Scanner["scan_requests"][number] }) {
  const me = useMe();
  const by = request.requested_by;
  if (request.trigger === "scheduled") return "Schedule";
  if (me.kind === "user" && by === `user:${me.issuer}#${me.subject}`) return "You";
  if (by.startsWith("user:")) return "A person";
  if (by.startsWith("api_token:")) return "An API token";
  return by;
}

/** Refetches the page's queries. Nothing refetches on a timer. */
export function RefreshButton(props: {
  queries: { isFetching: boolean; refetch: () => Promise<unknown> }[];
}) {
  return (
    <button
      type="button"
      className="btn"
      disabled={props.queries.some((query) => query.isFetching)}
      onClick={() => void Promise.all(props.queries.map((query) => query.refetch()))}
    >
      Refresh
    </button>
  );
}

/** Whether the query keeps data from an earlier load because its latest refresh failed. */
export function isStale(query: { data: unknown; isError: boolean }): boolean {
  return query.data !== undefined && query.isError;
}

/** The names of the data still shown from an earlier load, for RefreshProblem. */
export function staleNames(parts: [string, boolean][]): string[] {
  return parts.filter(([, stale]) => stale).map(([name]) => name);
}

/** Says which data is from an earlier load, so it is not taken as current. */
export function RefreshProblem({ stale }: { stale: string[] }) {
  if (stale.length === 0) return null;
  return (
    <p className="problem" role="alert">
      Ilune could not refresh {stale.join(", ")}, so the page shows{" "}
      {stale.length === 1 ? "it" : "them"} as loaded earlier. Try again in a moment.
    </p>
  );
}

/** Shows only the state and date. Why a scan failed is on the source's own page. */
export function LatestScanCell({ health }: { health: SourceHealth | undefined }) {
  const run = health?.latest_run;
  if (run === undefined) return <span className="muted">Never scanned</span>;
  const state = RUN_STATES[run.state] ?? { text: run.state, tone: "run" as const };
  return (
    <>
      <StateLabel tone={state.tone}>{state.text}</StateLabel>
      {run.finished_at === undefined ? null : (
        <div className="muted">{formatDate(run.finished_at)}</div>
      )}
    </>
  );
}

/** Why an area is not read: each reason with its fix, or that no scan has covered it. */
export function AreaGap(props: {
  area: Area;
  /** The source's areas, which show what is granted already. */
  areas: Area[];
  integrationId: string;
  integration: components["schemas"]["Integration"] | undefined;
}) {
  const { area, integrationId, integration } = props;
  const grant =
    integration === undefined
      ? undefined
      : permissionFix(area, props.areas, integration, "To see this");
  const fixOf = (code: string, fix: string) =>
    code === "permission_missing" && grant !== undefined ? `${grant} Then scan again.` : fix;
  return (
    <div className="area-gap">
      <strong>{areaLabel(integrationId, area.id)}</strong>
      {area.covered ? null : <div className="muted">No scan has read it yet.</div>}
      {area.reasons.map((code) => {
        const reason = REASONS[code];
        return reason === undefined ? (
          <div key={code}>{code}</div>
        ) : (
          <div key={code}>
            {reason.why}
            <div className="muted">{fixOf(code, reason.fix)}</div>
          </div>
        );
      })}
    </div>
  );
}

/** Matches only a whole date, so a year typed one digit at a time is never saved as 0002. */
const WHOLE_DATE = /^[1-9]\d{3}-\d{2}-\d{2}$/;

/**
 * An end date that is saved when you leave the field or press Enter, never while you type, and
 * once for each value.
 * - A part-typed date (which the field reports as empty) or one the field cannot hold is not
 *   saved, and the field says so.
 * - A refused change goes back to the saved date and says why.
 * - Only the clear button empties the date on purpose.
 */
function EndDateInput({ source }: { source: Source }) {
  const saved = source.ends_on ?? "";
  const [value, setValue] = useState(saved);
  const [partial, setPartial] = useState(false);
  const [sent, setSent] = useState<string | undefined>(undefined);
  const setEndDate = useSetEndDate(source.id);
  const unusable = partial || (value !== "" && !WHOLE_DATE.test(value));
  const save = () => {
    if (unusable || value === saved || value === sent || setEndDate.isPending) return;
    setSent(value);
    setEndDate.mutate(
      { source, endsOn: value },
      {
        onError: () => {
          setValue(saved);
          setSent(undefined);
        },
      },
    );
  };
  return (
    <>
      <input
        type="date"
        className="end-date"
        value={value}
        disabled={setEndDate.isPending}
        aria-label={`End date for ${source.name}`}
        aria-invalid={unusable}
        aria-describedby={`end-date-note-${source.id}`}
        onChange={(event) => {
          setValue(event.currentTarget.value);
          setPartial(event.currentTarget.validity.badInput);
        }}
        onBlur={save}
        onKeyDown={(event) => {
          if (event.key === "Enter") save();
        }}
      />
      <div id={`end-date-note-${source.id}`} className="muted" aria-live="polite">
        {endDateNote(unusable, setEndDate.isError ? setEndDate.error.message : undefined, saved)}
      </div>
    </>
  );
}

function endDateNote(unusable: boolean, refused: string | undefined, saved: string): string {
  if (unusable) return "Not saved: enter a whole date, such as 1 Mar 2027.";
  if (refused !== undefined) return `Not saved: ${refused}`;
  return saved === "" ? "Optional, recommended" : "Scans stop after this date";
}

export function EndDateCell({ source, editable }: { source: Source; editable: boolean }) {
  const end = source.ends_on ?? "";
  if (!editable) return end === "" ? <span className="muted">None</span> : formatDate(end);
  // A new date from the control plane, such as another person's change, resets the field.
  return <EndDateInput key={end} source={source} />;
}
