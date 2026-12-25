import type { ReactNode } from "react";

import { useMe } from "@/access/access";
import { byActor } from "@/access/actors";
import { type AuditEvent, useAudit, useSourceList } from "@/access/audit";
import {
  type Names,
  type Source,
  notesOf,
  sourceOf,
  targetOf,
  whatOf,
  whoOf,
} from "@/access/auditWords";
import { useUsers } from "@/access/queries";
import { useTokens } from "@/access/tokens";
import { useDeletedSources, useScanners } from "@/sources/queries";
import {
  type Load,
  Loaded,
  RefreshButton,
  RefreshProblem,
  StateLabel,
  formatDateTime,
  isStale,
  loadOf,
} from "@/sources/parts";

type Loads = Record<Exclude<Source, undefined>, Load>;

/** Waits for the list a name comes from, so the cell does not guess while it loads. */
function Named(props: { source: Source; loads: Loads; children: ReactNode }) {
  if (props.source === undefined) return props.children;
  return <Loaded load={props.loads[props.source]}>{props.children}</Loaded>;
}

const OUTCOMES = {
  succeeded: { tone: "ok", text: "Done" },
  denied: { tone: "bad", text: "Refused" },
  failed: { tone: "bad", text: "Failed" },
} as const;

function Outcome({ event }: { event: AuditEvent }) {
  const outcome = OUTCOMES[event.outcome];
  return (
    <>
      <StateLabel tone={outcome.tone}>{outcome.text}</StateLabel>
      {notesOf(event).map((note) => (
        <div key={note} className="muted">
          {note}
        </div>
      ))}
    </>
  );
}

/**
 * Combines two lists into one load state. It is loading while either one loads. Once neither is
 * loading, it is failed if either one failed.
 */
function bothLoaded(a: Load, b: Load): Load {
  if (a === "loading" || b === "loading") return "loading";
  return a === "ready" && b === "ready" ? "ready" : "failed";
}

function byId(items: readonly { id: string; name: string }[] | undefined) {
  return new Map((items ?? []).map((item) => [item.id, item.name]));
}

/** Names for everything the log mentions by ID, and whether each list has loaded. */
function useNames() {
  const me = useMe();
  const users = useUsers();
  const tokens = useTokens();
  const sources = useSourceList();
  const deleted = useDeletedSources();
  const scanners = useScanners();
  const names: Names = {
    people: byActor(users.data ?? []),
    tokens: byId(tokens.data),
    sources: byId([...(sources.data ?? []), ...(deleted.data ?? [])]),
    scanners: byId(scanners.data),
    me,
  };
  const loads: Loads = {
    people: loadOf(users),
    tokens: loadOf(tokens),
    // A deleted source the list cannot name yet would otherwise read as not listed.
    sources: bothLoaded(loadOf(sources), loadOf(deleted)),
    scanners: loadOf(scanners),
  };
  const lists: [string, { data: unknown; isError: boolean }][] = [
    ["the people", users],
    ["the tokens", tokens],
    ["the sources", sources],
    ["the deleted sources", deleted],
    ["the scanners", scanners],
  ];
  const stale = lists.filter(([, query]) => isStale(query)).map(([label]) => label);
  return { names, loads, stale, queries: [users, tokens, sources, deleted, scanners] };
}

function EventRow(props: { event: AuditEvent; names: Names; loads: Loads }) {
  const { event, names, loads } = props;
  const target = targetOf(event, names);
  return (
    <tr>
      <td className="when">{formatDateTime(event.occurred_at)}</td>
      <td>
        <Named source={sourceOf(event.actor)} loads={loads}>
          {whoOf(event.actor, names)}
        </Named>
      </td>
      <td>
        {whatOf(event)}
        {target === undefined ? null : (
          <div className="muted">
            <Named source={target.source} loads={loads}>
              {target.name}
            </Named>
            {target.suffix}
          </div>
        )}
      </td>
      <td>
        <Outcome event={event} />
      </td>
    </tr>
  );
}

type Audit = ReturnType<typeof useAudit>;

/** Whether the events shown are from an earlier load. A failed older page has its own message. */
function refreshFailed(audit: Audit): boolean {
  return audit.isError && !audit.isFetchNextPageError;
}

function olderLabel(audit: Audit, stale: boolean): string {
  if (audit.isFetchingNextPage) return "Loading…";
  return stale ? "Load the log again" : "Show older";
}

/**
 * The Show older button, or a line that says there is nothing older. If the events shown are
 * from an earlier load, the button reloads them instead. Loading an older page would hide the
 * notice that says they are old.
 */
function Older({ audit }: { audit: Audit }) {
  const stale = refreshFailed(audit);
  if (!audit.hasNextPage) return <p className="muted">No older events.</p>;
  return (
    <>
      <p>
        <button
          id="audit-more"
          type="button"
          className="btn"
          disabled={audit.isFetching}
          onClick={() => void (stale ? audit.refetch() : audit.fetchNextPage())}
        >
          {olderLabel(audit, stale)}
        </button>
      </p>
      {audit.isFetchNextPageError ? (
        <p className="form-error" role="alert">
          Ilune could not load older events: {audit.error?.message}
        </p>
      ) : null}
    </>
  );
}

function Events(props: { audit: Audit; names: Names; loads: Loads }) {
  const { audit } = props;
  if (audit.data === undefined) {
    if (audit.isError) {
      return (
        <p className="problem" role="alert">
          Ilune could not load the audit log: {audit.error.message} Try again in a moment.
        </p>
      );
    }
    return <p className="nogap">Loading the audit log…</p>;
  }
  const events = audit.data.pages.flatMap((page) => page.events);
  if (events.length === 0) return <p className="note">No events yet.</p>;
  return (
    <>
      <div className="dt-wrap">
        <table className="dt audit">
          <thead>
            <tr>
              <th className="caps">When</th>
              <th className="caps">Who</th>
              <th className="caps">What</th>
              <th className="caps">Outcome</th>
            </tr>
          </thead>
          <tbody>
            {events.map((event) => (
              <EventRow key={event.id} event={event} names={props.names} loads={props.loads} />
            ))}
          </tbody>
        </table>
      </div>
      <Older audit={audit} />
    </>
  );
}

/**
 * The Audit log tab. It shows every change and refusal, newest first. `what` is the sentence
 * that explains the tab.
 */
export function AuditTab({ what }: { what: string }) {
  const audit = useAudit();
  const { names, loads, stale: staleLists, queries } = useNames();
  const stale = [
    ...(refreshFailed(audit) && audit.data !== undefined ? ["the audit log"] : []),
    ...staleLists,
  ];
  return (
    <>
      <div className="tab-tools">
        <p className="tab-what">{what}</p>
        <RefreshButton queries={[audit, ...queries]} />
      </div>
      <RefreshProblem stale={stale} />
      <section className="block" aria-labelledby="audit-h">
        <h2 id="audit-h">Audit log</h2>
        <p className="muted">
          Ilune keeps the log in its database. It records no passwords, token values or secrets.
        </p>
        <Events audit={audit} names={names} loads={loads} />
      </section>
    </>
  );
}
