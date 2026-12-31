import type { MouseEvent, ReactNode } from "react";
import { Link, useNavigate } from "react-router";

import { counted, daysAgo, daysUntil, formatDate, inDays, plural } from "@/identities/format";
import type { Order, Ordering, Sort } from "@/identities/filters";
import type { IdentitySummary } from "@/identities/queries";
import {
  CHECKS,
  LAST_USE_UNKNOWN,
  NOT_ALL_RUN,
  integrationLabel,
  kindLabel,
} from "@/identities/vocabulary";
import { useChecksNotRun } from "@/identity/checksNotRun";
import { personPath } from "@/people/PeoplePage";
import { SeverityMark } from "@/shell/icons";
import { SourceMark } from "@/shell/SourceMark";

export interface SourceInfo {
  name: string;
  integration: string;
  /** True if another source uses the same integration, so the name is needed to tell them apart. */
  shared: boolean;
}

/** Only a person has a page to link to. A group or identity owner shows its kind instead. */
function OwnerName({ owner }: { owner: IdentitySummary["owners"][number] }) {
  const name = owner.display_name || owner.key;
  if (owner.ref_kind !== undefined && owner.ref_kind !== "human") {
    return (
      <>
        {name} <span className="muted">({owner.ref_kind})</span>
      </>
    );
  }
  return (
    <Link className="plink" to={personPath(owner.key)}>
      {name}
    </Link>
  );
}

function OwnersCell({ identity }: { identity: IdentitySummary }) {
  switch (identity.owner_state) {
    case "gone":
      return <span className="owner-bad">No longer listed</span>;
    case "none":
      return <span className="owner-warn">No owner</span>;
    case "not_recorded":
      return <span className="dim">Not recorded</span>;
    case "has":
    case "disabled":
      return (
        <>
          {identity.owners.map((owner) => (
            <div key={owner.key}>
              <OwnerName owner={owner} />
            </div>
          ))}
          {identity.owner_state === "disabled" ? (
            <div className="owner-bad">Account disabled</div>
          ) : null}
        </>
      );
  }
}

function expiryNote(expiry: string, lead: "expires" | "Expires" = "expires") {
  const days = daysUntil(expiry);
  const expired = lead === "Expires" ? "Expired" : "expired";
  if (days < 0)
    return (
      <div className="owner-bad">
        {expired} {formatDate(expiry)}
      </div>
    );
  if (days <= 30)
    return (
      <div className="owner-warn">
        {lead} {inDays(days)}
      </div>
    );
  return (
    <div className="name-sub">
      {lead} {formatDate(expiry)}
    </div>
  );
}

/** For an identity that holds no credential Ilune knows of. */
function NoCredentials({ identity }: { identity: IdentitySummary }) {
  if (identity.unverified) return <span className="nm">Unknown</span>;
  return (
    <span className="dim">
      {identity.kind === "entra.managed_identity"
        ? "Signs in through Azure, no stored credential"
        : "None"}
    </span>
  );
}

function CredentialsCell({ identity }: { identity: IdentitySummary }) {
  if (identity.entry !== undefined) {
    const { expiry } = identity.entry;
    if (expiry === "none") {
      // Only a secret with no end date is a finding. A key or certificate without one is not.
      const warn = identity.entry.class === "secret";
      return <span className={warn ? "owner-warn" : undefined}>Never expires</span>;
    }
    if (expiry === "unknown") return <span className="nm">Unknown</span>;
    return expiryNote(expiry, "Expires");
  }
  const { count, nearest_expiry: nearest } = identity.credentials;
  if (count === 0) return <NoCredentials identity={identity} />;
  return (
    <>
      {counted(count, !identity.unverified, plural(count, "credential"))}
      {nearest === undefined ? null : expiryNote(nearest)}
    </>
  );
}

function UsedCell({ identity }: { identity: IdentitySummary }) {
  if (!identity.usage.known) return <span className="nm">{LAST_USE_UNKNOWN}</span>;
  const last = identity.usage.last_used_at;
  const text = last === undefined ? "No use in the source's window" : daysAgo(last);
  return identity.use === "stale" ? <span className="owner-warn">{text}</span> : <>{text}</>;
}

function Unflagged({ identity }: { identity: IdentitySummary }) {
  const notRun = useChecksNotRun()([identity]);
  if (notRun === undefined) return "…";
  return notRun.length === 0 ? "Nothing flagged" : NOT_ALL_RUN;
}

function AttentionCell({ identity }: { identity: IdentitySummary }) {
  if (identity.presence === "absent") {
    return <span className="absent-tag">Absent: no longer in the source</span>;
  }
  const { severity, checks, count } = identity.issues;
  if (severity === "none" || checks.length === 0) {
    return (
      <span className="sev low">
        <SeverityMark severity="none" className="mark" />
        <Unflagged identity={identity} />
      </span>
    );
  }
  const first = checks[0];
  const extra = count - 1;
  return (
    <>
      <span className={`sev ${severity}`}>
        <SeverityMark severity={severity} className="mark" />
        {severity[0]?.toUpperCase() + severity.slice(1)}
      </span>
      <span className="issue">
        {first === undefined ? "" : CHECKS[first].text}
        {extra > 0 ? <span className="more"> and {extra} more</span> : null}
      </span>
    </>
  );
}

/**
 * Whether the row should handle a click. It does not if the click:
 * - is on a link or button
 * - ends a text selection
 * - has a modifier key, which asks for a new tab or window that only the name's link can give
 */
function leftToTheRow(event: MouseEvent<HTMLTableRowElement>): boolean {
  if (event.target instanceof Element && event.target.closest("a, button") !== null) return false;
  if ((window.getSelection()?.toString() ?? "") !== "") return false;
  return !modified(event);
}

const modified = (event: MouseEvent) =>
  event.ctrlKey || event.metaKey || event.shiftKey || event.altKey;

function Row(props: { identity: IdentitySummary; source: SourceInfo | undefined }) {
  const { identity, source } = props;
  const integration = source?.integration ?? "";
  const navigate = useNavigate();
  const path = `/identities/${identity.object_id}`;
  // A pointer click anywhere on the row opens the identity. Keyboard users use the name's link.
  const open = (event: MouseEvent<HTMLTableRowElement>) => {
    if (!leftToTheRow(event)) return;
    void navigate(path);
  };
  return (
    <tr className={identity.presence === "absent" ? "absent rowlink" : "rowlink"} onClick={open}>
      <td className="c-name">
        <div className="name">
          <Link to={path}>{identity.display_name || identity.key}</Link>
        </div>
        {identity.unverified ? (
          <div className="unv">Some records not verified in the last scan</div>
        ) : null}
      </td>
      <td className="c-src">
        <span className="src">
          <SourceMark integration={integration} className="mark" />
          {integrationLabel(integration)}
        </span>
        {source?.shared ? <span className="src-sub">{source.name}</span> : null}
      </td>
      <td className="c-type">{kindLabel(identity.kind)}</td>
      <td className="c-owner">
        <OwnersCell identity={identity} />
      </td>
      <td className="c-cred">
        <CredentialsCell identity={identity} />
      </td>
      <td className="c-used">
        <UsedCell identity={identity} />
      </td>
      <td className="c-sev">
        <AttentionCell identity={identity} />
      </td>
    </tr>
  );
}

const COLUMNS: readonly { label: string; sort?: Sort }[] = [
  { label: "Name", sort: "name" },
  { label: "Integration", sort: "source" },
  { label: "Type", sort: "type" },
  { label: "Owners", sort: "owner" },
  { label: "Credentials" },
  { label: "Last used", sort: "last_used" },
  { label: "Needs attention", sort: "attention" },
];

function Header(props: { ordering: Ordering; onSort: (sort: Sort) => void }) {
  const ariaSort = (sort: Sort | undefined): "ascending" | "descending" | undefined => {
    if (sort !== props.ordering.sort) return undefined;
    return props.ordering.order === "asc" ? "ascending" : "descending";
  };
  return (
    <thead>
      <tr>
        {COLUMNS.map((column) => (
          <th key={column.label} scope="col" className="caps" aria-sort={ariaSort(column.sort)}>
            {column.sort === undefined ? (
              column.label
            ) : (
              <button type="button" onClick={() => column.sort && props.onSort(column.sort)}>
                {column.label}
              </button>
            )}
          </th>
        ))}
      </tr>
    </thead>
  );
}

/** One row for each identity or secret-store entry, in the requested order. */
export function IdentityTable(props: {
  rows: IdentitySummary[];
  sources: Map<string, SourceInfo>;
  ordering: Ordering;
  onSort: (sort: Sort) => void;
  empty: ReactNode;
}) {
  return (
    <div className="neatline">
      <div className="neatline-inner">
        <table>
          <Header ordering={props.ordering} onSort={props.onSort} />
          <tbody>
            {props.rows.length === 0 ? (
              <tr>
                <td colSpan={COLUMNS.length} className="empty">
                  {props.empty}
                </td>
              </tr>
            ) : (
              props.rows.map((identity) => (
                <Row
                  key={`${identity.source_id} ${identity.record_type} ${identity.key}`}
                  identity={identity}
                  source={props.sources.get(identity.source_id)}
                />
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** A click on a new column uses its default order. A second click reverses it. */
export function nextOrdering(current: Ordering, sort: Sort, defaultOrder: (s: Sort) => Order) {
  if (current.sort !== sort) return { sort, order: defaultOrder(sort) };
  return { sort, order: current.order === "asc" ? ("desc" as const) : ("asc" as const) };
}
