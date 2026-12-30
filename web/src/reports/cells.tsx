import type { ReactNode } from "react";
import { Link } from "react-router";

import { formatDate } from "@/identities/format";
import { CHECKS, type CheckId, LAST_USE_UNKNOWN, kindLabel } from "@/identities/vocabulary";
import type { RowRef } from "@/reports/sections";
import { SourceMark } from "@/shell/SourceMark";
import { StateLabel } from "@/sources/parts";
import { REASONS, areaLabel } from "@/sources/vocabulary";

/**
 * Each source's integration by source ID, for its mark. A source Ilune cannot match shows without
 * one.
 */
export type Integrations = Map<string, string>;

/** What a cell needs besides its own value. */
export interface CellContext {
  integrations: Integrations;
  /** The row's source, used for marks and area labels, and the page of its object. */
  ref: RowRef;
  /** Another cell of the same row, by column name. Empty if the report has no such column. */
  cell: (name: string) => string;
  /** The row's key, when it shows under this cell's name. */
  key?: string;
}

/** Links to the page of the row's object. Without an object, only the content shows. */
function ObjectLink({ objectId, children }: { objectId: string | undefined; children: ReactNode }) {
  if (objectId === undefined) return children;
  return (
    <Link className="plink" to={`/identities/${objectId}`}>
      {children}
    </Link>
  );
}

/** A name with its key under it. A record that the source gave no name shows only its key. */
function Named(props: { name: string; recordKey: string; objectId: string | undefined }) {
  if (props.name === "") {
    return (
      <ObjectLink objectId={props.objectId}>
        <code className="report-key">{props.recordKey}</code>
      </ObjectLink>
    );
  }
  return (
    <>
      <ObjectLink objectId={props.objectId}>{props.name}</ObjectLink>
      <code className="report-key sub">{props.recordKey}</code>
    </>
  );
}

const HEADINGS: Record<string, string> = {
  source: "Source",
  record_type: "Record",
  key: "Key",
  kind: "Kind",
  name: "Name",
  holder: "Held by",
  expiry: "Expires",
  created_at: "Created",
  status: "State",
  issue: "Issue",
  last_used_at: "Last used",
  origin: "Origin",
  grant: "Grant",
  target: "Target",
  target_name: "Target name",
  grant_source: "Grant source",
  at: "When",
  event: "Change",
  detail: "Changed fields",
  coverage_key: "Area",
  coverage_event: "Read",
  coverage_detail: "Why",
  coverage_at: "Scan finished",
};

/** A column's heading. A column Ilune does not know yet shows its API name. */
export function heading(name: string): string {
  return HEADINGS[name] ?? name;
}

function sentence(value: string): string {
  const words = value.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function notRecorded(): ReactNode {
  return <span className="muted">Not recorded</span>;
}

function date(value: string): ReactNode {
  const time = Date.parse(value);
  return Number.isNaN(time) ? value : <time dateTime={value}>{formatDate(value)}</time>;
}

function expiry(value: string): ReactNode {
  return value === "none" ? <span className="nm">No expiry</span> : date(value);
}

function status(value: string): ReactNode {
  return (
    <StateLabel tone={value.includes("expired") ? "bad" : "warn"}>{sentence(value)}</StateLabel>
  );
}

function issue(value: string): ReactNode {
  if (value === "usage_not_measured") return <span className="nm">{LAST_USE_UNKNOWN}</span>;
  return CHECKS[value as CheckId]?.text ?? value;
}

const ORIGINS: Record<string, string> = {
  internal: "Internal",
  third_party: "Third party",
  platform: "Platform",
  unknown: "Unknown",
};

const UNIT_STATES: Record<string, ReturnType<typeof StateLabel>> = {
  partial: <StateLabel tone="warn">Partly read</StateLabel>,
  failed: <StateLabel tone="bad">Failed</StateLabel>,
  skipped: <StateLabel tone="warn">Skipped</StateLabel>,
};

function source(value: string, context: CellContext): ReactNode {
  const integration = context.integrations.get(context.ref.source_id ?? "");
  return (
    <span className="src">
      {integration === undefined ? null : <SourceMark integration={integration} className="mark" />}
      {value}
    </span>
  );
}

/**
 * Shows a coverage unit as its area's name, with the instance it covers under it. For example,
 * "vaults/<subscription>" reads as Key vaults, with the subscription below.
 */
function area(unit: string, context: CellContext): ReactNode {
  const integration = context.integrations.get(context.ref.source_id ?? "") ?? "";
  const cut = unit.indexOf("/");
  if (cut === -1) return areaLabel(integration, unit);
  return (
    <>
      {areaLabel(integration, unit.slice(0, cut))}
      <code className="report-key sub">{unit.slice(cut + 1)}</code>
    </>
  );
}

type Render = (value: string, context: CellContext) => ReactNode;

const RENDERS: Record<string, Render> = {
  source,
  record_type: sentence,
  key: (value, context) => (
    <ObjectLink objectId={context.ref.object_id}>
      <code>{value}</code>
    </ObjectLink>
  ),
  holder: (value) => <code>{value}</code>,
  target: (value) => <code>{value}</code>,
  kind: (value) => sentence(kindLabel(value)),
  expiry,
  created_at: date,
  last_used_at: date,
  at: date,
  coverage_at: date,
  status,
  issue,
  origin: (value) => ORIGINS[value] ?? value,
  event: sentence,
  coverage_key: area,
  coverage_event: (value) => UNIT_STATES[value] ?? value,
  coverage_detail: (value) => REASONS[value]?.why ?? value,
};

/**
 * Text for an empty cell in columns where empty does not mean that the source left the value
 * out.
 */
const EMPTY: Record<string, string> = {
  detail: "–",
  coverage_detail: "No reason given",
};

/**
 * The API fills the last use only for a stale issue. There, empty means the source recorded no
 * use in the identity's lifetime. The row of an ownership issue leaves it out.
 */
function emptyText(name: string, context: CellContext): string | undefined {
  if (name !== "last_used_at") return EMPTY[name];
  return context.cell("issue") === "stale" ? "No use recorded" : "Not in this report";
}

export function Cell(props: { name: string; value: string; context: CellContext }) {
  const { key } = props.context;
  if (key !== undefined) {
    return <Named name={props.value} recordKey={key} objectId={props.context.ref.object_id} />;
  }
  if (props.value === "") {
    const empty = emptyText(props.name, props.context);
    return empty === undefined ? notRecorded() : <span className="muted">{empty}</span>;
  }
  const render = RENDERS[props.name];
  return render === undefined ? props.value : render(props.value, props.context);
}
