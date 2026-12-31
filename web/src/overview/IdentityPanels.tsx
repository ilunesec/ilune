import { Link } from "react-router";

import type { components } from "@/api/schema";
import { counted, plural } from "@/identities/format";
import { CHECKS, LAST_USE_UNKNOWN, kindLabel } from "@/identities/vocabulary";
import { ownerStatesRead } from "@/overview/CoverageNote";
import { type DailyCounts, latestRows } from "@/overview/counts";
import { type Loadable, Panel, Tile, Unloaded, identitiesLink } from "@/overview/panels";
import { SeverityMark } from "@/shell/icons";
import { SourceMark } from "@/shell/SourceMark";

type Facets = components["schemas"]["IdentityFacets"];
type IdentityPage = components["schemas"]["IdentityPage"];
type IdentityCounts = components["schemas"]["IdentitySummaryCounts"];
type Source = components["schemas"]["Source"];
type Health = components["schemas"]["Health"];

type Tone = "good" | "warn" | "bad";

const OWNERSHIP: readonly { state: string; label: string; tone: Tone }[] = [
  { state: "has", label: "Has an owner", tone: "good" },
  { state: "none", label: "Orphaned: no owner", tone: "warn" },
  { state: "gone", label: "Orphaned: owner removed", tone: "bad" },
  { state: "disabled", label: "Owner disabled", tone: "bad" },
];

interface Segment {
  state: string;
  label: string;
  tone: Tone;
  count: number;
  /** What the key shows in place of the count, when the count may be short. */
  text?: string;
}

const RADIUS = 52;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;
/** The space between arcs, so two arcs in one colour still read as two. */
const ARC_GAP = 2;
/** The shortest arc drawn, so a state with a few identities among thousands stays visible. */
const MIN_ARC = 2;

/**
 * Places each segment's arc on the ring, in order from the top. A share too small to see gets
 * the shortest arc and a gap. The larger shares split the rest, so arcs never overlap. A single
 * arc closes the ring without a gap.
 */
function arcsOf(segments: Segment[], total: number) {
  const drawn = segments.filter((segment) => segment.count > 0);
  const least = MIN_ARC + ARC_GAP;
  const isSmall = (segment: Segment) => (segment.count / total) * CIRCUMFERENCE < least;
  const small = drawn.filter(isSmall);
  const largeCount = drawn.reduce((sum, item) => (isSmall(item) ? sum : sum + item.count), 0);
  const room = CIRCUMFERENCE - small.length * least;
  const gap = drawn.length === 1 ? 0 : ARC_GAP;
  const arcs: { segment: Segment; start: number; length: number }[] = [];
  let start = 0;
  for (const segment of drawn) {
    const span = isSmall(segment) ? least : (segment.count / largeCount) * room;
    arcs.push({ segment, start, length: span - gap });
    start += span;
  }
  return arcs;
}

function DonutArcs({ segments }: { segments: Segment[] }) {
  const total = segments.reduce((sum, segment) => sum + segment.count, 0);
  if (total === 0) return <circle className="track" r={RADIUS} cx="70" cy="70" />;
  return arcsOf(segments, total).map(({ segment, start, length }) => (
    <circle
      key={segment.state}
      className={`arc ${segment.tone}`}
      data-state={segment.state}
      r={RADIUS}
      cx="70"
      cy="70"
      strokeDasharray={`${length} ${CIRCUMFERENCE - length}`}
      strokeDashoffset={-start}
    />
  ));
}

/** Orphaned means no owner, or every owner removed. A disabled owner still owns the identity. */
const ORPHANED = new Set(["none", "gone"]);

/**
 * The key beside the ring shows every count as text with a link, so nothing has to be read from
 * the chart.
 */
function OwnershipDonut({ segments }: { segments: Segment[] }) {
  const orphaned = segments
    .filter((segment) => ORPHANED.has(segment.state))
    .reduce((sum, segment) => sum + segment.count, 0)
    .toLocaleString("en-GB");
  return (
    <div className="donut">
      <svg viewBox="0 0 140 140" aria-hidden="true">
        <g transform="rotate(-90 70 70)">
          <DonutArcs segments={segments} />
        </g>
        {/* Past five characters the number would run into the ring at full size. */}
        <text x="70" y="68" textAnchor="middle" className={orphaned.length > 5 ? "dn long" : "dn"}>
          {orphaned}
        </text>
        <text x="70" y="88" textAnchor="middle" className="ds">
          orphaned
        </text>
      </svg>
      <div>
        <p className="visually-hidden">{orphaned} orphaned.</p>
        <ul className="dkey">
          {segments.map((segment) => (
            <li key={segment.state}>
              <Link to={identitiesLink({ owner_state: segment.state })}>
                <i className={`sw ${segment.tone}`} aria-hidden="true" />
                <span>{segment.label}</span>{" "}
                <b>{segment.text ?? segment.count.toLocaleString("en-GB")}</b>
              </Link>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

/** Owners Ilune cannot tell are disabled are missing from that count, and only from that one. */
function segmentOf(
  entry: (typeof OWNERSHIP)[number],
  counts: Record<string, number>,
  complete: boolean,
): Segment {
  const count = counts[entry.state] ?? 0;
  if (entry.state !== "disabled") return { ...entry, count };
  return { ...entry, count, text: counted(count, complete) };
}

/** Present identities by owner state. "Not recorded" is shown apart, because it is not orphaned. */
export function OwnershipPanel(props: { facets: Loadable<Facets>; health: Health | undefined }) {
  const { facets } = props;
  const counts = facets.data?.owner_state;
  const complete = ownerStatesRead(props.health);
  const unrecorded = counts?.["not_recorded"] ?? 0;
  return (
    <Panel span={4} title="Ownership">
      <Unloaded query={facets} what="who owns the identities" />
      {counts === undefined ? null : (
        <>
          {/* The facets leave out a state with no identities, so a missing one is zero. */}
          <OwnershipDonut segments={OWNERSHIP.map((entry) => segmentOf(entry, counts, complete))} />
          {unrecorded === 0 ? null : (
            <p className="tnote">
              <Link to={identitiesLink({ owner_state: "not_recorded" })}>
                {plural(unrecorded, "more identity", "more identities")}
              </Link>{" "}
              come from sources that do not record owners for their kind.
            </p>
          )}
        </>
      )}
    </Panel>
  );
}

/** Present identities by use. Use that was not measured is never counted as stale. */
export function UsePanel({ facets }: { facets: Loadable<Facets> }) {
  const counts = facets.data?.use;
  return (
    <Panel span={4} title="Use in the last 90 days">
      <Unloaded query={facets} what="when the identities were last used" />
      {counts === undefined ? null : (
        <>
          <div className="tiles t3">
            <Tile
              count={counts["stale"] ?? 0}
              label="Stale: not used"
              tone="me"
              to={identitiesLink({ use: "stale" })}
            />
            <Tile
              count={counts["recent"] ?? 0}
              label="Used"
              to={identitiesLink({ use: "recent" })}
            />
            <Tile
              count={counts["not_measured"] ?? 0}
              label={LAST_USE_UNKNOWN}
              to={identitiesLink({ use: "not_measured" })}
            />
          </div>
          <p className="tnote">
            Last use unknown: Ilune cannot tell when these were last used, so they are never counted
            as stale.
          </p>
        </>
      )}
    </Panel>
  );
}

function sourceOf(sources: Source[] | undefined, id: string): Source | undefined {
  return sources?.find((source) => source.id === id);
}

export function AttentionPanel(props: {
  page: Loadable<IdentityPage>;
  sources: Source[] | undefined;
}) {
  const items = props.page.data?.identities;
  return (
    <Panel
      span={7}
      title="Identities needing attention"
      more={{ to: identitiesLink(), text: "All identities" }}
    >
      <Unloaded query={props.page} what="the identities needing attention" />
      {items === undefined ? null : items.length === 0 ? (
        <p className="muted">No identity has a high or medium finding open.</p>
      ) : (
        <table className="mini">
          <thead>
            <tr>
              <th>Identity</th>
              <th className="kind-col">Type</th>
              <th>Findings</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <AttentionRow
                key={`${item.source_id}/${item.key}`}
                item={item}
                source={sourceOf(props.sources, item.source_id)}
              />
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

function AttentionRow(props: {
  item: IdentityPage["identities"][number];
  source: Source | undefined;
}) {
  const { item, source } = props;
  const severity = item.issues.severity === "none" ? "low" : item.issues.severity;
  const first = item.issues.checks[0];
  return (
    <tr>
      <td>
        <span className="src">
          {source === undefined ? null : <SourceMark integration={source.integration} />}
          <Link to={`/identities/${item.object_id}`}>{item.display_name || item.key}</Link>
        </span>
      </td>
      <td className="kind-col">
        <span className="chip">{kindLabel(item.kind)}</span>
      </td>
      <td>
        <span className={`sev ${severity}`}>
          <SeverityMark severity={severity} className="mark" />
          {first === undefined ? severity : CHECKS[first].text}
        </span>
        {item.issues.count > 1 ? (
          <span className="muted"> and {item.issues.count - 1} more</span>
        ) : null}
      </td>
    </tr>
  );
}

/** One bar per value, scaled to the largest. */
function RankRows({ rows }: { rows: { label: string; count: number }[] }) {
  const max = Math.max(1, ...rows.map((row) => row.count));
  return rows.map((row) => (
    <div className="rank" key={row.label}>
      <span className="lbl">{row.label}</span>
      <span className="bar" aria-hidden="true">
        <i style={{ width: `${Math.max(2, (row.count / max) * 100)}%` }} />
      </span>
      <span className="num">{row.count.toLocaleString("en-GB")}</span>
    </div>
  ));
}

/** Present identities by kind, most first. */
export function ByTypePanel({ counts }: { counts: Loadable<IdentityCounts> }) {
  const byKind = counts.data?.by_kind;
  const rows = Object.entries(byKind ?? {})
    .map(([kind, count]) => ({ label: kindLabel(kind), count }))
    .filter((row) => row.count > 0)
    .toSorted((a, b) => b.count - a.count);
  return (
    <Panel span={7} title="By type">
      <Unloaded query={counts} what="the identities by type" />
      {byKind === undefined ? null : rows.length === 0 ? (
        <p className="muted">No identities yet.</p>
      ) : (
        <RankRows rows={rows} />
      )}
    </Panel>
  );
}

function SourceBar({ row, max }: { row: DailyCounts; max: number }) {
  const flagged = row.high + row.medium;
  const width = (count: number) => `${(count / max) * 100}%`;
  return (
    <span className="cbar" aria-hidden="true">
      <i style={{ width: width(row.high), background: "var(--high)" }} />
      <i style={{ width: width(row.medium), background: "var(--medium)" }} />
      <i style={{ width: width(row.identities - flagged), background: "var(--chart-good)" }} />
    </span>
  );
}

/** Each source's identities as last counted, with how many have high or medium findings. */
export function BySourcePanel(props: {
  daily: Loadable<DailyCounts[]>;
  sources: Loadable<Source[]>;
  today: string;
}) {
  const rows = props.daily.data;
  const sources = props.sources.data;
  const latest = rows === undefined ? undefined : latestRows(rows, props.today);
  const max = Math.max(1, ...[...(latest?.values() ?? [])].map((row) => row.identities));
  return (
    <Panel span={12} title="By source">
      <Unloaded query={props.daily} what="the daily counts" />
      <Unloaded query={props.sources} what="the sources" />
      {latest === undefined || sources === undefined ? null : (
        <>
          <div className="lgnd">
            <span>
              <i className="sw" style={{ background: "var(--high)" }} />
              High
            </span>
            <span>
              <i className="sw" style={{ background: "var(--medium)" }} />
              Medium
            </span>
            <span>
              <i className="sw" style={{ background: "var(--chart-good)" }} />
              Low or nothing flagged
            </span>
          </div>
          {sources.map((source) => (
            <SourceRow key={source.id} source={source} row={latest.get(source.id)} max={max} />
          ))}
        </>
      )}
    </Panel>
  );
}

function SourceRow(props: { source: Source; row: DailyCounts | undefined; max: number }) {
  const { source, row } = props;
  const mark = <SourceMark integration={source.integration} size={18} />;
  if (row === undefined) {
    return (
      <div className="crow">
        {mark}
        <span className="hn">{source.name}</span>
        <span className="muted span-rest">No counted scan in the last 90 days</span>
      </div>
    );
  }
  const label =
    `${source.name}: ${plural(row.identities, "identity", "identities")}, ` +
    `${row.high} with high findings, ${row.medium} with medium`;
  return (
    <Link
      className="crow"
      to={identitiesLink({ source_id: source.id })}
      aria-label={label}
      title={label}
    >
      {mark}
      <span className="hn">{source.name}</span>
      <SourceBar row={row} max={props.max} />
      <b>{row.identities.toLocaleString("en-GB")}</b>
      <span className="muted pv">{row.privileged.toLocaleString("en-GB")} privileged</span>
    </Link>
  );
}
