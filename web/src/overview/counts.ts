import type { components } from "@/api/schema";
import { DAY_MS } from "@/identities/format";

export type DailyCounts = components["schemas"]["DailyCounts"];

/** The counts in the daily rows, added up over sources. */
export type Measure =
  | "identities"
  | "high"
  | "medium"
  | "low"
  | "privileged"
  | "agents"
  | "external";

type Totals = Record<Measure, number>;

/** What the sources held on one day. */
export interface Snapshot {
  totals: Totals;
  /** Sources with no row on or before the day, so nothing is known about them then. */
  missing: string[];
  /** True if any row used was rebuilt from history, not recorded on its day. */
  backfilled: boolean;
}

const MEASURES: readonly Measure[] = [
  "identities",
  "high",
  "medium",
  "low",
  "privileged",
  "agents",
  "external",
];

/**
 * A rebuilt row takes these measures from the identities as they are now, not as they were then.
 */
const REBUILT_FROM_NOW: ReadonlySet<Measure> = new Set(["privileged", "agents", "external"]);

/** A UTC day as the API writes it, such as "2026-11-19". */
export function utcDay(at: Date): string {
  return at.toISOString().slice(0, 10);
}

export function daysBefore(day: string, days: number): string {
  return utcDay(new Date(Date.parse(`${day}T00:00:00Z`) - days * DAY_MS));
}

function zero(): Totals {
  return { identities: 0, high: 0, medium: 0, low: 0, privileged: 0, agents: 0, external: 0 };
}

/**
 * Each source's latest row on or before a day. A source is not evaluated every day, so a day
 * without a row keeps the counts of the latest earlier day.
 */
export function latestRows(rows: DailyCounts[], day: string): Map<string, DailyCounts> {
  const latest = new Map<string, DailyCounts>();
  for (const row of rows) {
    if (row.day > day) continue;
    const kept = latest.get(row.source_id);
    if (kept === undefined || row.day >= kept.day) latest.set(row.source_id, row);
  }
  return latest;
}

/** The sources' counts on a day, added up. */
export function snapshotOn(rows: DailyCounts[], sourceIds: string[], day: string): Snapshot {
  const latest = latestRows(rows, day);
  const totals = zero();
  const missing: string[] = [];
  let backfilled = false;
  for (const id of sourceIds) {
    const row = latest.get(id);
    if (row === undefined) {
      missing.push(id);
      continue;
    }
    backfilled ||= row.backfilled;
    for (const measure of MEASURES) totals[measure] += row[measure];
  }
  return { totals, missing, backfilled };
}

/** A change over the week, or why it cannot be told. */
export type Change = { known: true; by: number } | { known: false; why: string };

/**
 * How much a measure changed since the earlier snapshot. It is unknown if a source counted now
 * has no counts from then, or if the earlier count was rebuilt from history with later values.
 */
export function changeOf(
  measure: Measure,
  now: Snapshot,
  then: Snapshot,
  names: (ids: string[]) => string,
): Change {
  if (then.missing.length > 0) {
    return { known: false, why: `no counts from 7 days ago for ${names(then.missing)}` };
  }
  if (then.backfilled && REBUILT_FROM_NOW.has(measure)) {
    return {
      known: false,
      why: "the counts from 7 days ago were rebuilt from history with later values",
    };
  }
  return { known: true, by: now.totals[measure] - then.totals[measure] };
}

export interface Point {
  day: string;
  values: number[];
}

/**
 * The days from `first` to `last`, each with the sources' counts as they stood then. Days
 * before any source had counts are left out, so the chart starts at the first scan.
 */
export function series(
  rows: DailyCounts[],
  sourceIds: string[],
  range: { first: string; last: string },
  pick: (latest: Map<string, DailyCounts>) => number[],
): Point[] {
  const points: Point[] = [];
  const wanted = new Set(sourceIds);
  const kept = rows.filter((row) => wanted.has(row.source_id));
  for (let day = range.first; day <= range.last; day = daysBefore(day, -1)) {
    const latest = latestRows(kept, day);
    if (latest.size === 0) continue;
    points.push({ day, values: pick(latest) });
  }
  return points;
}
