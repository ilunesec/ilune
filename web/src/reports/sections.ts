import type { components } from "@/api/schema";
import { DAY_MS } from "@/identities/format";
import { LAST_USE_UNKNOWN } from "@/identities/vocabulary";

export type ReportName = components["schemas"]["ReportName"];
export type Report = components["schemas"]["Report"];

/** A report view shows this many rows. The CSV has the rest. */
export const SHOWN_ROWS = 25;

/** The windows the credential expiry report offers. Each one is sent as window_days. */
export const EXPIRY_WINDOWS = [30, 60, 90] as const;
export type ExpiryWindow = (typeof EXPIRY_WINDOWS)[number];

/** The periods the changes report offers. Each one sets `since`. */
export const PERIODS = [
  ["today", "Today"],
  ["7", "Last 7 days"],
  ["30", "Last 30 days"],
  ["90", "Last 90 days"],
] as const;
export type Period = (typeof PERIODS)[number][0];

/** When a period starts. Today starts at midnight UTC, because Ilune shows every date in UTC. */
export function sinceOf(period: Period, now: Date): string {
  if (period === "today") {
    const midnight = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    return new Date(midnight).toISOString();
  }
  return new Date(now.getTime() - Number(period) * DAY_MS).toISOString();
}

/** A column of a section: where its cell is in the report's row, and how to show it. */
interface Column {
  index: number;
  /** The report's column name, or another name to show it differently in this section. */
  name: string;
  /** Where the row's key is, when it shows under this cell instead of in a column. */
  keyIndex?: number;
}

/** One table of a report view. A report shows one or more. */
export interface Section {
  id: string;
  /** The first section has no heading, because the report's title is above it. */
  title?: string;
  text?: string;
  /** What the table says when it has no rows. */
  empty?: string;
  /** True for a list of what was not read or not measured. Ilune marks it with stipple. */
  unread?: boolean;
  columns: Column[];
  rows: string[][];
}

function columnsOf(report: Report, names: string[]): Column[] {
  const columns: Column[] = [];
  for (const name of names) {
    const index = report.columns.indexOf(name);
    if (index >= 0) columns.push({ index, name });
  }
  return columns;
}

/**
 * All the report's columns except those left out. A key next to a name shows under it, so the
 * plain name leads and the long key needs no column.
 */
function allColumns(report: Report, except: string[] = []): Column[] {
  const keyIndex = report.columns.indexOf("key");
  const merged = keyIndex >= 0 && report.columns.includes("name");
  const names = report.columns.filter(
    (name) => !except.includes(name) && !(merged && name === "key"),
  );
  return columnsOf(report, names).map((column) =>
    merged && column.name === "name" ? { ...column, keyIndex } : column,
  );
}

function cell(report: Report, row: string[], name: string): string {
  const index = report.columns.indexOf(name);
  return index < 0 ? "" : (row[index] ?? "");
}

function staleAndOrphaned(report: Report): Section[] {
  const notMeasured = (row: string[]) => cell(report, row, "issue") === "usage_not_measured";
  return [
    {
      id: "main",
      columns: allColumns(report),
      rows: report.rows.filter((row) => !notMeasured(row)),
    },
    {
      id: "not-measured",
      title: LAST_USE_UNKNOWN,
      text: "Ilune cannot tell whether these are stale, so they are never counted as stale.",
      unread: true,
      columns: allColumns(report, ["issue", "last_used_at"]),
      rows: report.rows.filter(notMeasured),
    },
  ];
}

/**
 * Shows privileged grants known only from an earlier read separately. The latest scan of their
 * area did not send them again, so they may be out of date.
 */
function privileged(report: Report): Section[] {
  const earlier = (row: string[]) => cell(report, row, "earlier_read") === "true";
  const columns = allColumns(report, ["earlier_read"]);
  const current = report.rows.filter((row) => !earlier(row));
  return [
    {
      id: "main",
      columns,
      rows: current,
      ...(current.length < report.rows.length
        ? { empty: "Every privileged grant here is from an earlier read; see below." }
        : {}),
    },
    {
      id: "earlier-read",
      title: "From an earlier read",
      text:
        "The latest scan of these grants' areas did not send them again, so they come from " +
        "an earlier scan and may no longer hold.",
      empty: "No privileged grant is from an earlier read.",
      unread: true,
      columns,
      rows: report.rows.filter(earlier),
    },
  ];
}

function changesAndCoverage(report: Report): Section[] {
  const inSection = (name: string) => (row: string[]) => cell(report, row, "section") === name;
  const coverage = columnsOf(report, ["source", "key", "event", "detail", "at"]).map((column) =>
    column.name === "source" ? column : { ...column, name: `coverage_${column.name}` },
  );
  return [
    {
      id: "main",
      columns: allColumns(report, ["section"]),
      rows: report.rows.filter(inSection("change")),
    },
    {
      id: "coverage",
      title: "Areas not read completely in the latest scans",
      text: "Nothing in these areas is marked absent until a scan reads them completely.",
      empty: "No finished latest scan reported an area as not read completely.",
      unread: true,
      columns: coverage,
      rows: report.rows.filter(inSection("coverage")),
    },
  ];
}

/** A report split into the tables its view shows. */
export function sectionsOf(report: Report): Section[] {
  switch (report.name) {
    case "stale_and_orphaned":
      return staleAndOrphaned(report);
    case "privileged":
      return privileged(report);
    case "changes_and_coverage":
      return changesAndCoverage(report);
    // A report this release does not know yet, from a newer control plane, shows as it comes.
    default:
      return [{ id: "main", columns: allColumns(report), rows: report.rows }];
  }
}

export function rowCount(sections: Section[]): number {
  return sections.reduce((total, section) => total + section.rows.length, 0);
}

/**
 * What a row is about: its source and the object whose page shows it. A row without a ref has
 * neither.
 */
export type RowRef = Partial<components["schemas"]["ReportRowRef"]>;

const refsByReport = new WeakMap<Report, Map<string[], RowRef>>();

/**
 * The API gives the refs in a list beside the rows. Sections keep the row arrays themselves, so
 * a row finds its ref wherever a section put it.
 */
export function refOf(report: Report, row: string[]): RowRef {
  let refs = refsByReport.get(report);
  if (refs === undefined) {
    const list = report.row_refs ?? [];
    refs = new Map(report.rows.map((each, index) => [each, list[index] ?? {}]));
    refsByReport.set(report, refs);
  }
  return refs.get(row) ?? {};
}

export interface RowSource {
  id: string | undefined;
  name: string;
}

/**
 * The sources of a report's rows, in the order they first appear. Sources that only recorded a
 * grant come last. The rows name them, and the report's coverage gives their IDs.
 */
export function sourcesOf(report: Report, sections: Section[]): RowSource[] {
  const rows = sections.flatMap((section) => section.rows);
  const sources = new Map<string, RowSource>();
  const add = (id: string | undefined, name: string) => {
    if (name !== "" && !sources.has(id ?? name)) sources.set(id ?? name, { id, name });
  };
  for (const row of rows) add(refOf(report, row).source_id, cell(report, row, "source"));
  const ids = new Map(report.coverage?.map((each) => [each.source, each.source_id]));
  for (const row of rows) {
    const name = cell(report, row, "grant_source");
    add(ids.get(name), name);
  }
  return [...sources.values()];
}
