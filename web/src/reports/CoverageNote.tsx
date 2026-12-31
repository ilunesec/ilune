import type { UseQueryResult } from "@tanstack/react-query";

import type { components } from "@/api/schema";
import { ownerGap } from "@/overview/CoverageNote";
import type { Report } from "@/reports/sections";
import { SourceMark } from "@/shell/SourceMark";
import { heldGap, joinGaps, runGap } from "@/sources/coverage";
import { areaList } from "@/sources/vocabulary";

type ReportCoverage = components["schemas"]["ReportCoverage"];

/** A source whose rows a report may miss, or show as they were last read, and why. */
interface Gap {
  source: ReportCoverage;
  why: string;
}

/**
 * Says why a source's rows may be missing or out of date. A scan that failed or has not finished
 * tells nothing about what it read, and the areas kept from earlier scans may be out of date.
 */
function readGap(source: ReportCoverage): string | undefined {
  return runGap(source.latest_run) ?? areasGap(source);
}

/** Says which areas a finished scan did not read, and whether Ilune knows the list of areas. */
function areasGap(source: ReportCoverage): string | undefined {
  return joinGaps([
    // Without the integration's list of areas, Ilune cannot say every area was read.
    source.areas_known ? undefined : "which areas were read is unknown",
    source.areas_not_read.length > 0
      ? areaList(source.integration, source.areas_not_read)
      : undefined,
  ]);
}

/**
 * Says why a source's rows may be missing. The control plane's `complete` flag decides, apart
 * from unread owners' account states, which it does not cover.
 */
function gapOf(source: ReportCoverage): string | undefined {
  const owners = ownerGap(source.owner_states_unread);
  if (source.complete) return owners;
  const why = joinGaps([readGap(source), heldGap(source.integration, source.held_units)]);
  return joinGaps([why ?? "not complete", owners]);
}

/** Each source any report has a gap for, once, with every reason a report gave. */
function gapsOf(reports: Report[]): Gap[] {
  const gaps = new Map<string, { source: ReportCoverage; reasons: Set<string> }>();
  for (const source of reports.flatMap((report) => report.coverage ?? [])) {
    const why = gapOf(source);
    if (why === undefined) continue;
    const known = gaps.get(source.source_id) ?? { source, reasons: new Set<string>() };
    known.reasons.add(why);
    gaps.set(source.source_id, known);
  }
  return [...gaps.values()].map(({ source, reasons }) => ({
    source,
    why: [...reasons].join("; "),
  }));
}

/**
 * Each source's integration by source ID, taken from the reports' coverage. It picks the source
 * marks.
 */
export function integrationsOf(queries: UseQueryResult<Report>[]): Map<string, string> {
  const sources = queries.flatMap((query) => query.data?.coverage ?? []);
  return new Map(sources.map((source) => [source.source_id, source.integration]));
}

/**
 * Says what the reports may be missing. It uses the coverage in each report to list the sources
 * whose latest scans, as the report read them, were not complete.
 */
export function CoverageNote({ queries }: { queries: UseQueryResult<Report>[] }) {
  // A report kept after a failed refresh, or one without coverage, does not say what the scans read
  // now. A report still loading has not said yet.
  const current = queries.flatMap((query) =>
    query.isError || query.data === undefined ? [] : [query.data],
  );
  const unknown = queries.some(
    (query) => query.isError || (query.data !== undefined && query.data.coverage === undefined),
  );
  const gaps = gapsOf(current);
  return (
    <>
      {unknown ? (
        <p className="note warn">
          Ilune could not load which areas the latest scans read, so it cannot say whether these
          reports are complete.
        </p>
      ) : null}
      {gaps.length === 0 ? null : <GapList gaps={gaps} />}
    </>
  );
}

function GapList({ gaps }: { gaps: Gap[] }) {
  return (
    <div className="note warn report-gaps">
      <p>
        <strong>These reports may not match every source.</strong> In the areas below they may miss
        what is there, or show what was there when last read:
      </p>
      <ul>
        {gaps.map((gap) => (
          <li key={gap.source.source_id}>
            <span className="src">
              <SourceMark integration={gap.source.integration} className="mark" />
              <strong>{gap.source.source}:</strong>
            </span>
            <span>{gap.why}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
