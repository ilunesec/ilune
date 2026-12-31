import { Link } from "react-router";

import type { components } from "@/api/schema";
import { plural } from "@/identities/format";
import { type Loadable, identitiesLink, problemText } from "@/overview/panels";
import { SourceMark } from "@/shell/SourceMark";
import { areasOf, heldGap, joinGaps, runGap } from "@/sources/coverage";
import { areaList } from "@/sources/vocabulary";

type Health = components["schemas"]["Health"];
type SourceHealth = Health["sources"][number];
type Integration = components["schemas"]["Integration"];
type IdentityCounts = components["schemas"]["IdentitySummaryCounts"];

/** Why the latest scan may not have read everything, or undefined when it read every area. */
function readGap(source: SourceHealth, integration: Integration | undefined): string | undefined {
  const run = runGap(source.latest_run);
  if (run !== undefined) return run;
  // Without the integration's list of areas, Ilune cannot say every area was read.
  if (integration === undefined) return "which areas were read is unknown";
  const unread = areasOf(source, integration).filter((area) => !area.read);
  if (unread.length === 0) return undefined;
  const ids = unread.map((area) => area.id);
  return `not read completely: ${areaList(source.integration, ids)}`;
}

/** Says why a source's counts may be missing or out of date. Undefined if nothing is missing. */
function gapOf(source: SourceHealth, integration: Integration | undefined): string | undefined {
  return joinGaps([readGap(source, integration), heldGap(source.integration, source.held_units)]);
}

interface Gap {
  source: SourceHealth;
  why: string | undefined;
}

function GapList({ gaps }: { gaps: Gap[] }) {
  if (gaps.length === 0) return null;
  return (
    <>
      <p>
        <strong>These counts may not match every source.</strong> Where a scan did not read
        everything, a source may hold more or less than shown:
      </p>
      <ul>
        {gaps.map(({ source, why }) => (
          <li key={source.id}>
            <span className="src">
              <SourceMark integration={source.integration} />
              <Link to={`/sources/${source.id}`}>{source.name}</Link>
            </span>
            : {why}
          </li>
        ))}
      </ul>
    </>
  );
}

function UnverifiedLine({ counts }: { counts: Loadable<IdentityCounts> | undefined }) {
  if (counts === undefined) return null;
  if (counts.data === undefined) {
    if (counts.error === null) return null;
    return (
      <p>{problemText(counts.error, "how many identities come from areas not read completely")}</p>
    );
  }
  if (counts.data.unverified === 0) return null;
  return (
    <p>
      <Link to={identitiesLink({ unverified: "true" })}>
        {plural(counts.data.unverified, "identity comes", "identities come")}
      </Link>{" "}
      from an area the latest scan did not read completely, so the source may no longer hold them.
    </p>
  );
}

/** Without the latest scans' coverage, Ilune cannot say whether the counts are complete. */
function CoverageUnknown(props: {
  error: Error | null;
  counts: Loadable<IdentityCounts> | undefined;
}) {
  if (props.error === null) return null;
  return (
    <div className="note warn coverage-gaps">
      <p>
        {problemText(props.error, "which areas the latest scans read")} Until then, the counts below
        may not match every source.
      </p>
      <UnverifiedLine counts={props.counts} />
    </div>
  );
}

/**
 * True if there are unverified identities or if their count failed to load. A failed count is
 * never treated as zero.
 */
function unverifiedToSay(counts: Loadable<IdentityCounts> | undefined): boolean {
  if (counts === undefined) return false;
  if (counts.data === undefined) return counts.error !== null;
  return counts.data.unverified > 0;
}

/**
 * Says what the counts may be missing. They contain what the latest scans read. So if a source
 * was not scanned, a scan failed or an area was not read completely, the source may have more or
 * less.
 */
export function CoverageNote(props: {
  health: Loadable<Health>;
  integrations: Loadable<Integration[]>;
  /** Left out by a page that shows no count of unverified identities. */
  counts?: Loadable<IdentityCounts>;
}) {
  const { health, integrations } = props;
  if (health.data === undefined || integrations.data === undefined) {
    return <CoverageUnknown error={health.error ?? integrations.error} counts={props.counts} />;
  }
  const byId = new Map(integrations.data.map((entry) => [entry.id, entry]));
  const gaps = health.data.sources
    .map((source) => ({ source, why: gapOf(source, byId.get(source.integration)) }))
    .filter((gap) => gap.why !== undefined);
  if (gaps.length === 0 && !unverifiedToSay(props.counts)) return null;
  return (
    <div className="note warn coverage-gaps">
      <GapList gaps={gaps} />
      <UnverifiedLine counts={props.counts} />
    </div>
  );
}
