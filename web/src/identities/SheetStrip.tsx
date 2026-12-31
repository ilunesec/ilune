import { Link } from "react-router";

import { useCan } from "@/access/access";
import { formatDate, plural } from "@/identities/format";
import type { Source, SourceHealth, Integration } from "@/identities/queries";
import { integrationLabel } from "@/identities/vocabulary";
import { SourceMark } from "@/shell/SourceMark";
import { areasOf, hasFinished } from "@/sources/coverage";
import { StateLabel } from "@/sources/parts";
import { RUN_STATES } from "@/sources/vocabulary";

/** With more than this many sources, the tiles shrink into a grid. */
const COMPACT_AFTER = 3;
const COMPACT_LIMIT = 6;

export interface Sheet {
  source: Source;
  integration: Integration | undefined;
  health: SourceHealth | undefined;
  identities: number;
}

const sheetAreas = (sheet: Sheet) => areasOf(sheet.health, sheet.integration);

const RUN_WORDS: Record<string, string> = {
  running: "Scan in progress",
  failed: "Latest scan failed",
  cancelled: "Latest scan cancelled",
};

/**
 * The line for a source whose latest scan has not finished or has failed. A scan still in
 * progress reads as running. The source's problem, if any, stays emphasised.
 */
function runLine(state: string, problem: string | undefined) {
  const words = RUN_WORDS[state] ?? `Latest scan ${state}`;
  if ((RUN_STATES[state]?.tone ?? "run") !== "run") {
    return <em>{problem === undefined ? words : `${words}. ${problem}`}</em>;
  }
  return (
    <>
      <StateLabel tone="run">{words}</StateLabel>
      {problem === undefined ? null : <em>. {problem}</em>}
    </>
  );
}

function coverageLine(sheet: Sheet, compact: boolean) {
  const run = sheet.health?.latest_run;
  if (run === undefined) return "Not scanned yet";
  const problem = compact ? undefined : sheet.health?.problem;
  if (!hasFinished(sheet.health)) return runLine(run.state, problem);
  // Without the integration's list of areas, Ilune cannot say how much was read.
  if (sheet.integration === undefined) return <em>Coverage unknown</em>;
  return readLine(sheetAreas(sheet), problem);
}

/** A finished scan's coverage: everything read, or how many areas were not. */
function readLine(areas: { read: boolean }[], problem: string | undefined) {
  const unread = areas.filter((area) => !area.read).length;
  if (unread === 0) {
    return areas.length === 1 ? "Read completely" : `All ${areas.length} areas read completely`;
  }
  return (
    <em>
      {unread} of {plural(areas.length, "area")} not read
      {problem === undefined ? "" : `. ${problem}`}
    </em>
  );
}

function SheetTile(props: { sheet: Sheet; on: boolean; compact: boolean; onToggle: () => void }) {
  const { sheet, on, compact } = props;
  const finished = sheet.health?.latest_run?.finished_at;
  return (
    <button type="button" className="sheet-tile" aria-pressed={on} onClick={props.onToggle}>
      <span className="sheet-head caps">
        <SourceMark integration={sheet.source.integration} />
        {integrationLabel(sheet.source.integration)}
      </span>
      <span className="sheet-name">{sheet.source.name}</span>
      <span className="sheet-meta">
        {plural(sheet.identities, "identity", "identities")}
        {finished === undefined ? "" : ` · scanned ${formatDate(finished)}`}
      </span>
      <span className="cells" aria-hidden="true">
        {sheetAreas(sheet).map((area) => (
          <span
            key={area.id}
            className={area.read ? "cell" : "cell unsurveyed"}
            title={`${area.id}: ${area.read ? "read completely" : "not read"}`}
          />
        ))}
      </span>
      <span className="coverage-line">{coverageLine(sheet, compact)}</span>
    </button>
  );
}

const unread = (sheet: Sheet) => sheetAreas(sheet).filter((area) => !area.read).length;

/**
 * With more than COMPACT_AFTER sources, those with the most unread areas come first, then the
 * largest. Only COMPACT_LIMIT show until the person expands the list.
 */
function visibleSheets(sheets: Sheet[], expanded: boolean): Sheet[] {
  if (sheets.length <= COMPACT_AFTER) return sheets;
  const ordered = sheets.toSorted((a, b) => unread(b) - unread(a) || b.identities - a.identities);
  return expanded ? ordered : ordered.slice(0, COMPACT_LIMIT);
}

/**
 * The total of records and one tile per source, with what its latest scan read. A tile filters the
 * list by that source.
 */
export function SheetStrip(props: {
  sheets: Sheet[];
  selected: string[];
  expanded: boolean;
  onToggle: (sourceId: string) => void;
  onExpand: () => void;
}) {
  const can = useCan();
  const { sheets } = props;
  const compact = sheets.length > COMPACT_AFTER;
  const shown = visibleSheets(sheets, props.expanded);
  const total = sheets.reduce((sum, sheet) => sum + sheet.identities, 0);
  return (
    <section className="index" aria-label="Sources">
      <div className="total">
        <div className="n">{total.toLocaleString("en-GB")}</div>
        <div className="what">
          present {total === 1 ? "record" : "records"} from {plural(sheets.length, "source")}
        </div>
      </div>
      <div className={compact ? "sheets compact" : "sheets"}>
        {shown.map((sheet) => (
          <SheetTile
            key={sheet.source.id}
            sheet={sheet}
            compact={compact}
            on={props.selected.includes(sheet.source.id)}
            onToggle={() => props.onToggle(sheet.source.id)}
          />
        ))}
        {sheets.length > COMPACT_LIMIT ? (
          <button type="button" className="sheet-more" onClick={props.onExpand}>
            {props.expanded ? "Show fewer" : `Show all ${sheets.length} sources`}
          </button>
        ) : null}
        {can("createSource") ? (
          <Link className="sheet-add" to="/sources/new">
            Set up a new source
          </Link>
        ) : null}
      </div>
    </section>
  );
}
