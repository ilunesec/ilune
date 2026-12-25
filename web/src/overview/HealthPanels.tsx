import { Link } from "react-router";

import type { components } from "@/api/schema";
import { daysUntil, plural } from "@/identities/format";
import { type Loadable, Panel, Unloaded } from "@/overview/panels";
import { ContactCell, TokenCell } from "@/scans/ScannersTab";
import { SourceMark } from "@/shell/SourceMark";
import { signInFailing } from "@/sources/coverage";
import { EXPIRING_DAYS, StateLabel, formatDateTime } from "@/sources/parts";
import type { Scanner } from "@/sources/queries";
import { RUN_STATES } from "@/sources/vocabulary";

type Health = components["schemas"]["Health"];
type SourceHealth = Health["sources"][number];

function SourceState({ source }: { source: SourceHealth }) {
  const run = source.latest_run;
  if (run === undefined) return <span className="muted">Never scanned</span>;
  // A failed sign-in left areas unread, whatever else the run did. Scanning again may not fix it,
  // so this shows before the run's state.
  if (signInFailing(source)) return <StateLabel tone="bad">Sign-in failing</StateLabel>;
  // Held removals leave absent records showing as present, so this shows before the run's state.
  if (source.held_units.length > 0) return <StateLabel tone="warn">Removals held</StateLabel>;
  const state = RUN_STATES[run.state] ?? { text: run.state, tone: "run" as const };
  return <StateLabel tone={state.tone}>{state.text}</StateLabel>;
}

/** Shows each source's latest scan, so a failing or partial one is seen before its counts. */
export function SourceHealthPanel({ health }: { health: Loadable<Health> }) {
  const sources = health.data?.sources;
  return (
    <Panel span={4} title="Source health" more={{ to: "/sources", text: "Sources" }}>
      <Unloaded query={health} what="each source's latest scan" />
      {sources?.map((source) => (
        <div className="hrow" key={source.id}>
          <SourceMark integration={source.integration} size={18} />
          <Link className="hn" to={`/sources/${source.id}`}>
            {source.name}
          </Link>
          <SourceState source={source} />
        </div>
      ))}
    </Panel>
  );
}

function active(scanners: Scanner[]): Scanner[] {
  return scanners.filter((scanner) => scanner.retired_at === undefined);
}

function tokenNeedsAction(scanner: Scanner): boolean {
  const expires = scanner.token_expires_at;
  return expires === undefined || daysUntil(expires) <= EXPIRING_DAYS;
}

function scannerFacts(scanners: Scanner[]): string {
  const late = scanners.filter((scanner) => scanner.late).length;
  // A scanner with no expected interval is never late, so say "not late", not "on time".
  const facts = [`${scanners.length - late} of ${scanners.length} not late`];
  const tokens = scanners.filter(tokenNeedsAction).length;
  if (tokens > 0) {
    facts.push(
      `${plural(tokens, "token")} expired, missing or expiring within ${EXPIRING_DAYS} days`,
    );
  }
  return facts.join(" · ");
}

/** Shows whether each active scanner is late, and its token. */
export function ScannerHealthPanel({ scanners }: { scanners: Loadable<Scanner[]> }) {
  const list = scanners.data === undefined ? undefined : active(scanners.data);
  return (
    <Panel span={12} title="Scanner health" more={{ to: "/scans", text: "Scanners" }}>
      <Unloaded query={scanners} what="the scanners" />
      {list === undefined ? null : list.length === 0 ? (
        <p className="muted">No registered scanner is active.</p>
      ) : (
        <>
          <p className="tnote facts-line">{scannerFacts(list)}</p>
          <div className="scn-cells">
            {list.map((scanner) => (
              <div className="scn-cell" key={scanner.id}>
                <Link to={`/scanners/${scanner.id}`}>
                  <strong>{scanner.name}</strong>
                </Link>
                <div>
                  <ContactCell scanner={scanner} />
                </div>
                <div className="muted">{plural(scanner.sources.length, "source")}</div>
                <div>
                  <TokenCell scanner={scanner} />
                </div>
              </div>
            ))}
          </div>
        </>
      )}
    </Panel>
  );
}

function lateText(scanner: Scanner): string {
  const sources = plural(scanner.sources.length, "source");
  if (scanner.last_contact_at === undefined) {
    return `It has never checked in, so it has scanned none of its ${sources}.`;
  }
  const since = formatDateTime(scanner.last_contact_at);
  return `It last checked in ${since}, and has scanned none of its ${sources} since.`;
}

/**
 * A late scanner leaves its sources unscanned. People who can act on it are told first. Others
 * see "Late" in Scanner health.
 */
export function LateScannerNote({ scanners }: { scanners: Scanner[] | undefined }) {
  const late = active(scanners ?? []).filter(
    (scanner) => scanner.late && scanner.sources.length > 0,
  );
  if (late.length === 0) return null;
  return (
    <div className="note warn">
      {late.map((scanner) => (
        <span key={scanner.id}>
          <strong>{scanner.name} is late.</strong> {lateText(scanner)}{" "}
        </span>
      ))}
      <Link to="/scans">See the scanners</Link>
    </div>
  );
}
