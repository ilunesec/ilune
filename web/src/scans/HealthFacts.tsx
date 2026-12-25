import type { components } from "@/api/schema";
import { plural } from "@/identities/format";
import { type Load, StateLabel, formatDateTime } from "@/sources/parts";

type Health = components["schemas"]["Health"];
type Scheduler = Health["scheduler"];
type Database = Health["database"];

const MB = 1024 * 1024;
const GB = 1024 * MB;

function size(bytes: number): string {
  if (bytes >= GB) {
    return `${(bytes / GB).toLocaleString("en-GB", { maximumFractionDigits: 1 })} GB`;
  }
  return `${Math.round(bytes / MB).toLocaleString("en-GB")} MB`;
}

function hasPassed(value: string, now: Date = new Date()): boolean {
  return Date.parse(value) < now.getTime();
}

function Heartbeat({ at }: { at: string | undefined }) {
  if (at === undefined) return null;
  return (
    <>
      {" · "}last heartbeat <strong>{formatDateTime(at)}</strong>
    </>
  );
}

/** The scheduler requests scheduled scans, so none are requested while it is stopped. */
function SchedulerFact({ scheduler }: { scheduler: Scheduler }) {
  if (scheduler.state === "running") {
    const next = scheduler.next_scheduled_scan_at;
    return (
      <span>
        <StateLabel tone="ok">Scheduler running</StateLabel>
        <Heartbeat at={scheduler.last_heartbeat_at} />
        {next === undefined ? (
          " · no scheduled scan due"
        ) : (
          <>
            {" · "}next scheduled scan {hasPassed(next) ? "was due " : ""}
            <strong>{formatDateTime(next)}</strong>
          </>
        )}
      </span>
    );
  }
  const what =
    scheduler.state === "never_started" ? "Scheduler never started" : "Scheduler not responding";
  return (
    <span>
      <StateLabel tone="bad">{what}</StateLabel>
      <Heartbeat at={scheduler.last_heartbeat_at} />
      {" · "}no scheduled scans are being requested
    </span>
  );
}

function databaseParts(database: Database): string[] {
  const parts: string[] = [];
  if (database.schema_version !== undefined) parts.push(`schema ${database.schema_version}`);
  if (database.size_bytes !== undefined) parts.push(size(database.size_bytes));
  const { connections_in_use: used, connections_max: max } = database;
  if (used !== undefined && max !== undefined) {
    parts.push(`${used.toLocaleString("en-GB")} of ${plural(max, "connection")} in use`);
  }
  return parts;
}

function DatabaseFact({ database }: { database: Database }) {
  if (!database.reachable) {
    return (
      <span>
        <StateLabel tone="bad">Database unreachable</StateLabel>
      </span>
    );
  }
  return (
    <span>
      Database <strong>reachable</strong>
      {databaseParts(database)
        .map((part) => ` · ${part}`)
        .join("")}
    </span>
  );
}

/**
 * Shows the scheduler and database from GET /health. If that fails to load, it says what is
 * unknown.
 */
export function HealthFacts({ health, load }: { health: Health | undefined; load: Load }) {
  if (health === undefined) {
    if (load === "loading") return <p className="facts muted">Loading the scheduler…</p>;
    return (
      <p className="problem" role="alert">
        Ilune could not load its health, so the scheduler, the database and each source&apos;s
        latest scan are unknown. Try again in a moment.
      </p>
    );
  }
  return (
    <div className="facts">
      <SchedulerFact scheduler={health.scheduler} />
      <DatabaseFact database={health.database} />
    </div>
  );
}
