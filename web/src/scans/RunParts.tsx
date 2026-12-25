import type { ReactNode } from "react";

import { plural } from "@/identities/format";
import type { Run } from "@/scans/queries";
import { n } from "@/sources/RunsBlock";
import { StateLabel } from "@/sources/parts";
import { areaLabel, reasonText } from "@/sources/vocabulary";

/** Why a run ran. */
export const TRIGGERS: Record<Run["trigger"], string> = {
  scheduled: "The source's schedule",
  on_demand: "A person's request",
  upload: "An upload nobody requested",
};

/**
 * Who sent the scan: the token's or person's name, or what Ilune recorded if it has no name. This
 * is the uploader, such as a scanner's token, not who asked for the scan.
 */
export function Uploader({ run }: { run: Run }) {
  if (run.actor_name !== undefined) return run.actor_name;
  if (run.actor.startsWith("api_token:")) {
    return <span className="muted">An API token Ilune cannot name</span>;
  }
  if (run.actor.startsWith("user:")) {
    return <span className="muted">A person who gave no name</span>;
  }
  return <code>{run.actor}</code>;
}

type Coverage = Run["coverage"][number];
type Statistics = NonNullable<Run["statistics"]>;

const READ: Record<Coverage["status"], ReactNode> = {
  complete: <StateLabel tone="ok">Read</StateLabel>,
  partial: <StateLabel tone="warn">Partly read</StateLabel>,
  failed: <StateLabel tone="bad">Not read</StateLabel>,
  skipped: <span className="muted">Skipped</span>,
};

/** What reconciliation did with an area, and how many records it marked gone or would have. */
function Reconciliation({ area }: { area: Coverage }) {
  switch (area.reconciliation) {
    case "applied":
      return area.absent === 0 ? "Applied" : `Applied: ${n(area.absent)} marked gone`;
    case "held_by_deletion_threshold":
      return (
        <>
          <StateLabel tone="warn">Held by the deletion threshold</StateLabel>
          <div className="muted">{n(area.absent)} would be marked gone</div>
        </>
      );
    case "unit_not_complete":
      return <span className="muted">Not applied: the area was not read completely</span>;
    case "run_not_reconcilable":
      return <span className="muted">Not applied: the run did not finish</span>;
  }
}

/**
 * Shows a coverage unit as its area's name, with the instance it covers under it. For example,
 * "vaults/<subscription>" reads as Key vaults, with the subscription below.
 */
function UnitName({ integration, unit }: { integration: string; unit: string }) {
  const cut = unit.indexOf("/");
  const area = cut === -1 ? unit : unit.slice(0, cut);
  return (
    <>
      <strong>{areaLabel(integration, area)}</strong>
      {cut === -1 ? null : (
        <div className="muted">
          <code>{unit.slice(cut + 1)}</code>
        </div>
      )}
    </>
  );
}

function AreaRow({ area, integration }: { area: Coverage; integration: string }) {
  return (
    <tr>
      <td>
        <UnitName integration={integration} unit={area.unit} />
      </td>
      <td>
        {READ[area.status]}
        {area.reason === undefined ? null : (
          <div className="muted">{reasonText(area.reason, area.cause)}</div>
        )}
      </td>
      <td>
        <Reconciliation area={area} />
      </td>
    </tr>
  );
}

/** Each area the run covered: whether it was read, and whether what it read was applied. */
export function AreasTable({ run, integration }: { run: Run; integration: string }) {
  if (run.coverage.length === 0) {
    // Without statistics the run has not finished or stopped early: its areas are unknown.
    if (run.statistics === undefined) return <NotKnown run={run} />;
    return <p className="muted nogap">This run reported no areas.</p>;
  }
  return (
    <div className="dt-wrap">
      <table className="dt sources">
        <thead>
          <tr>
            <th className="caps">Area</th>
            <th className="caps">Read</th>
            <th className="caps">Applied to the inventory</th>
          </tr>
        </thead>
        <tbody>
          {run.coverage.map((area) => (
            <AreaRow key={area.unit} area={area} integration={integration} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Count({ label, count }: { label: string; count: number }) {
  return (
    <div className="perm">
      <span>{label}</span>
      <b>{n(count)}</b>
    </div>
  );
}

export function StatisticsBlock({ stats }: { stats: Statistics }) {
  const { records } = stats;
  return (
    <div className="run-cols">
      <div>
        <p className="sub-h caps">Records received</p>
        <Count label="Identities" count={records.identity} />
        <Count label="Credentials" count={records.credential} />
        <Count label="Secret entries" count={records.secret_entry} />
        <Count label="Relationships" count={records.relationship} />
        <Count label="Usage records" count={records.usage} />
      </div>
      <div>
        <p className="sub-h caps">Changes applied</p>
        <Count label="Appeared" count={stats.appeared} />
        <Count label="Changed" count={stats.changed} />
        <Count label="Marked gone" count={stats.absent} />
        <Count label="Reappeared" count={stats.reappeared} />
        <p className="muted fineprint">
          Until an area has been read completely once, the records stored there are not counted as
          appeared.
        </p>
      </div>
    </div>
  );
}

/**
 * Numbers the warning lines. The number is the only thing that tells two identical lines apart,
 * and the order does not change after the run finishes.
 */
function numbered(lines: NonNullable<Run["warnings"]>) {
  return lines.map((line, at) => ({ line, at }));
}

/** Without statistics, whether there were warnings is unknown. */
function NoWarnings({ run }: { run: Run }) {
  if (run.statistics !== undefined) return <p className="muted nogap">None.</p>;
  return <NotKnown run={run} />;
}

/** Without statistics a value is unknown. It may become known if the run has not finished. */
function NotKnown({ run }: { run: Run }) {
  const until = run.finished_at === undefined ? " until the run finishes" : "";
  return <p className="muted nogap">Unknown{until}.</p>;
}

function WarningsTable(props: { lines: NonNullable<Run["warnings"]>; integration: string }) {
  const { lines, integration } = props;
  return (
    <div className="dt-wrap">
      <table className="dt sources">
        <thead>
          <tr>
            <th className="caps">Warning</th>
            <th className="caps">Area</th>
            <th className="caps r">Times</th>
          </tr>
        </thead>
        <tbody>
          {numbered(lines).map(({ line, line: { code, unit }, at }) => (
            <tr key={at}>
              <td>
                {line.message}
                <div className="muted">
                  <code>{code}</code>
                </div>
              </td>
              <td>
                {unit === undefined ? (
                  <span className="muted">None named</span>
                ) : (
                  <UnitName integration={integration} unit={unit} />
                )}
              </td>
              <td className="r">{n(line.count)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** The warning lines Ilune kept, and how many there were in all when it kept only some. */
export function WarningsBlock({ run, integration }: { run: Run; integration: string }) {
  const lines = run.warnings ?? [];
  const total = run.statistics?.warnings;
  if (lines.length === 0 && (total === undefined || total === 0)) return <NoWarnings run={run} />;
  return (
    <>
      <KeptNote total={total} lines={lines} />
      {lines.length === 0 ? null : <WarningsTable lines={lines} integration={integration} />}
    </>
  );
}

function KeptNote(props: { total: number | undefined; lines: NonNullable<Run["warnings"]> }) {
  const listed = props.lines.reduce((sum, line) => sum + line.count, 0);
  if (props.total === undefined || props.total <= listed) return null;
  return (
    <p className="muted">
      The run reported {plural(props.total, "warning")}. Ilune keeps the first 1,000 warning lines,
      which hold {n(listed)} of them.
    </p>
  );
}

/** Only a web address becomes a link, so a value the scanner wrote cannot run script. */
function JobLink({ url }: { url: string }) {
  if (!/^https?:\/\//i.test(url)) return <code>{url}</code>;
  return (
    <a href={url} target="_blank" rel="noopener noreferrer">
      {url}
    </a>
  );
}

function Value({ value }: { value: string | undefined }) {
  return value === undefined ? <span className="muted">Not recorded</span> : <code>{value}</code>;
}

/** Where an uploaded scan came from: what Ilune saw, and what the scanner says about itself. */
export function OriginBlock({ origin }: { origin: Run["origin"] }) {
  if (origin === undefined) {
    return (
      <p className="muted nogap">
        Ilune did not record where this scan came from: it arrived before Ilune recorded origins.
      </p>
    );
  }
  const job = origin.reported?.ci_job_url;
  return (
    <div className="run-cols">
      <div>
        <p className="sub-h caps">Seen by Ilune</p>
        <div className="perm">
          <span>IP address</span>
          <Value value={origin.seen?.address} />
        </div>
        <div className="perm">
          <span>Client</span>
          <Value value={origin.seen?.client} />
        </div>
      </div>
      <div>
        <p className="sub-h caps">Reported by the scanner</p>
        <div className="perm">
          <span>Host</span>
          <Value value={origin.reported?.host} />
        </div>
        <div className="perm">
          <span>CI job</span>
          {job === undefined ? <span className="muted">Not recorded</span> : <JobLink url={job} />}
        </div>
        <p className="muted fineprint">
          The scanner supplies these values, so Ilune cannot verify them.
        </p>
      </div>
    </div>
  );
}
