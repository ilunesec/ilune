import { formatDate } from "@/identities/format";
import { CHECKS, EXPLAIN } from "@/identities/vocabulary";
import type { CheckNotRun } from "@/identity/checksNotRun";
import { Section, SeverityLabel } from "@/identity/parts";
import type { ChangeEvent, Finding } from "@/identity/queries";

/** The last part of a credential's key: its key ID or name, enough to find it. */
function shortKey(key: string): string {
  return key.split(/[:/]/).at(-1) ?? key;
}

function NothingFlagged(props: { absent: boolean; notRun: CheckNotRun[] | undefined }) {
  if (props.absent) return "Not checked while it is absent.";
  if (props.notRun === undefined) return "Loading…";
  return props.notRun.length === 0
    ? "Nothing flagged in the last scan."
    : "Nothing flagged by the checks that ran.";
}

function NotRun({ checks }: { checks: CheckNotRun[] | undefined }) {
  if (checks === undefined || checks.length === 0) return null;
  return (
    <Section title="Checks not run">
      <ul className="notrun">
        {checks.map((check) => (
          <li key={check.label}>
            <strong>{check.label}</strong>
            <span>{check.reason}</span>
          </li>
        ))}
      </ul>
    </Section>
  );
}

interface IssuesProps {
  findings: Finding[];
  absent: boolean;
  objectKey: string;
  notRun: CheckNotRun[] | undefined;
}

/**
 * Each open finding: what it means, why it fired and what to do. Then the checks that did not
 * run.
 */
export function IssuesTab(props: IssuesProps) {
  return (
    <>
      {props.findings.length === 0 ? (
        <section className="d-sec">
          <p className="nogap">
            <NothingFlagged absent={props.absent} notRun={props.notRun} />
          </p>
        </section>
      ) : (
        <Findings {...props} />
      )}
      <NotRun checks={props.notRun} />
    </>
  );
}

function Findings(props: IssuesProps) {
  return (
    <section className="d-sec">
      {props.findings.map((finding) => (
        <div className="finding" key={finding.id}>
          <div>
            <SeverityLabel severity={finding.severity} />
          </div>
          <div>
            <h3>{CHECKS[finding.check].text}</h3>
            <p>{EXPLAIN[finding.check].why}</p>
            <p className="fix">
              <strong>What to do:</strong> {EXPLAIN[finding.check].fix}
            </p>
            <div className="meta">
              {finding.object_key === props.objectKey ? null : (
                <>
                  On <code>{shortKey(finding.object_key)}</code> ·{" "}
                </>
              )}
              Flagged {formatDate(finding.first_seen)}, still true in the scan of{" "}
              {formatDate(finding.last_seen)} · from its{" "}
              {finding.records.map((record) => record.record_type).join(" and ")} record · check{" "}
              <code>{finding.check}</code>
            </div>
          </div>
        </div>
      ))}
    </section>
  );
}

const EVENT_WORDS: Record<ChangeEvent["event"], string> = {
  appeared: "First detected",
  changed: "Changed",
  absent: "No longer in the source",
  reappeared: "Back in the source",
};

interface HistoryProps {
  events: ChangeEvent[] | undefined;
  loading: boolean;
  error: Error | null;
  more: boolean;
  loadingMore: boolean;
  onMore: () => void;
}

/** A failed older page keeps the changes already shown and offers the button again. */
function OlderChanges(props: HistoryProps) {
  return (
    <>
      {props.error === null ? null : (
        <p className="problem" role="alert">
          Ilune could not load older changes: {props.error.message} Try again in a moment.
        </p>
      )}
      {props.more ? (
        <button type="button" className="btn" disabled={props.loadingMore} onClick={props.onMore}>
          {props.loadingMore ? "Loading…" : "Show older changes"}
        </button>
      ) : null}
    </>
  );
}

/** What changed in each scan, newest first, with older changes on request. */
export function HistoryTab(props: HistoryProps) {
  if (props.loading) return <p className="nogap">Loading the history…</p>;
  const events = props.events ?? [];
  if (props.error !== null && events.length === 0) {
    return (
      <p className="problem" role="alert">
        Ilune could not load the history: {props.error.message} Try again in a moment.
      </p>
    );
  }
  if (events.length === 0) return <p className="nogap">No changes recorded yet.</p>;
  return (
    <section className="d-sec">
      <ol className="timeline">
        {events.map((event) => (
          <li key={event.id} className={`ev-${event.event}`}>
            <div className="when">{formatDate(event.occurred_at)}</div>
            <div className="what">
              {EVENT_WORDS[event.event]}
              {event.type === "identity" || event.type === "secret_entry"
                ? ""
                : ` (its ${event.type.replace("_", " ")})`}
            </div>
            {event.changed_fields.length > 0 ? (
              <div className="fields">Changed: {event.changed_fields.join(", ")}</div>
            ) : null}
          </li>
        ))}
      </ol>
      <OlderChanges {...props} />
    </section>
  );
}
