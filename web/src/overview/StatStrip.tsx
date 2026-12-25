import { Link } from "react-router";

import {
  type Change,
  type DailyCounts,
  type Measure,
  type Snapshot,
  changeOf,
  daysBefore,
  snapshotOn,
} from "@/overview/counts";
import { type Loadable, identitiesLink, problemText } from "@/overview/panels";

interface Stat {
  measure: Measure;
  label: string;
  /** Whether a rise is bad news. Null if it is neither good nor bad. */
  badWhenUp: boolean | null;
  tone?: "hi" | "me";
  /** The Identities list showing what the stat counts, where the list can filter by it. */
  to?: string;
}

/** The Identities list cannot filter by privileged access, AI agents or origin yet. */
const STATS: readonly Stat[] = [
  { measure: "identities", label: "Identities", badWhenUp: null, to: identitiesLink() },
  {
    measure: "high",
    label: "With high findings",
    badWhenUp: true,
    tone: "hi",
    to: identitiesLink({ severity: "high" }),
  },
  {
    measure: "medium",
    label: "With medium findings",
    badWhenUp: true,
    tone: "me",
    to: identitiesLink({ severity: "medium" }),
  },
  { measure: "privileged", label: "With privileged access", badWhenUp: true },
  { measure: "agents", label: "AI agents", badWhenUp: null },
  { measure: "external", label: "From other organizations", badWhenUp: null },
];

export interface Week {
  now: Snapshot;
  weekAgo: Snapshot;
  /** The sources counted now: those with counts in the days the API returns. */
  counted: string[];
}

export function weekOf(rows: DailyCounts[], sourceIds: string[], today: string): Week {
  const now = snapshotOn(rows, sourceIds, today);
  const counted = sourceIds.filter((id) => !now.missing.includes(id));
  return { now, weekAgo: snapshotOn(rows, counted, daysBefore(today, 7)), counted };
}

function Delta({ change, badWhenUp }: { change: Change; badWhenUp: boolean | null }) {
  if (!change.known) return <span className="dl">Change unknown</span>;
  if (change.by === 0) return <span className="dl">No change</span>;
  const up = change.by > 0;
  const tone = badWhenUp === null ? "" : up === badWhenUp ? "bad" : "good";
  return (
    <span className={`dl ${tone}`}>
      <span aria-hidden="true">{up ? "▲" : "▼"}</span>
      <span className="visually-hidden">{up ? "Up" : "Down"}</span>{" "}
      {Math.abs(change.by).toLocaleString("en-GB")}
    </span>
  );
}

function StatCell(props: {
  stat: Stat;
  value: number | undefined;
  change: Change | undefined;
  loading: boolean;
}) {
  const { stat, value } = props;
  const tone = value !== undefined && value > 0 ? (stat.tone ?? "") : "";
  const body = (
    <>
      <span className="hl">{stat.label}</span>
      {value === undefined ? (
        <span className="hn2 unknown">{props.loading ? "Loading…" : "Unknown"}</span>
      ) : (
        <span className={`hn2 ${tone}`}>{value.toLocaleString("en-GB")}</span>
      )}
      {props.change === undefined ? null : (
        <Delta change={props.change} badWhenUp={stat.badWhenUp} />
      )}
    </>
  );
  if (stat.to === undefined) return <div className="hs">{body}</div>;
  return (
    <Link className="hs" to={stat.to}>
      {body}
    </Link>
  );
}

/** Each reason a change is unknown, with the counts it affects. */
function unknownReasons(changes: Map<Measure, Change>): string[] {
  const byWhy = new Map<string, string[]>();
  for (const stat of STATS) {
    const change = changes.get(stat.measure);
    if (change === undefined || change.known) continue;
    byWhy.set(change.why, [...(byWhy.get(change.why) ?? []), stat.label.toLowerCase()]);
  }
  return [...byWhy].map(([why, labels]) =>
    labels.length === STATS.length
      ? `Every change is unknown: ${why}.`
      : `Changes unknown for ${labels.join(", ")}: ${why}.`,
  );
}

/**
 * The headline counts and how they changed over 7 days. A count is unknown until its request
 * answers. A change is unknown if the counts from a week ago cannot be compared.
 */
export function StatStrip(props: {
  daily: Loadable<DailyCounts[]>;
  /** Set once the daily counts and the sources have both loaded. */
  week: Week | undefined;
  loading: boolean;
  names: (ids: string[]) => string;
}) {
  const { week, names } = props;
  const known = week !== undefined && week.counted.length > 0;
  const changes = new Map<Measure, Change>();
  if (known) {
    for (const stat of STATS) {
      changes.set(stat.measure, changeOf(stat.measure, week.now, week.weekAgo, names));
    }
  }
  const notes = known ? unknownReasons(changes) : [];
  return (
    <>
      <div className="hstrip">
        {STATS.map((stat) => (
          <StatCell
            key={stat.measure}
            stat={stat}
            value={known ? week.now.totals[stat.measure] : undefined}
            change={changes.get(stat.measure)}
            loading={props.loading}
          />
        ))}
      </div>
      <StripNotes daily={props.daily} week={week} names={names} notes={notes} />
    </>
  );
}

function StripNotes(props: {
  daily: Loadable<DailyCounts[]>;
  week: Week | undefined;
  names: (ids: string[]) => string;
  notes: string[];
}) {
  const { daily, week } = props;
  if (daily.data === undefined && daily.error !== null) {
    return (
      <p className="problem" role="alert">
        {problemText(daily.error, "the daily counts, so every count above is unknown")}
      </p>
    );
  }
  if (week === undefined) return null;
  const lines = [...props.notes];
  if (week.counted.length === 0) {
    lines.unshift("Every count is unknown: no source has a counted scan yet.");
  } else if (week.now.missing.length > 0) {
    lines.unshift(
      `The counts leave out ${props.names(week.now.missing)}: no counted scan in the last 90 days.`,
    );
  }
  if (lines.length === 0) return null;
  return (
    <ul className="hnotes">
      {lines.map((line) => (
        <li key={line}>{line}</li>
      ))}
    </ul>
  );
}
