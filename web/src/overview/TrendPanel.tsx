import { type MouseEvent, useState } from "react";
import { Link, useSearchParams } from "react-router";

import type { components } from "@/api/schema";
import { formatDate } from "@/identities/format";
import { type DailyCounts, type Point, daysBefore, latestRows, series } from "@/overview/counts";
import { type Loadable, Panel, Unloaded } from "@/overview/panels";
import { TREND_DAYS } from "@/overview/queries";

type Health = components["schemas"]["Health"];

type Mode = "total" | "severity" | "source";

interface Series {
  /** Stable across renders and never shared, unlike a source's name. */
  id: string;
  label: string;
  colour: string;
}

interface Chart {
  keys: Series[];
  points: Point[];
}

export interface SourceName {
  id: string;
  name: string;
}

const MODES: readonly [Mode, string][] = [
  ["total", "Total"],
  ["severity", "By severity"],
  ["source", "By source"],
];

/** The windows the chart offers, in days. The longest one is all that the Overview reads. */
const WINDOWS = [30, 60, TREND_DAYS] as const;
type Days = (typeof WINDOWS)[number];

/** The address keeps the chosen window, so a link or a reload keeps it. */
const WINDOW_PARAM = "trend_days";

function windowOf(value: string | null): Days {
  return WINDOWS.find((days) => String(days) === value) ?? TREND_DAYS;
}

/**
 * The chosen window, kept in the address. The longest window is the default, so it adds nothing
 * to the address.
 */
function useWindow(): [Days, (days: Days) => void] {
  const [params, setParams] = useSearchParams();
  const choose = (days: Days) => {
    setParams(
      (current) => {
        const next = new URLSearchParams(current);
        if (days === TREND_DAYS) next.delete(WINDOW_PARAM);
        else next.set(WINDOW_PARAM, String(days));
        return next;
      },
      { replace: true },
    );
  };
  return [windowOf(params.get(WINDOW_PARAM)), choose];
}

function WindowChoice(props: { days: Days; choose: (days: Days) => void }) {
  return (
    <fieldset className="seg-tabs">
      <legend className="visually-hidden">Days</legend>
      {WINDOWS.map((days) => (
        <button
          key={days}
          type="button"
          aria-pressed={props.days === days}
          onClick={() => props.choose(days)}
        >
          {days} days
        </button>
      ))}
    </fieldset>
  );
}

const SOURCE_COLOURS = ["var(--ov-s1)", "var(--ov-s2)", "var(--ov-s3)"];
/** Sources after the first three share one band, so the colours stay easy to tell apart. */
const SHOWN_SOURCES = SOURCE_COLOURS.length;

function sum(values: number[]): number {
  return values.reduce((total, value) => total + value, 0);
}

function severityChart(rows: DailyCounts[], ids: string[], range: Range): Chart {
  const points = series(rows, ids, range, (latest) => {
    let none = 0;
    let low = 0;
    let medium = 0;
    let high = 0;
    for (const row of latest.values()) {
      none += row.identities - row.high - row.medium - row.low;
      low += row.low;
      medium += row.medium;
      high += row.high;
    }
    return [none, low, medium, high];
  });
  return {
    points,
    keys: [
      { id: "none", label: "Nothing flagged", colour: "var(--chart-good)" },
      { id: "low", label: "Low", colour: "var(--low)" },
      { id: "medium", label: "Medium", colour: "var(--medium)" },
      { id: "high", label: "High", colour: "var(--high)" },
    ],
  };
}

/** The first day on which every one of these sources has counts. */
function allCountedFrom(rows: DailyCounts[], ids: string[]): string {
  const firsts = new Map<string, string>();
  for (const row of rows) {
    if (!ids.includes(row.source_id)) continue;
    const kept = firsts.get(row.source_id);
    if (kept === undefined || row.day < kept) firsts.set(row.source_id, row.day);
  }
  let start = "";
  for (const day of firsts.values()) if (day > start) start = day;
  return start;
}

/**
 * The sources with the most identities today come first, and the rest share one band. A source
 * with no counts yet is left out, not drawn as zero.
 */
function sourceChart(rows: DailyCounts[], all: SourceName[], range: Range): Chart {
  const today = new Map([...latestRows(rows, range.last)].map(([id, row]) => [id, row.identities]));
  const sources = all.filter((source) => today.has(source.id));
  const ranked = sources.toSorted((a, b) => (today.get(b.id) ?? 0) - (today.get(a.id) ?? 0));
  const shown = ranked.slice(0, SHOWN_SOURCES);
  const rest = ranked.slice(SHOWN_SOURCES);
  const ids = sources.map((source) => source.id);
  // Before a source's first counts, its band would read as zero. So the chart starts once every
  // source has counts.
  const start = allCountedFrom(rows, ids);
  const first = start > range.first ? start : range.first;
  const points = series(rows, ids, { ...range, first }, (latest) => {
    const values = shown.map((source) => latest.get(source.id)?.identities ?? 0);
    if (rest.length > 0) {
      values.push(sum(rest.map((source) => latest.get(source.id)?.identities ?? 0)));
    }
    return values;
  });
  const keys = shown.map((source, index) => ({
    id: source.id,
    label: source.name,
    colour: SOURCE_COLOURS[index] ?? "var(--ov-s0)",
  }));
  if (rest.length > 0)
    keys.push({ id: "other", label: `Other (${rest.length})`, colour: "var(--ov-s0)" });
  return { points, keys };
}

interface Range {
  first: string;
  last: string;
}

function chartOf(mode: Mode, rows: DailyCounts[], sources: SourceName[], range: Range): Chart {
  const ids = sources.map((source) => source.id);
  if (mode === "severity") return severityChart(rows, ids, range);
  if (mode === "source") return sourceChart(rows, sources, range);
  const points = series(rows, ids, range, (latest) => [
    sum([...latest.values()].map((row) => row.identities)),
  ]);
  return { points, keys: [{ id: "identities", label: "Identities", colour: "var(--structure)" }] };
}

const W = 560;
const H = 180;
const LEFT = 40;
const BOTTOM = 22;
const TOP = 10;
const RIGHT = 8;

/** A round top for the axis: 1, 2 or 5 times a power of ten, at least the largest value. */
function axisTop(max: number): number {
  if (max <= 0) return 1;
  const power = 10 ** Math.floor(Math.log10(max));
  const step = [1, 2, 5, 10].find((factor) => factor * power >= max) ?? 10;
  return step * power;
}

/** Maps a day and a value to a point on the chart. */
interface Scale {
  x: (index: number) => number;
  y: (value: number) => number;
  top: number;
}

function scaleOf(points: Point[]): Scale {
  const top = axisTop(Math.max(...points.map((point) => sum(point.values))));
  const last = Math.max(1, points.length - 1);
  return {
    top,
    x: (index) => LEFT + (index / last) * (W - LEFT - RIGHT),
    y: (value) => TOP + (1 - value / top) * (H - TOP - BOTTOM),
  };
}

function at(scale: Scale, index: number, value: number): string {
  return `${scale.x(index).toFixed(1)},${scale.y(value).toFixed(1)}`;
}

/** One line for the total, or one stacked band for each series. */
function paths(chart: Chart, mode: Mode, scale: Scale): { d: string; key: Series }[] {
  const { points, keys } = chart;
  if (mode === "total") {
    const d = `M${points.map((point, i) => at(scale, i, point.values[0] ?? 0)).join(" L")}`;
    return keys.map((key) => ({ d, key }));
  }
  const tops = points.map((point) => {
    let base = 0;
    return point.values.map((value) => (base += value));
  });
  return keys.map((key, k) => {
    const upper = tops.map((stack, i) => at(scale, i, stack[k] ?? 0));
    const lower = tops.map((stack, i) => at(scale, i, k === 0 ? 0 : (stack[k - 1] ?? 0)));
    return { key, d: `M${upper.join(" L")} L${lower.toReversed().join(" L")} Z` };
  });
}

function readout(chart: Chart, point: Point | undefined): string {
  if (point === undefined) return "Point at the chart to read a day.";
  const values = chart.keys.map(
    (key, k) => `${key.label} ${(point.values[k] ?? 0).toLocaleString("en-GB")}`,
  );
  return `${formatDate(point.day)}: ${values.join(", ")}`;
}

function countAt(point: Point, k: number): string {
  return (point.values[k] ?? 0).toLocaleString("en-GB");
}

/**
 * The chart in words, for people who cannot see it. It gives each series on the first day and
 * today.
 */
function summary(chart: Chart): string {
  const first = chart.points[0];
  const last = chart.points[chart.points.length - 1];
  if (first === undefined || last === undefined) return "";
  const parts = chart.keys.map(
    (key, k) => `${key.label} ${countAt(first, k)} then, ${countAt(last, k)} today`,
  );
  return `Identities per day from ${formatDate(first.day)}: ${parts.join("; ")}.`;
}

/** Whole numbers only: a count of identities has no halves. */
function ticks(top: number): number[] {
  return Number.isInteger(top / 2) ? [0, top / 2, top] : [0, top];
}

function Axes({ points, scale }: { points: Point[]; scale: Scale }) {
  const first = points[0];
  return (
    <>
      {ticks(scale.top).map((tick) => (
        <g key={tick}>
          <line x1={LEFT} x2={W - RIGHT} y1={scale.y(tick)} y2={scale.y(tick)} className="grid" />
          <text x={LEFT - 6} y={scale.y(tick) + 4} textAnchor="end">
            {tick.toLocaleString("en-GB")}
          </text>
        </g>
      ))}
      {first === undefined ? null : (
        <text x={LEFT} y={H - 4} textAnchor="start">
          {formatDate(first.day)}
        </text>
      )}
      <text x={W - RIGHT} y={H - 4} textAnchor="end">
        Today
      </text>
    </>
  );
}

/** The chart is visual. The summary and the readout give it in words. */
function Plot({ chart, mode }: { chart: Chart; mode: Mode }) {
  const [pointed, setHover] = useState<number | undefined>(undefined);
  const { points } = chart;
  // A refresh or another mode can leave fewer days than the one pointed at.
  const hover = pointed !== undefined && pointed < points.length ? pointed : undefined;
  const scale = scaleOf(points);
  const onMove = (event: MouseEvent<SVGRectElement>) => {
    const box = event.currentTarget.ownerSVGElement?.getBoundingClientRect();
    if (box === undefined || box.width === 0) return;
    const ratio = (((event.clientX - box.left) / box.width) * W - LEFT) / (W - LEFT - RIGHT);
    setHover(Math.max(0, Math.min(points.length - 1, Math.round(ratio * (points.length - 1)))));
  };
  return (
    <div className="chart">
      <p className="visually-hidden">{summary(chart)}</p>
      <svg viewBox={`0 0 ${W} ${H}`} aria-hidden="true">
        <Axes points={points} scale={scale} />
        {paths(chart, mode, scale).map(({ d, key }) =>
          mode === "total" ? (
            <path key={key.id} d={d} fill="none" stroke={key.colour} strokeWidth="2" />
          ) : (
            <path key={key.id} d={d} fill={key.colour} className="band" />
          ),
        )}
        {hover === undefined ? null : (
          <line
            x1={scale.x(hover)}
            x2={scale.x(hover)}
            y1={TOP}
            y2={H - BOTTOM}
            className="cursor"
          />
        )}
        <rect
          x={LEFT}
          y={0}
          width={W - LEFT - RIGHT}
          height={H - BOTTOM}
          fill="transparent"
          onMouseMove={onMove}
          onMouseLeave={() => setHover(undefined)}
        />
      </svg>
      <p className="readout" aria-hidden="true">
        {readout(chart, hover === undefined ? undefined : points[hover])}
      </p>
    </div>
  );
}

function Key({ keys }: { keys: Series[] }) {
  return (
    <div className="lgnd">
      {keys.toReversed().map((key) => (
        <span key={key.id}>
          <i className="sw" style={{ background: key.colour }} />
          {key.label}
        </span>
      ))}
    </div>
  );
}

/**
 * Draws the chart once there are two days of counts. Before that, it says in words what there
 * is.
 */
function TrendBody({ chart, mode }: { chart: Chart; mode: Mode }) {
  if (chart.points.length === 0) {
    return <p className="muted">No counts yet: they start with each source&apos;s first scan.</p>;
  }
  if (chart.points.length === 1) {
    return (
      <p className="muted">
        Only one day of counts so far, so there is no trend yet. {readout(chart, chart.points[0])}
      </p>
    );
  }
  return (
    <>
      <Plot chart={chart} mode={mode} />
      {mode === "total" ? null : <Key keys={chart.keys} />}
      <p className="tnote">
        Each source counts from its first scan; a day without a scan keeps the day before&apos;s
        counts.
      </p>
    </>
  );
}

/**
 * The sources with no counts in the days read, so no window of the chart can count them. If the
 * latest scans show that a source was never scanned, the coverage note names it instead. Without
 * the latest scans, this names every source without counts. Counts dated after today, from a
 * server clock ahead of this one, are not drawn and do not count.
 */
function leftOut(
  rows: DailyCounts[],
  sources: SourceName[],
  health: Health | undefined,
  today: string,
) {
  const counted = latestRows(rows, today);
  const scanned = new Map(
    (health?.sources ?? []).map((source) => [source.id, source.latest_run !== undefined]),
  );
  return sources.filter((source) => !counted.has(source.id) && scanned.get(source.id) !== false);
}

/**
 * Names what the totals leave out, so they do not read as covering every source. It says "no
 * counts", not "no scan", because a scan may have failed, be running or have found nothing to
 * count.
 */
function LeftOutNote({ sources }: { sources: SourceName[] }) {
  if (sources.length === 0) return null;
  return (
    <p className="tnote">
      No counts from the last {TREND_DAYS} days, so left out of this chart:{" "}
      {sources.map((source, index) => (
        <span key={source.id}>
          {index === 0 ? null : ", "}
          <Link to={`/sources/${source.id}`}>{source.name}</Link>
        </span>
      ))}
      .
    </p>
  );
}

/**
 * Identities per day over 30, 60 or 90 days, in total, by worst severity or by source. All
 * windows are cut from the same 90 days of counts. A shorter request would have no row for a
 * source not scanned in that time, and would show it as zero. Cut from 90 days, the source still
 * counts with its latest earlier counts.
 */
export function TrendPanel(props: {
  daily: Loadable<DailyCounts[]>;
  sources: Loadable<SourceName[]>;
  /**
   * The latest scans, passed only while the coverage note names the sources never scanned. The
   * trend leaves those to the note. Without this, the trend names them itself.
   */
  health: Health | undefined;
  today: string;
}) {
  const [mode, setMode] = useState<Mode>("total");
  const [days, choose] = useWindow();
  const title = "Identities over time";
  const rows = props.daily.data;
  const sources = props.sources.data;
  if (rows === undefined || sources === undefined) {
    return (
      <Panel span={7} title={title}>
        <Unloaded query={props.daily} what="the daily counts" />
        <Unloaded query={props.sources} what="the sources" />
      </Panel>
    );
  }
  const range = { first: daysBefore(props.today, days - 1), last: props.today };
  const chart = chartOf(mode, rows, sources, range);
  const left = leftOut(rows, sources, props.health, props.today);
  return (
    <Panel span={7} title={title}>
      <div className="trend-tools">
        <fieldset className="seg-tabs">
          <legend className="visually-hidden">Show</legend>
          {MODES.map(([id, label]) => (
            <button key={id} type="button" aria-pressed={mode === id} onClick={() => setMode(id)}>
              {label}
            </button>
          ))}
        </fieldset>
        <WindowChoice days={days} choose={choose} />
      </div>
      {/* With nothing to draw, only the note says why, because "No counts yet" would read as no
          scans. */}
      {chart.points.length === 0 && left.length > 0 ? null : (
        <TrendBody chart={chart} mode={mode} />
      )}
      <LeftOutNote sources={left} />
    </Panel>
  );
}
