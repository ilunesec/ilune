import { describe, expect, it } from "vitest";

import {
  type DailyCounts,
  changeOf,
  daysBefore,
  latestRows,
  series,
  snapshotOn,
  utcDay,
} from "@/overview/counts";

const A = "a";
const B = "b";

function row(source: string, day: string, counts: Partial<DailyCounts> = {}): DailyCounts {
  return {
    source_id: source,
    day,
    identities: 0,
    high: 0,
    medium: 0,
    low: 0,
    privileged: 0,
    agents: 0,
    external: 0,
    backfilled: false,
    ...counts,
  };
}

const names = (ids: string[]) => ids.join(", ");

function weekOld(identities: number) {
  return snapshotOn([row(A, "2026-11-12", { identities, privileged: 2 })], [A], "2026-11-12");
}

describe("days", () => {
  it("writes a UTC day and counts back across a month", () => {
    expect(utcDay(new Date("2026-11-19T23:30:00Z"))).toBe("2026-11-19");
    expect(daysBefore("2026-11-03", 7)).toBe("2026-10-27");
    expect(daysBefore("2026-11-03", -1)).toBe("2026-11-04");
  });
});

describe("latestRows", () => {
  it("keeps each source's latest row on or before the day", () => {
    const rows = [
      row(A, "2026-11-01", { identities: 1 }),
      row(A, "2026-11-05", { identities: 5 }),
      row(A, "2026-11-09", { identities: 9 }),
      row(B, "2026-11-02", { identities: 2 }),
    ];
    const latest = latestRows(rows, "2026-11-06");
    expect(latest.get(A)?.identities).toBe(5);
    expect(latest.get(B)?.identities).toBe(2);
  });
});

describe("snapshotOn", () => {
  it("sums the sources and names those with no row by then", () => {
    const rows = [row(A, "2026-11-01", { identities: 3, high: 1 }), row(B, "2026-11-10")];
    const snapshot = snapshotOn(rows, [A, B], "2026-11-05");
    expect(snapshot.totals.identities).toBe(3);
    expect(snapshot.totals.high).toBe(1);
    expect(snapshot.missing).toEqual([B]);
    expect(snapshot.backfilled).toBe(false);
  });

  it("leaves out rows of sources it was not asked for", () => {
    const rows = [row(A, "2026-11-01", { identities: 3 }), row(B, "2026-11-01", { identities: 4 })];
    expect(snapshotOn(rows, [A], "2026-11-05").totals.identities).toBe(3);
  });

  it("says when a row it used was rebuilt from history", () => {
    const rows = [row(A, "2026-11-01", { backfilled: true })];
    expect(snapshotOn(rows, [A], "2026-11-05").backfilled).toBe(true);
  });
});

describe("changeOf", () => {
  const now = snapshotOn(
    [row(A, "2026-11-19", { identities: 10, privileged: 2 })],
    [A],
    "2026-11-19",
  );

  it("tells a rise, a fall and no change", () => {
    expect(changeOf("identities", now, weekOld(7), names)).toEqual({ known: true, by: 3 });
    expect(changeOf("identities", now, weekOld(12), names)).toEqual({ known: true, by: -2 });
    expect(changeOf("identities", now, weekOld(10), names)).toEqual({ known: true, by: 0 });
  });

  it("is unknown when a source has no counts from a week ago", () => {
    const then = snapshotOn([], [A], "2026-11-12");
    expect(changeOf("identities", now, then, names)).toEqual({
      known: false,
      why: "no counts from 7 days ago for a",
    });
  });

  it("is unknown for what a rebuilt row takes from later values, and known for the rest", () => {
    const then = snapshotOn(
      [row(A, "2026-11-12", { identities: 8, privileged: 1, backfilled: true })],
      [A],
      "2026-11-12",
    );
    expect(changeOf("identities", now, then, names)).toEqual({ known: true, by: 2 });
    for (const measure of ["privileged", "agents", "external"] as const) {
      expect(changeOf(measure, now, then, names).known).toBe(false);
    }
  });
});

describe("series", () => {
  it("starts at the first day with counts and carries a day without a row", () => {
    const rows = [row(A, "2026-11-02", { identities: 2 }), row(A, "2026-11-04", { identities: 4 })];
    const points = series(rows, [A], { first: "2026-11-01", last: "2026-11-05" }, (latest) => [
      latest.get(A)?.identities ?? 0,
    ]);
    expect(points).toEqual([
      { day: "2026-11-02", values: [2] },
      { day: "2026-11-03", values: [2] },
      { day: "2026-11-04", values: [4] },
      { day: "2026-11-05", values: [4] },
    ]);
  });

  it("ignores rows of sources it was not asked for", () => {
    const rows = [row(B, "2026-11-02", { identities: 2 })];
    expect(series(rows, [A], { first: "2026-11-01", last: "2026-11-03" }, () => [1])).toEqual([]);
  });
});
