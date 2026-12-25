import { describe, expect, it } from "vitest";

import { daysAgo, daysUntil, inDays } from "@/identities/format";

const now = new Date("2026-11-03T12:00:00Z");

describe("days", () => {
  it("counts something that passed an hour ago as passed, not as today", () => {
    expect(daysUntil("2026-11-03T11:00:00Z", now)).toBe(-1);
    expect(daysUntil("2026-11-03T18:00:00Z", now)).toBe(0);
    expect(daysUntil("2026-11-05T12:00:00Z", now)).toBe(2);
  });

  it("says today, yesterday, or how many days ago", () => {
    expect(daysAgo("2026-11-03T09:00:00Z", now)).toBe("Today");
    expect(daysAgo("2026-11-02T09:00:00Z", now)).toBe("Yesterday");
    expect(daysAgo("2026-10-24T12:00:00Z", now)).toBe("10 days ago");
  });

  it("names the UTC date, however few hours have passed", () => {
    const morning = new Date("2026-11-03T08:00:00Z");
    expect(daysAgo("2026-11-03T00:00:00Z", morning)).toBe("Today");
    expect(daysAgo("2026-11-02T23:00:00Z", morning)).toBe("Yesterday");
    expect(daysAgo("2026-11-01T23:00:00Z", morning)).toBe("2 days ago");
  });

  it("does not call early tomorrow today", () => {
    expect(inDays(daysUntil("2026-11-04T01:00:00Z", now))).toBe("in less than a day");
  });

  it("phrases what is ahead", () => {
    expect(inDays(0)).toBe("in less than a day");
    expect(inDays(1)).toBe("in 1 day");
    expect(inDays(12)).toBe("in 12 days");
  });
});
