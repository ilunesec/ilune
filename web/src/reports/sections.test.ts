import { describe, expect, it } from "vitest";

import { type Report, rowCount, sectionsOf, sinceOf } from "@/reports/sections";

const NOW = new Date("2026-11-19T15:30:00Z");

describe("sinceOf", () => {
  it("starts today at midnight UTC", () => {
    expect(sinceOf("today", NOW)).toBe("2026-11-19T00:00:00.000Z");
  });

  it("starts a period of days that many days before now", () => {
    expect(sinceOf("7", NOW)).toBe("2026-11-12T15:30:00.000Z");
    expect(sinceOf("90", NOW)).toBe("2026-08-21T15:30:00.000Z");
  });
});

describe("rowCount", () => {
  it("adds up every table's total, the coverage rows too, whatever rows it holds", () => {
    const report: Report = {
      name: "changes_and_coverage",
      title: "Changes and coverage",
      columns: ["section", "source"],
      rows: [
        ["change", "a"],
        ["coverage", "b"],
        ["coverage", "c"],
      ],
      sections: [
        { name: "main", total: 40 },
        { name: "coverage", total: 2 },
      ],
      row_sources: [],
    };
    const sections = sectionsOf(report);
    expect(sections.map((section) => section.rows.length)).toEqual([1, 2]);
    expect(rowCount(sections)).toBe(42);
  });
});

describe("the privileged report", () => {
  const report: Report = {
    name: "privileged",
    title: "Privileged NHIs",
    columns: ["source", "key", "name", "grant", "earlier_read"],
    rows: [
      ["a", "sp-1", "billing", "Owner", "false"],
      ["a", "sp-2", "export", "Contributor", "true"],
    ],
    sections: [
      { name: "main", total: 1 },
      { name: "earlier_read", total: 1 },
    ],
    row_sources: [],
  };

  it("puts grants known only from an earlier read apart, without the flag as a column", () => {
    const [current, earlier] = sectionsOf(report);
    expect(current?.rows.map((row) => row[1])).toEqual(["sp-1"]);
    expect(earlier?.rows.map((row) => row[1])).toEqual(["sp-2"]);
    expect(earlier?.unread).toBe(true);
    expect(earlier?.title).toBe("From an earlier read");
    expect(current?.columns.map((column) => column.name)).not.toContain("earlier_read");
  });

  it("points to the earlier reads when every grant is one, not to nothing", () => {
    const allEarlier: Report = {
      ...report,
      rows: report.rows.map((row) => [...row.slice(0, 4), "true"]),
      sections: [
        { name: "main", total: 0 },
        { name: "earlier_read", total: 2 },
      ],
    };
    const [current] = sectionsOf(allEarlier);
    expect(current?.rows).toHaveLength(0);
    expect(current?.empty).toMatch(/from an earlier read; see below/);
    const [none] = sectionsOf({ ...report, rows: [], sections: [] });
    expect(none?.empty).toBeUndefined();
  });
});
