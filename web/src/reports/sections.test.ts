import { describe, expect, it } from "vitest";

import { type Report, rowCount, sectionsOf, sinceOf, sourcesOf } from "@/reports/sections";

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
  it("counts the rows of every section, the coverage rows too", () => {
    const report: Report = {
      name: "changes_and_coverage",
      title: "Changes and coverage",
      columns: ["section", "source"],
      rows: [
        ["change", "a"],
        ["coverage", "b"],
        ["coverage", "c"],
      ],
    };
    const sections = sectionsOf(report);
    expect(sections.map((section) => section.rows.length)).toEqual([1, 2]);
    expect(rowCount(sections)).toBe(3);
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
    };
    const [current] = sectionsOf(allEarlier);
    expect(current?.rows).toHaveLength(0);
    expect(current?.empty).toMatch(/from an earlier read; see below/);
    const [none] = sectionsOf({ ...report, rows: [] });
    expect(none?.empty).toBeUndefined();
  });

  it("counts a source that only recorded a grant among the report's sources, once", () => {
    const granted: Report = {
      ...report,
      columns: [...report.columns, "grant_source"],
      rows: [
        ["entra", "sp-1", "billing", "Owner", "false", "azure"],
        ["entra", "sp-2", "export", "Contributor", "true", "azure"],
        ["entra", "sp-3", "audit", "Reader", "false", "entra"],
      ],
      row_refs: [{ source_id: "id-1" }, { source_id: "id-1" }, { source_id: "id-1" }],
      coverage: [
        {
          source_id: "id-1",
          source: "entra",
          integration: "entra",
          complete: true,
          areas_known: true,
          areas_not_read: [],
          held_units: [],
        },
        {
          source_id: "id-2",
          source: "azure",
          integration: "azure",
          complete: true,
          areas_known: true,
          areas_not_read: [],
          held_units: [],
        },
      ],
    };
    expect(sourcesOf(granted, sectionsOf(granted))).toEqual([
      { id: "id-1", name: "entra" },
      { id: "id-2", name: "azure" },
    ]);
  });
});
