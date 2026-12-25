import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider, createMemoryRouter, useLocation } from "react-router";
import { describe, expect, it } from "vitest";

import { formatDate } from "@/identities/format";
import type { components } from "@/api/schema";
import { type DailyCounts, daysBefore, utcDay } from "@/overview/counts";
import { TrendPanel } from "@/overview/TrendPanel";

const ENTRA = "11111111-1111-4111-8111-111111111111";
const AZURE = "22222222-2222-4222-8222-222222222222";
const today = utcDay(new Date());
const ago = (days: number) => daysBefore(today, days);

const sources = [
  { id: ENTRA, name: "contoso" },
  { id: AZURE, name: "contoso-azure" },
];

type Health = components["schemas"]["Health"];

/** Each source's latest scan, finished the given number of days ago. Null means never scanned. */
function healthOf(scans: Record<string, number | null>): Health {
  return {
    database: { reachable: true },
    scheduler: { state: "running" },
    api_tokens: { expiring: 0, expired_in_use: 0 },
    sources: sources.map((source) => {
      const daysAgo = scans[source.id] ?? null;
      return {
        id: source.id,
        name: source.name,
        integration: "entra",
        ...(daysAgo === null
          ? {}
          : {
              latest_run: {
                id: `run-${source.name}`,
                state: "complete",
                finished_at: `${ago(daysAgo)}T12:00:00Z`,
              },
            }),
        units_not_complete: [],
        held_units: [],
        expired_credentials: 0,
        expiring_credentials: 0,
        areas: [],
      };
    }),
  };
}

const scannedToday = healthOf({ [ENTRA]: 0, [AZURE]: 0 });

function daily(id: string, day: string, identities: number): DailyCounts {
  return {
    source_id: id,
    day,
    identities,
    high: 0,
    medium: 0,
    low: 0,
    privileged: 0,
    agents: 0,
    external: 0,
    backfilled: false,
  };
}

/** Shows the page's address, so a test can read the chosen window. */
function Address() {
  const location = useLocation();
  return <output aria-label="address">{location.search}</output>;
}

function renderTrend(rows: DailyCounts[], path = "/", health: Health | undefined = scannedToday) {
  const router = createMemoryRouter(
    [
      {
        path: "/",
        element: (
          <>
            <TrendPanel
              daily={{ data: rows, error: null }}
              sources={{ data: sources, error: null }}
              health={health}
              today={today}
            />
            <Address />
          </>
        ),
      },
    ],
    { initialEntries: [path] },
  );
  render(<RouterProvider router={router} />);
  return screen.getByRole("region", { name: "Identities over time" });
}

function startsOn(trend: HTMLElement, day: string) {
  expect(
    within(trend).getByText(new RegExp(`^Identities per day from ${formatDate(day)}: `)),
  ).toBeInTheDocument();
}

const button = (trend: HTMLElement, name: string) => within(trend).getByRole("button", { name });

describe("the trend's window", () => {
  // Entra was scanned 80 days ago and today. Azure was scanned only 40 days ago.
  const rows = [daily(ENTRA, ago(80), 10), daily(ENTRA, today, 12), daily(AZURE, ago(40), 5)];

  it("shows 90 days by default, from the first scan", () => {
    const trend = renderTrend(rows);
    expect(button(trend, "90 days")).toHaveAttribute("aria-pressed", "true");
    startsOn(trend, ago(80));
  });

  it("keeps a source not scanned within a shorter window at its latest earlier counts", async () => {
    const trend = renderTrend(rows);
    await userEvent.click(button(trend, "30 days"));
    expect(button(trend, "30 days")).toHaveAttribute("aria-pressed", "true");
    startsOn(trend, ago(29));
    // Azure's 5 from 40 days ago still count: 10 + 5 then, 12 + 5 today.
    expect(
      within(trend).getByText(/: Identities 15 then, 17 today\.$/, { exact: false }),
    ).toBeInTheDocument();
    expect(screen.getByRole("status", { name: "address" })).toHaveTextContent("?trend_days=30");
  });

  it.each([30, 60])("starts at each source's first scan within %i days", async (days) => {
    const trend = renderTrend([daily(ENTRA, ago(20), 3), daily(ENTRA, today, 4)]);
    await userEvent.click(button(trend, `${days} days`));
    expect(button(trend, `${days} days`)).toHaveAttribute("aria-pressed", "true");
    startsOn(trend, ago(20));
  });

  it.each([30, 60])(
    "starts by source once every source has counts, within %i days",
    async (days) => {
      const trend = renderTrend([
        daily(ENTRA, ago(80), 10),
        daily(AZURE, ago(10), 5),
        daily(ENTRA, today, 11),
      ]);
      await userEvent.click(button(trend, `${days} days`));
      await userEvent.click(button(trend, "By source"));
      expect(within(trend).getByText("contoso-azure")).toBeVisible();
      startsOn(trend, ago(10));
    },
  );

  it("starts by source at the window's first day when every source had counts before it", async () => {
    const trend = renderTrend(rows);
    await userEvent.click(button(trend, "By source"));
    startsOn(trend, ago(40));
    await userEvent.click(button(trend, "30 days"));
    expect(within(trend).getByText("contoso-azure")).toBeVisible();
    startsOn(trend, ago(29));
    await userEvent.click(button(trend, "60 days"));
    startsOn(trend, ago(40));
  });

  it("keeps the choice in the address, so a reload or a link shows the same window", () => {
    const trend = renderTrend(rows, "/?trend_days=60");
    expect(button(trend, "60 days")).toHaveAttribute("aria-pressed", "true");
    startsOn(trend, ago(59));
  });

  it("returns to 90 days and a bare address", async () => {
    const trend = renderTrend(rows, "/?trend_days=30");
    await userEvent.click(button(trend, "90 days"));
    startsOn(trend, ago(80));
    expect(screen.getByRole("status", { name: "address" })).toBeEmptyDOMElement();
  });

  it("reads a window it does not offer as 90 days", () => {
    const trend = renderTrend(rows, "/?trend_days=7");
    expect(button(trend, "90 days")).toHaveAttribute("aria-pressed", "true");
    startsOn(trend, ago(80));
  });

  it("says in words when a window holds fewer than two days", async () => {
    const trend = renderTrend([daily(ENTRA, today, 4)]);
    await userEvent.click(button(trend, "30 days"));
    expect(within(trend).getByText(/^Only one day of counts so far/)).toBeInTheDocument();
  });
});

describe("sources the trend leaves out", () => {
  // Entra was scanned within the window and Azure last 120 days ago, so the 90 days read have no
  // row for Azure.
  const rows = [daily(ENTRA, ago(80), 10), daily(ENTRA, today, 12)];
  const azureOld = healthOf({ [ENTRA]: 0, [AZURE]: 120 });
  const leftOut = /^No counts from the last 90 days, so left out of this chart:/;

  it("names a source last scanned 120 days ago, links it and leaves it out of the totals", () => {
    const trend = renderTrend(rows, "/", azureOld);
    const note = within(trend).getByText(leftOut);
    expect(within(note).getByRole("link", { name: "contoso-azure" })).toHaveAttribute(
      "href",
      `/sources/${AZURE}`,
    );
    expect(within(note).queryByRole("link", { name: "contoso" })).toBeNull();
    expect(
      within(trend).getByText(/: Identities 10 then, 12 today\.$/, { exact: false }),
    ).toBeInTheDocument();
  });

  it("names no source scanned inside the window", () => {
    const trend = renderTrend([...rows, daily(AZURE, ago(40), 5)], "/", azureOld);
    expect(within(trend).queryByText(leftOut)).toBeNull();
  });

  it.each([30, 60, 90])("keeps the note in the %i-day window and by source", async (days) => {
    const trend = renderTrend(rows, "/?trend_days=30", azureOld);
    await userEvent.click(button(trend, `${days} days`));
    await userEvent.click(button(trend, "By source"));
    const note = within(trend).getByText(leftOut);
    expect(within(note).getByRole("link", { name: "contoso-azure" })).toBeInTheDocument();
  });

  it("names them even when no source has counts to draw", () => {
    const trend = renderTrend([], "/", healthOf({ [ENTRA]: 100, [AZURE]: 120 }));
    const note = within(trend).getByText(leftOut);
    expect(
      within(note)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["contoso", "contoso-azure"]);
    expect(within(trend).queryByText(/^No counts yet/)).toBeNull();
  });

  it("names a source whose latest scan finished yesterday but left no counts", () => {
    const trend = renderTrend(rows, "/", healthOf({ [ENTRA]: 0, [AZURE]: 1 }));
    const note = within(trend).getByText(leftOut);
    expect(within(note).getByRole("link", { name: "contoso-azure" })).toBeInTheDocument();
  });

  it("leaves a source never scanned to the coverage note, which says not scanned yet", () => {
    const trend = renderTrend(rows, "/", healthOf({ [ENTRA]: 0, [AZURE]: null }));
    expect(within(trend).queryByText(leftOut)).toBeNull();
  });

  it("names every source without counts until the latest scans load", () => {
    const trend = renderTrend(rows, "/", undefined);
    const note = within(trend).getByText(leftOut);
    expect(within(note).getByRole("link", { name: "contoso-azure" })).toBeInTheDocument();
  });

  it("names a source whose only counts are dated after today, so not drawn", () => {
    const trend = renderTrend([...rows, daily(AZURE, ago(-1), 5)], "/", azureOld);
    const note = within(trend).getByText(leftOut);
    expect(within(note).getByRole("link", { name: "contoso-azure" })).toBeInTheDocument();
  });
});
