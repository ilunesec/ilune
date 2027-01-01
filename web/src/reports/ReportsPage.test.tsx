import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { components } from "@/api/schema";
import { fileName } from "@/reports/queries";
import { fakeControlPlane, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };

const DAY = 86_400_000;
const inDays = (days: number) => new Date(Date.now() + days * DAY).toISOString();

const SOURCE = "11111111-1111-4111-8111-111111111111";
const AZURE = "22222222-2222-4222-8222-222222222222";
const SP_1 = "33333333-3333-4333-8333-333333333333";
const SP_9 = "44444444-4444-4444-8444-444444444444";
const APP_1 = "55555555-5555-4555-8555-555555555555";

const list = [
  { name: "credential_expiry", title: "Credential expiry" },
  { name: "stale_and_orphaned", title: "Stale and orphaned NHIs" },
  { name: "privileged", title: "Privileged NHIs" },
  { name: "changes_and_coverage", title: "Changes and coverage" },
];

const expiryColumns = [
  "source",
  "record_type",
  "key",
  "kind",
  "name",
  "holder",
  "expiry",
  "created_at",
  "status",
];

function expiryRow(name: string, expiry: string, status: string) {
  return ["contoso", "credential", `key-${name}`, "secret", name, "app-1", expiry, "", status];
}

const expiry = {
  name: "credential_expiry",
  title: "Credential expiry",
  columns: expiryColumns,
  rows: [
    expiryRow("soon-secret", inDays(10), "expires within 30 days"),
    expiryRow("later-secret", inDays(75), "expires within 90 days"),
    expiryRow("forever-secret", "none", "no expiry"),
    [
      ...expiryRow("old-key", inDays(80), "expires within 90 days; not rotated").slice(0, 3),
      "key",
      "old-key",
      "app-1",
      inDays(80),
      inDays(-120),
      "expires within 90 days; not rotated",
    ],
  ],
  sections: [{ name: "main", total: 4 }],
  row_sources: [{ source_id: SOURCE, source: "contoso" }],
  // Each credential links to its holder, app-1.
  row_refs: Array.from({ length: 4 }, () => ({ source_id: SOURCE, object_id: APP_1 })),
};

const stale = {
  name: "stale_and_orphaned",
  title: "Stale and orphaned NHIs",
  columns: ["source", "key", "name", "issue", "last_used_at"],
  rows: [
    ["contoso", "sp-1", "billing-sync", "stale", inDays(-120)],
    ["contoso", "sp-2", "nightly-export", "usage_not_measured", ""],
  ],
  row_refs: [{ source_id: SOURCE, object_id: SP_1 }, { source_id: SOURCE }],
  sections: [
    { name: "main", total: 1 },
    { name: "usage_not_measured", total: 1 },
  ],
  row_sources: [{ source_id: SOURCE, source: "contoso" }],
};

const privileged = {
  name: "privileged",
  title: "Privileged NHIs",
  columns: ["source", "key", "name", "origin", "grant", "target", "target_name", "earlier_read"],
  rows: [],
  sections: [
    { name: "main", total: 0 },
    { name: "earlier_read", total: 0 },
  ],
  row_sources: [],
};

const changes = {
  name: "changes_and_coverage",
  title: "Changes and coverage",
  columns: ["section", "source", "at", "event", "record_type", "key", "detail"],
  rows: [
    ["change", "contoso", inDays(-2), "appeared", "identity", "sp-9", ""],
    ["coverage", "contoso-azure", inDays(-1), "partial", "", "secrets/sub-1", "permission_missing"],
  ],
  row_refs: [{ source_id: SOURCE, object_id: SP_9 }, { source_id: AZURE }],
  sections: [
    { name: "main", total: 1 },
    { name: "coverage", total: 1 },
  ],
  row_sources: [
    { source_id: SOURCE, source: "contoso" },
    { source_id: AZURE, source: "contoso-azure" },
  ],
};

type Coverage = components["schemas"]["ReportCoverage"];

const read: Coverage = {
  source_id: SOURCE,
  source: "contoso",
  integration: "entra",
  complete: true,
  latest_run: { id: "r1", state: "complete", finished_at: inDays(-1) },
  areas_known: true,
  areas_not_read: [],
  held_units: [],
};

const unread: Coverage = {
  source_id: AZURE,
  source: "contoso-azure",
  integration: "azure",
  complete: false,
  latest_run: { id: "r2", state: "partial", finished_at: inDays(-1) },
  areas_known: true,
  areas_not_read: ["secrets"],
  held_units: [],
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

const REPORTS = { expiry, stale, privileged, changes };

/** The expiry rows in a window. The control plane picks them by expiry or rotation. */
function expiryWithin(request: Request): string[][] {
  const days = Number(new URL(request.url).searchParams.get("window_days") ?? "90");
  return expiry.rows.filter((row) => {
    const at = Date.parse(row[6] ?? "");
    return (
      (row[8] ?? "").includes("not rotated") || Number.isNaN(at) || at < Date.now() + days * DAY
    );
  });
}

/** Every report with the coverage given, as the control plane builds them. */
function reportsWith(coverage: Coverage[]): Handlers {
  const handlers: Handlers = Object.fromEntries(
    Object.values(REPORTS).map((report) => [
      `GET /reports/${report.name}`,
      { status: 200, body: { ...report, built_at: inDays(0), coverage } },
    ]),
  );
  handlers["GET /reports/credential_expiry"] = (request: Request) => {
    const rows = expiryWithin(request);
    // app-1 holds every expiry row, so the refs of the kept rows are the first ones.
    const refs = expiry.row_refs.slice(0, rows.length);
    const sections = [{ name: "main", total: rows.length }];
    return {
      status: 200,
      body: { ...expiry, rows, row_refs: refs, sections, built_at: inDays(0), coverage },
    };
  };
  return handlers;
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

function controlPlane(overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: viewer },
    "GET /reports": { status: 200, body: list },
    ...reportsWith([read, unread]),
    "GET /reports/credential_expiry/download": { status: 200, body: "source,key" },
    "GET /reports/changes_and_coverage/download": { status: 200, body: "section,source" },
    ...overrides,
  });
}

function rowOf(title: string): HTMLElement {
  const row = screen.getByText(title, { selector: "strong" }).closest("tr");
  if (row === null) throw new Error(`no row for ${title}`);
  return row;
}

function viewRegion(title: string): HTMLElement {
  return screen.getByRole("region", { name: title });
}

/** A report's button in its row of the list. A role query over the whole page is slow. */
async function rowButton(title: string, action: "View" | "Download CSV"): Promise<HTMLElement> {
  await screen.findByText(title, { selector: "strong" });
  const name = action === "View" ? `View ${title}` : `Download CSV of ${title}`;
  return within(rowOf(title)).getByRole("button", { name });
}

function requestsTo(plane: ReturnType<typeof fakeControlPlane>, path: string): URL[] {
  return plane.requests
    .map((request) => new URL(request.url))
    .filter((url) => url.pathname === `/api/v1${path}`);
}

describe("the reports list", () => {
  it("says the reports load while they do", () => {
    renderApp("/reports", {
      controlPlane: controlPlane({ "GET /reports": () => new Promise(() => {}) }),
    });
    return waitFor(() => expect(screen.getByText("Loading reports…")).toBeInTheDocument());
  });

  it("lists each report with the rows its view shows and its sources", async () => {
    renderApp("/reports", { controlPlane: controlPlane() });
    await screen.findByText("Credential expiry", { selector: "strong" });
    // The 30-day window counts the secret that expires soon, the one that never expires and the key
    // not rotated.
    await waitFor(() => expect(within(rowOf("Credential expiry")).getByText("3")).toBeVisible());
    expect(within(rowOf("Stale and orphaned NHIs")).getByText("2")).toBeVisible();
    expect(within(rowOf("Privileged NHIs")).getByText("0")).toBeVisible();
    expect(within(rowOf("Privileged NHIs")).getByText("None")).toBeVisible();
    const changesRow = rowOf("Changes and coverage");
    expect(within(changesRow).getByText("2")).toBeVisible();
    expect(within(changesRow).getByText("contoso, contoso-azure")).toBeInTheDocument();
  });

  it("calls a count unknown, never zero, when its report cannot load", async () => {
    renderApp("/reports", {
      controlPlane: controlPlane({ "GET /reports/privileged": problem(500, "database down") }),
    });
    await screen.findByText("Privileged NHIs", { selector: "strong" });
    await waitFor(() =>
      expect(within(rowOf("Privileged NHIs")).getAllByText("Unknown")).toHaveLength(2),
    );
    expect(within(rowOf("Privileged NHIs")).queryByText("0")).not.toBeInTheDocument();
  });

  it("says when the reports cannot load", async () => {
    renderApp("/reports", {
      controlPlane: controlPlane({ "GET /reports": problem(500, "database down") }),
    });
    expect(
      await screen.findByText(
        "Ilune could not load the reports: database down Try again in a moment.",
      ),
    ).toBeInTheDocument();
  });

  it("says when the signed-in role may not read reports", async () => {
    renderApp("/reports", {
      controlPlane: controlPlane({ "GET /reports": problem(403, "not allowed") }),
    });
    expect(await screen.findByText(/Your role may not read reports/)).toBeInTheDocument();
  });
});

describe("what the reports may miss", () => {
  it("names each source whose latest scans left an area unread", async () => {
    renderApp("/reports", { controlPlane: controlPlane() });
    expect(await screen.findByText(/These reports may not match every source/)).toBeInTheDocument();
    const note = screen.getByText(/These reports may not match every source/).closest("div");
    expect(screen.getByText("contoso-azure:").closest("li")).toHaveTextContent("Key Vault secrets");
    expect(note).not.toHaveTextContent("contoso:");
  });

  it("names a source not scanned yet", async () => {
    const { latest_run: _, ...never } = read;
    const unscanned: Coverage = { ...never, complete: false, areas_not_read: ["applications"] };
    renderApp("/reports", { controlPlane: controlPlane(reportsWith([unscanned])) });
    expect(await screen.findByText("not scanned yet")).toBeInTheDocument();
  });

  it("says nothing is missing only when every area was read", async () => {
    renderApp("/reports", { controlPlane: controlPlane(reportsWith([read])) });
    await screen.findByText("Credential expiry", { selector: "strong" });
    await waitFor(() => expect(within(rowOf("Credential expiry")).getByText("3")).toBeVisible());
    expect(screen.queryByText(/These reports may not match/)).not.toBeInTheDocument();
    expect(screen.queryByText(/cannot say whether/)).not.toBeInTheDocument();
  });

  it("names the areas whose removals the deletion threshold held", async () => {
    const held: Coverage = { ...read, complete: false, held_units: ["applications/tenant-1"] };
    renderApp("/reports", { controlPlane: controlPlane(reportsWith([held])) });
    expect(
      await screen.findByText("Applications: removals held by the deletion threshold"),
    ).toBeInTheDocument();
  });

  it("names a source whose latest scan failed, whatever earlier scans read", async () => {
    const failed: Coverage = {
      ...read,
      complete: false,
      latest_run: { id: "r3", state: "failed", finished_at: inDays(0) },
    };
    renderApp("/reports", { controlPlane: controlPlane(reportsWith([failed])) });
    expect(await screen.findByText("latest scan failed")).toBeInTheDocument();
  });

  it("calls a source's areas unknown when Ilune does not know its integration", async () => {
    const unknown: Coverage = { ...read, complete: false, areas_known: false };
    renderApp("/reports", { controlPlane: controlPlane(reportsWith([unknown, unread])) });
    expect(await screen.findByText("which areas were read is unknown")).toBeInTheDocument();
    expect(screen.getByText("contoso-azure:").closest("li")).toHaveTextContent("Key Vault secrets");
  });
});

describe("what the reports may miss, as the reports give it", () => {
  it("names a source the control plane calls not complete, though it gives no reason", async () => {
    renderApp("/reports", {
      controlPlane: controlPlane(reportsWith([{ ...read, complete: false }])),
    });
    expect(await screen.findByText("not complete")).toBeInTheDocument();
  });

  it("names a source once, with each reason any report gives", async () => {
    const held: Coverage = { ...unread, held_units: ["vaults/sub-1"] };
    renderApp("/reports", {
      controlPlane: controlPlane({
        ...reportsWith([read, unread]),
        "GET /reports/privileged": {
          status: 200,
          body: { ...privileged, built_at: inDays(0), coverage: [read, held] },
        },
      }),
    });
    await screen.findByText(/These reports may not match every source/);
    await waitFor(() =>
      expect(screen.getByText("contoso-azure:").closest("li")).toHaveTextContent(
        "Key vaults: removals held by the deletion threshold",
      ),
    );
    expect(screen.getAllByText("contoso-azure:")).toHaveLength(1);
  });

  it("keeps naming what the loaded reports miss while another report loads", async () => {
    renderApp("/reports", {
      controlPlane: controlPlane({ "GET /reports/privileged": () => new Promise(() => {}) }),
    });
    expect(await screen.findByText(/These reports may not match every source/)).toBeInTheDocument();
    expect(screen.getByText("contoso-azure:").closest("li")).toHaveTextContent("Key Vault secrets");
    expect(screen.queryByText(/cannot say whether/)).not.toBeInTheDocument();
  });

  it("says the areas are unknown and names those it knows were not read", async () => {
    const both: Coverage = { ...unread, areas_known: false };
    renderApp("/reports", { controlPlane: controlPlane(reportsWith([both])) });
    expect(
      await screen.findByText("which areas were read is unknown; Key Vault secrets"),
    ).toBeInTheDocument();
  });

  it("does not ask for the health or the integrations", async () => {
    const plane = controlPlane();
    renderApp("/reports", { controlPlane: plane });
    await screen.findByText(/These reports may not match every source/);
    expect(requestsTo(plane, "/health")).toHaveLength(0);
    expect(requestsTo(plane, "/integrations")).toHaveLength(0);
  });

  it("says it cannot tell when a report cannot load", async () => {
    renderApp("/reports", {
      controlPlane: controlPlane({ "GET /reports/stale_and_orphaned": problem(500, "down") }),
    });
    expect(
      await screen.findByText(/it cannot say whether these reports are complete/),
    ).toBeInTheDocument();
  });

  it("says it cannot tell when a report carries no coverage", async () => {
    renderApp("/reports", {
      controlPlane: controlPlane({ "GET /reports/privileged": { status: 200, body: privileged } }),
    });
    expect(
      await screen.findByText(/it cannot say whether these reports are complete/),
    ).toBeInTheDocument();
  });
});

describe("a report view's pickers", () => {
  it("asks the control plane for the window picked", async () => {
    const plane = controlPlane();
    renderApp("/reports", { controlPlane: plane });
    await userEvent.click(await rowButton("Credential expiry", "View"));
    const view = viewRegion("Credential expiry");
    expect(await within(view).findByText("soon-secret")).toBeVisible();
    expect(within(view).queryByText("later-secret")).not.toBeInTheDocument();
    expect(within(view).getByText("old-key")).toBeVisible();
    expect(within(view).getByText("3 rows")).toBeVisible();
    const windows = () =>
      requestsTo(plane, "/reports/credential_expiry").map((url) =>
        url.searchParams.get("window_days"),
      );
    expect(windows()).toEqual(["30"]);

    await userEvent.selectOptions(within(view).getByRole("combobox"), "90");
    expect(await within(view).findByText("later-secret")).toBeVisible();
    expect(within(view).getByText("4 rows")).toBeVisible();
    expect(windows()).toEqual(["30", "90"]);
  });

  it("asks for the changes of the period picked", async () => {
    const plane = controlPlane();
    renderApp("/reports?view=changes_and_coverage", { controlPlane: plane });
    const view = await screen.findByRole("region", { name: "Changes and coverage" });
    await within(view).findByText("sp-9");
    const first = requestsTo(plane, "/reports/changes_and_coverage")[0];
    const since = Date.parse(first?.searchParams.get("since") ?? "");
    expect(Math.abs(Date.now() - 7 * DAY - since)).toBeLessThan(60_000);

    await userEvent.selectOptions(within(view).getByRole("combobox"), "30");
    await waitFor(() => expect(requestsTo(plane, "/reports/changes_and_coverage")).toHaveLength(2));
    const thirty = requestsTo(plane, "/reports/changes_and_coverage")[1];
    const sinceThirty = Date.parse(thirty?.searchParams.get("since") ?? "");
    expect(Math.abs(Date.now() - 30 * DAY - sinceThirty)).toBeLessThan(60_000);

    await userEvent.selectOptions(within(view).getByRole("combobox"), "today");
    await waitFor(() => expect(requestsTo(plane, "/reports/changes_and_coverage")).toHaveLength(3));
    const today = requestsTo(plane, "/reports/changes_and_coverage")[2];
    const midnight = `${new Date().toISOString().slice(0, 10)}T00:00:00.000Z`;
    expect(today?.searchParams.get("since")).toBe(midnight);
  });

  it("keeps the picker, and the earlier rows marked as such, while a new period loads", async () => {
    let reads = 0;
    renderApp("/reports?view=changes_and_coverage", {
      controlPlane: controlPlane({
        "GET /reports/changes_and_coverage": () => {
          reads += 1;
          return reads === 1 ? { status: 200, body: changes } : new Promise(() => {});
        },
      }),
    });
    const view = await screen.findByRole("region", { name: "Changes and coverage" });
    await within(view).findByText("sp-9");
    const picker = within(view).getByRole("combobox");
    await userEvent.selectOptions(picker, "30");
    expect(await within(view).findByText(/Loading the period you picked/)).toBeVisible();
    expect(picker).toBeInTheDocument();
    expect(picker).toHaveValue("30");
    expect(within(rowOf("Changes and coverage")).getAllByText("Loading…")).toHaveLength(2);
  });

  it("keeps the picker when a new period fails, so another can be picked", async () => {
    let reads = 0;
    renderApp("/reports?view=changes_and_coverage", {
      controlPlane: controlPlane({
        "GET /reports/changes_and_coverage": () => {
          reads += 1;
          return reads === 1 ? { status: 200, body: changes } : problem(500, "database down");
        },
      }),
    });
    const view = await screen.findByRole("region", { name: "Changes and coverage" });
    await within(view).findByText("sp-9");
    await userEvent.selectOptions(within(view).getByRole("combobox"), "90");
    expect(
      await within(view).findByText(/could not refresh the Changes and coverage report/),
    ).toBeVisible();
    expect(within(view).getByRole("combobox")).toHaveValue("90");
  });
});

describe("a report view's tables", () => {
  it("shows the changes and, apart, the areas not read with why", async () => {
    renderApp("/reports?view=changes_and_coverage", { controlPlane: controlPlane() });
    const view = await screen.findByRole("region", { name: "Changes and coverage" });
    expect(await within(view).findByText("Appeared")).toBeVisible();
    const coverage = within(view)
      .getByRole("heading", { name: /Areas not read completely/ })
      .closest("div");
    if (coverage === null) throw new Error("no coverage section");
    expect(within(coverage).getByText(/^Key Vault secrets/)).toHaveTextContent(
      "Key Vault secretssub-1",
    );
    expect(within(coverage).getByText("Partly read")).toBeVisible();
    expect(
      within(coverage).getByText("The scanner's identity lacks a permission for this area."),
    ).toBeVisible();
  });

  it("says no latest scan left an area unread when the report has no coverage rows", async () => {
    const onlyChanges = {
      ...changes,
      rows: changes.rows.slice(0, 1),
      sections: [
        { name: "main", total: 1 },
        { name: "coverage", total: 0 },
      ],
    };
    renderApp("/reports?view=changes_and_coverage", {
      controlPlane: controlPlane({
        "GET /reports/changes_and_coverage": { status: 200, body: onlyChanges },
      }),
    });
    const view = await screen.findByRole("region", { name: "Changes and coverage" });
    expect(
      await within(view).findByText(
        "No finished latest scan reported an area as not read completely.",
      ),
    ).toBeVisible();
  });

  it("keeps identities whose use is not measured apart from the stale ones", async () => {
    renderApp("/reports?view=stale_and_orphaned", { controlPlane: controlPlane() });
    const view = await screen.findByRole("region", { name: "Stale and orphaned NHIs" });
    expect(await within(view).findByText("Stale: not used in 90 days")).toBeVisible();
    const apart = within(view)
      .getByRole("heading", { name: /Last use unknown/ })
      .closest("div");
    if (apart === null) throw new Error("no not-measured section");
    expect(within(apart).getByText("nightly-export")).toBeVisible();
    expect(within(apart).queryByText("billing-sync")).not.toBeInTheDocument();
    expect(within(view).getAllByText("nightly-export")).toHaveLength(1);
  });

  it("says a report with no rows has nothing to report", async () => {
    renderApp("/reports?view=privileged", { controlPlane: controlPlane() });
    const view = await screen.findByRole("region", { name: "Privileged NHIs" });
    expect(await within(view).findByText("Nothing to report")).toBeVisible();
    expect(within(view).getByText("0 rows")).toBeVisible();
  });

  it("drops the window note while the rows shown are the earlier window's", async () => {
    let reads = 0;
    const first = reportsWith([read, unread])["GET /reports/credential_expiry"];
    renderApp("/reports?view=credential_expiry", {
      controlPlane: controlPlane({
        "GET /reports/credential_expiry": (request: Request) => {
          reads += 1;
          if (reads > 1) return new Promise(() => {});
          return typeof first === "function" ? first(request) : { status: 500 };
        },
      }),
    });
    const view = await screen.findByRole("region", { name: "Credential expiry" });
    expect(await within(view).findByText(/The CSV covers the same window/)).toBeVisible();
    await userEvent.selectOptions(within(view).getByRole("combobox"), "90");
    expect(await within(view).findByText(/Loading the window you picked/)).toBeVisible();
    expect(within(view).queryByText(/The CSV covers the same window/)).not.toBeInTheDocument();
  });

  it("says the CSV covers the window shown", async () => {
    renderApp("/reports?view=credential_expiry", { controlPlane: controlPlane() });
    const view = await screen.findByRole("region", { name: "Credential expiry" });
    expect(
      await within(view).findByText(/within 30 days.*The CSV covers the same window/),
    ).toBeVisible();
  });
});

describe("a report view's cells", () => {
  it("tells a stale identity never used from a row that leaves its use out", async () => {
    const neverUsed = ["contoso", "sp-3", "old-batch", "stale", ""];
    const unowned = ["contoso", "sp-4", "lonely-app", "no_owner", ""];
    renderApp("/reports?view=stale_and_orphaned", {
      controlPlane: controlPlane({
        "GET /reports/stale_and_orphaned": {
          status: 200,
          body: {
            ...stale,
            rows: [neverUsed, unowned],
            sections: [{ name: "main", total: 2 }],
          },
        },
      }),
    });
    const view = await screen.findByRole("region", { name: "Stale and orphaned NHIs" });
    const rowNamed = async (name: string) => {
      const row = (await within(view).findByText(name)).closest("tr");
      if (row === null) throw new Error(`no row for ${name}`);
      return row;
    };
    expect(within(await rowNamed("old-batch")).getByText("No use recorded")).toBeVisible();
    expect(within(await rowNamed("lonely-app")).getByText("Not in this report")).toBeVisible();
  });

  it("shows a report this release does not know as the API sends it", async () => {
    const newer = {
      name: "dormant_keys",
      title: "Dormant keys",
      columns: ["source", "key"],
      rows: [["contoso", "key-7"]],
      sections: [{ name: "main", total: 1 }],
      row_sources: [{ source_id: SOURCE, source: "contoso" }],
    };
    renderApp("/reports?view=dormant_keys", {
      controlPlane: controlPlane({
        "GET /reports": {
          status: 200,
          body: [...list, { name: "dormant_keys", title: "Dormant keys" }],
        },
        "GET /reports/dormant_keys": { status: 200, body: newer },
      }),
    });
    const view = await screen.findByRole("region", { name: "Dormant keys" });
    expect(await within(view).findByText("key-7")).toBeVisible();
  });

  it("says when the report cannot load", async () => {
    renderApp("/reports?view=privileged", {
      controlPlane: controlPlane({ "GET /reports/privileged": problem(500, "database down") }),
    });
    const view = await screen.findByRole("region", { name: "Privileged NHIs" });
    expect(
      await within(view).findByText(
        /Ilune could not load the Privileged NHIs report: database down/,
      ),
    ).toBeVisible();
  });
});

describe("downloading a report", () => {
  let saved: Blob[];
  let clicked: string[];

  beforeEach(() => {
    saved = [];
    clicked = [];
    // jsdom has no object URLs, so fake the browser's to see what the page saves.
    Object.assign(URL, {
      createObjectURL: vi.fn<(file: Blob) => string>((file) => {
        saved.push(file);
        return "blob:report";
      }),
      revokeObjectURL: vi.fn<(address: string) => void>(),
    });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clicked.push(this.download);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    Reflect.deleteProperty(URL, "createObjectURL");
    Reflect.deleteProperty(URL, "revokeObjectURL");
  });

  it("fetches the CSV with the bearer token and hands it to the browser", async () => {
    const plane = controlPlane();
    renderApp("/reports", { controlPlane: plane });
    await userEvent.click(await rowButton("Credential expiry", "Download CSV"));
    const name = fileName("credential_expiry", new Date());
    expect(await screen.findByText(`Downloaded ${name}.`)).toBeInTheDocument();
    expect(clicked).toEqual([name]);
    expect(saved).toHaveLength(1);
    const download = plane.requests.find((request) =>
      new URL(request.url).pathname.endsWith("/reports/credential_expiry/download"),
    );
    expect(download?.headers.get("Authorization")).toBe("Bearer id-token");
    // The file has the window the view shows.
    expect(new URL(download?.url ?? "http://x").searchParams.get("window_days")).toBe("30");
  });

  it("downloads the changes of the period the view shows", async () => {
    const plane = controlPlane();
    renderApp("/reports?view=changes_and_coverage", { controlPlane: plane });
    const view = await screen.findByRole("region", { name: "Changes and coverage" });
    await within(view).findByText("sp-9");
    await userEvent.selectOptions(within(view).getByRole("combobox"), "90");
    await waitFor(() => expect(requestsTo(plane, "/reports/changes_and_coverage")).toHaveLength(2));
    await userEvent.click(await rowButton("Changes and coverage", "Download CSV"));
    await waitFor(() => expect(clicked).toHaveLength(1));
    const shown = requestsTo(plane, "/reports/changes_and_coverage")[1];
    const [download] = requestsTo(plane, "/reports/changes_and_coverage/download");
    expect(download?.searchParams.get("since")).toBe(shown?.searchParams.get("since"));
  });

  it("says when the download fails and saves nothing", async () => {
    renderApp("/reports", {
      controlPlane: controlPlane({
        "GET /reports/credential_expiry/download": problem(500, "database down"),
      }),
    });
    await userEvent.click(await rowButton("Credential expiry", "Download CSV"));
    expect(
      await screen.findByText(
        "Ilune could not download the CSV: database down Try again in a moment.",
      ),
    ).toBeInTheDocument();
    expect(clicked).toEqual([]);
  });

  it("runs one download at a time, so each outcome is the one shown", async () => {
    let answer: ((reply: { status: number; body: unknown }) => void) | undefined;
    renderApp("/reports", {
      controlPlane: controlPlane({
        "GET /reports/credential_expiry/download": () =>
          new Promise((resolve) => {
            answer = resolve;
          }),
      }),
    });
    await userEvent.click(await rowButton("Credential expiry", "Download CSV"));
    const other = within(rowOf("Privileged NHIs")).getByRole("button", {
      name: "Download CSV of Privileged NHIs",
    });
    await waitFor(() => expect(other).toBeDisabled());
    answer?.({ status: 200, body: "source,key" });
    await waitFor(() => expect(other).toBeEnabled());
  });
});

describe("refreshing the reports", () => {
  it("reads the reports, and with them what the latest scans read, again when asked", async () => {
    const plane = controlPlane();
    renderApp("/reports", { controlPlane: plane });
    await screen.findByText("Credential expiry", { selector: "strong" });
    await waitFor(() => expect(within(rowOf("Privileged NHIs")).getByText("0")).toBeVisible());
    const before = requestsTo(plane, "/reports/privileged").length;
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(requestsTo(plane, "/reports/privileged")).toHaveLength(before + 1));
  });

  it("says it cannot tell what the reports miss when a report's refresh fails", async () => {
    let reads = 0;
    const held: Coverage = { ...read, complete: false, held_units: ["applications/tenant-1"] };
    const first = { ...privileged, built_at: inDays(0), coverage: [held, unread] };
    renderApp("/reports", {
      controlPlane: controlPlane({
        "GET /reports/privileged": () => {
          reads += 1;
          return reads === 1 ? { status: 200, body: first } : problem(500, "down");
        },
      }),
    });
    expect(await screen.findByText(/These reports may not match every source/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/it cannot say whether these reports/)).toBeInTheDocument();
    // The reports that refreshed still show what their scans missed. What only the failed report
    // said is not shown.
    expect(screen.getByText("contoso-azure:")).toBeInTheDocument();
    expect(screen.queryByText("contoso:")).not.toBeInTheDocument();
  });

  it("does not show an earlier read as current when a refresh fails", async () => {
    let reads = 0;
    renderApp("/reports?view=stale_and_orphaned", {
      controlPlane: controlPlane({
        "GET /reports/stale_and_orphaned": () => {
          reads += 1;
          return reads === 1 ? { status: 200, body: stale } : problem(500, "database down");
        },
      }),
    });
    const view = await screen.findByRole("region", { name: "Stale and orphaned NHIs" });
    await within(view).findByText("billing-sync");
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(
      await within(view).findByText(/could not refresh the Stale and orphaned NHIs report/),
    ).toBeVisible();
    expect(within(view).getByText("billing-sync")).toBeVisible();
    expect(within(rowOf("Stale and orphaned NHIs")).getAllByText("Unknown")).toHaveLength(2);
  });
});

/** A privileged grant row. It is known only from an earlier read if `earlier` is "true". */
function privilegedGrant(name: string, earlier: string): string[] {
  return ["contoso", `sp-${name}`, name, "internal", "Owner", "sub-1", "Subscription", earlier];
}

describe("a report view's earlier reads", () => {
  it("shows privileged grants known only from an earlier read apart", async () => {
    const marked = {
      ...privileged,
      rows: [privilegedGrant("current", "false"), privilegedGrant("kept", "true")],
      sections: [
        { name: "main", total: 1 },
        { name: "earlier_read", total: 1 },
      ],
    };
    renderApp("/reports?view=privileged", {
      controlPlane: controlPlane({ "GET /reports/privileged": { status: 200, body: marked } }),
    });
    const view = await screen.findByRole("region", { name: "Privileged NHIs" });
    const [current, earlier] = await within(view).findAllByRole("table");
    expect(within(current as HTMLElement).getByText("current")).toBeVisible();
    expect(within(current as HTMLElement).queryByText("kept")).not.toBeInTheDocument();
    expect(within(earlier as HTMLElement).getByText("kept")).toBeVisible();
    expect(within(view).getByText(/From an earlier read/)).toBeVisible();
  });
});

describe("a report row's record and source", () => {
  it("links a row to its record's page, and a row with no record to nothing", async () => {
    renderApp("/reports?view=stale_and_orphaned", { controlPlane: controlPlane() });
    const view = await screen.findByRole("region", { name: "Stale and orphaned NHIs" });
    expect(await within(view).findByRole("link", { name: "billing-sync" })).toHaveAttribute(
      "href",
      `/identities/${SP_1}`,
    );
    expect(within(view).getByText("nightly-export").closest("a")).toBeNull();
  });

  it("links a credential to its holder's page", async () => {
    renderApp("/reports?view=credential_expiry", { controlPlane: controlPlane() });
    const view = await screen.findByRole("region", { name: "Credential expiry" });
    expect(await within(view).findByRole("link", { name: "soon-secret" })).toHaveAttribute(
      "href",
      `/identities/${APP_1}`,
    );
  });

  it("links a changed record by its key", async () => {
    renderApp("/reports?view=changes_and_coverage", { controlPlane: controlPlane() });
    const view = await screen.findByRole("region", { name: "Changes and coverage" });
    expect(await within(view).findByRole("link", { name: "sp-9" })).toHaveAttribute(
      "href",
      `/identities/${SP_9}`,
    );
  });

  it("matches a source's logo by its ID, whatever name the report gives it", async () => {
    const renamed = {
      ...stale,
      row_sources: [{ source_id: SOURCE, source: "contoso (old name)" }],
    };
    renderApp("/reports", {
      controlPlane: controlPlane({
        "GET /reports/stale_and_orphaned": {
          status: 200,
          body: { ...renamed, built_at: inDays(0), coverage: [read, unread] },
        },
      }),
    });
    await screen.findByText("Stale and orphaned NHIs", { selector: "strong" });
    await waitFor(() =>
      expect(rowOf("Stale and orphaned NHIs").querySelector(".report-marks img")).not.toBeNull(),
    );
  });
});

describe("a report on a source that did not read whether owners' accounts are enabled", () => {
  it("says so, although every area was read", async () => {
    const ownersUnread: Coverage = { ...read, owner_states_unread: true };
    renderApp("/reports", { controlPlane: controlPlane(reportsWith([ownersUnread])) });
    expect(
      await screen.findByText(/did not read whether owners' accounts are enabled/),
    ).toBeInTheDocument();
  });
});

/** This many privileged grant rows. */
function privilegedGrants(count: number, earlier: string): string[][] {
  return Array.from({ length: count }, (_, index) =>
    privilegedGrant(`app-${earlier}-${index}`, earlier),
  );
}

describe("a report that holds only its first rows", () => {
  it("says how many rows each table has when it shows only the first", async () => {
    // As the control plane answers with a limit of 25: the first rows and every total.
    const many = {
      ...privileged,
      rows: [...privilegedGrants(25, "false"), ...privilegedGrants(25, "true")],
      sections: [
        { name: "main", total: 1234 },
        { name: "earlier_read", total: 26 },
      ],
      row_sources: [{ source_id: SOURCE, source: "contoso" }],
    };
    const plane = controlPlane({ "GET /reports/privileged": { status: 200, body: many } });
    renderApp("/reports?view=privileged", { controlPlane: plane });
    const view = await screen.findByRole("region", { name: "Privileged NHIs" });
    expect(await within(view).findByText("1,260 rows")).toBeVisible();
    expect(within(rowOf("Privileged NHIs")).getByText("1,260")).toBeVisible();
    const [current] = within(view).getAllByRole("table");
    expect(within(current as HTMLElement).getAllByRole("row")).toHaveLength(26);
    expect(within(view).getByText("Showing 25 of 1,234. The CSV holds every row.")).toBeVisible();
    expect(within(view).getByText("Showing 25 of 26. The CSV holds every row.")).toBeVisible();
  });

  it("asks each report for the rows it shows, and the download for every row", async () => {
    const plane = controlPlane();
    renderApp("/reports", { controlPlane: plane });
    await userEvent.click(await rowButton("Credential expiry", "Download CSV"));
    await waitFor(() =>
      expect(requestsTo(plane, "/reports/credential_expiry/download")).toHaveLength(1),
    );
    const limits = list.map(({ name }) =>
      requestsTo(plane, `/reports/${name}`)[0]?.searchParams.get("limit"),
    );
    expect(limits).toEqual(["25", "25", "25", "25"]);
    const [download] = requestsTo(plane, "/reports/credential_expiry/download");
    expect(download?.searchParams.has("limit")).toBe(false);
  });

  it("calls a count unknown when the answer has no totals", async () => {
    const { sections: _, ...bare } = stale;
    renderApp("/reports?view=stale_and_orphaned", {
      controlPlane: controlPlane({
        "GET /reports/stale_and_orphaned": { status: 200, body: bare },
      }),
    });
    const view = await screen.findByRole("region", { name: "Stale and orphaned NHIs" });
    expect(await within(view).findByText(/did not say how many rows/)).toBeVisible();
    expect(within(rowOf("Stale and orphaned NHIs")).getAllByText("Unknown")).toHaveLength(2);
    expect(within(view).queryByText("billing-sync")).not.toBeInTheDocument();
  });
});
