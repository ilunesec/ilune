import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };
const operator = { ...viewer, name: "Priya Nair", role: "operator" };

const ENTRA = "aaaaaaaa-1111-4111-8111-111111111111";
const AZURE = "22222222-2222-4222-8222-222222222222";
const GONE = "99999999-9999-4999-8999-999999999999";

const sources = [
  { id: ENTRA, name: "contoso.onmicrosoft.com", integration: "entra" },
  { id: AZURE, name: "contoso-azure", integration: "azure" },
];

const run = {
  id: "r-1",
  source_id: ENTRA,
  sequence: 12,
  trigger: "scheduled",
  actor: "api_token:7",
  actor_name: "scanner ci-runner",
  state: "complete",
  created_at: "2026-11-15T06:00:00Z",
  started_at: "2026-11-15T06:00:00Z",
  finished_at: "2026-11-15T06:09:00Z",
  coverage: [],
  statistics: {
    records: { identity: 4, credential: 2, secret_entry: 0, relationship: 3, usage: 0 },
    appeared: 1,
    changed: 2,
    absent: 0,
    reappeared: 0,
    warnings: 0,
  },
};

const older = {
  ...run,
  id: "r-2",
  source_id: AZURE,
  sequence: 3,
  trigger: "upload",
  state: "failed",
  created_at: "2026-11-14T06:00:00Z",
  statistics: undefined,
};

const asked = {
  source_id: ENTRA,
  source_name: "contoso.onmicrosoft.com",
  trigger: "on_demand",
  requested_by: "user:https://idp.example.test#someone",
  tries: 0,
  state: "pending",
};

function scannerWith(id: string, name: string, requests: object[], retired = false) {
  return {
    id,
    name,
    late: false,
    sources: [],
    not_allowed: [],
    scan_requests: requests,
    ...(retired ? { retired_at: "2026-11-01T00:00:00Z" } : {}),
  };
}

const scanners = [
  scannerWith("s-1", "ci-runner", [
    { ...asked, id: "q-1", scanner_id: "s-1", requested_at: "2026-11-16T08:00:00Z" },
  ]),
  scannerWith("s-2", "dmz-scanner", [
    {
      ...asked,
      id: "q-2",
      scanner_id: "s-2",
      source_id: AZURE,
      source_name: "contoso-azure",
      requested_at: "2026-11-16T09:00:00Z",
    },
  ]),
  scannerWith(
    "s-3",
    "old-scanner",
    [{ ...asked, id: "q-3", scanner_id: "s-3", requested_at: "2026-11-16T10:00:00Z" }],
    true,
  ),
];

const health = {
  database: { reachable: true },
  scheduler: { state: "running" },
  api_tokens: { expiring: 0, expired_in_use: 0 },
  sources: [],
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

function controlPlane(me: object, overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: me },
    "GET /runs": { status: 200, body: { runs: [run, older] } },
    "GET /scanners": { status: 200, body: scanners },
    "GET /sources": { status: 200, body: sources },
    "GET /integrations": { status: 200, body: [] },
    "GET /health": { status: 200, body: health },
    ...overrides,
  });
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

function runsQueries(plane: ReturnType<typeof fakeControlPlane>): URLSearchParams[] {
  return plane.requests
    .filter((request) => new URL(request.url).pathname.endsWith("/runs"))
    .map((request) => new URL(request.url).searchParams);
}

function rowOf(text: string): HTMLElement {
  const row = screen.getByText(text).closest("tr");
  if (row === null) throw new Error(`no row holds ${text}`);
  return row;
}

describe("the History tab", () => {
  it("lists every source's runs, newest first, with why each ran and who uploaded it", async () => {
    renderApp("/history", { controlPlane: controlPlane(viewer) });
    await screen.findByText("#12");
    const first = within(rowOf("#12"));
    expect(first.getByRole("link", { name: "#12" })).toHaveAttribute("href", "/runs/r-1");
    expect(first.getByRole("link", { name: "contoso.onmicrosoft.com" })).toBeInTheDocument();
    expect(first.getByText("Complete")).toBeInTheDocument();
    expect(first.getByText("9 min")).toBeInTheDocument();
    expect(first.getByText("The source's schedule")).toBeInTheDocument();
    expect(first.getByText("scanner ci-runner")).toBeInTheDocument();
    expect(first.getByText(/1 new · 2 changed · 0 gone/)).toBeInTheDocument();
    const second = within(rowOf("#3"));
    expect(second.getByText("Failed")).toBeInTheDocument();
    expect(second.getByText("An upload nobody requested")).toBeInTheDocument();
    expect(screen.queryByText("This page is not built yet.")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "History" })).toHaveAttribute("aria-current", "page");
  });

  it("lists the scans waiting for active scanners, newest first", async () => {
    renderApp("/history", { controlPlane: controlPlane(operator) });
    const heading = await screen.findByRole("heading", { name: "Requested scans 2" });
    const rows = within(heading.closest("section") ?? document.body).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("Waiting for dmz-scanner");
    expect(rows[2]).toHaveTextContent("Waiting for ci-runner");
    expect(screen.queryByText(/old-scanner/)).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Cancel the scan requested of contoso-azure" }),
    ).toBeInTheDocument();
  });
});

describe("the History tab's requested scans", () => {
  it("lists waiting scans first, and no failed one for a source another scanner will scan", async () => {
    const listed = [
      { id: ENTRA, name: "contoso.onmicrosoft.com", integration: "entra", state: "configured" },
      { id: AZURE, name: "contoso-azure", integration: "azure", state: "configured" },
    ];
    const failedAt = { ...asked, state: "failed", requested_at: "2026-11-16T11:00:00Z" };
    const both = [
      {
        ...scanners[0],
        sources: listed,
        scan_requests: [
          { ...asked, id: "q-1", scanner_id: "s-1", requested_at: "2026-11-16T08:00:00Z" },
          { ...failedAt, id: "q-4", scanner_id: "s-1", source_id: AZURE },
        ],
      },
      { ...scanners[1], sources: listed },
      {
        ...scannerWith("s-4", "spare", [{ ...failedAt, id: "q-5", scanner_id: "s-4" }]),
        sources: listed,
      },
    ];
    const plane = controlPlane(operator, { "GET /scanners": { status: 200, body: both } });
    renderApp("/history", { controlPlane: plane });
    const heading = await screen.findByRole("heading", { name: "Requested scans 2" });
    const rows = within(heading.closest("section") ?? document.body).getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(screen.queryByText("Not picked up")).not.toBeInTheDocument();
  });

  it("offers a viewer no Cancel", async () => {
    renderApp("/history", { controlPlane: controlPlane(viewer) });
    expect(await screen.findByText("Waiting for dmz-scanner")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Cancel the scan/ })).not.toBeInTheDocument();
  });

  it("filters the runs and requests by source, in the address", async () => {
    const plane = controlPlane(viewer);
    const { router } = renderApp("/history", { controlPlane: plane });
    await screen.findByText("#3");
    await userEvent.selectOptions(screen.getByLabelText("Source"), "contoso-azure");
    expect(router.state.location.search).toBe(`?source=${AZURE}`);
    await waitFor(() => expect(runsQueries(plane).at(-1)?.get("source_id")).toBe(AZURE));
    expect(screen.getByRole("heading", { name: "Requested scan 1" })).toBeInTheDocument();
    expect(screen.queryByText("Waiting for ci-runner")).not.toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Source"), "All sources");
    expect(router.state.location.search).toBe("");
  });

  it("opens with the source in the address picked", async () => {
    const plane = controlPlane(viewer);
    renderApp(`/history?source=${ENTRA.toUpperCase()}`, { controlPlane: plane });
    expect(await screen.findByDisplayValue("contoso.onmicrosoft.com")).toBeInTheDocument();
    expect(runsQueries(plane)[0]?.get("source_id")).toBe(ENTRA);
  });

  it("keeps a source in the address that Ilune does not list, and says so", async () => {
    renderApp(`/history?source=${GONE}`, { controlPlane: controlPlane(viewer) });
    expect(await screen.findByDisplayValue("A source Ilune does not list")).toBeInTheDocument();
  });
});

describe("the History tab's filter and paging", () => {
  it("treats a blank source in the address as every source", async () => {
    const plane = controlPlane(viewer);
    renderApp("/history?source=%20", { controlPlane: plane });
    expect(await screen.findByText("#3")).toBeInTheDocument();
    expect(screen.getByLabelText("Source")).toHaveDisplayValue("All sources");
    expect(runsQueries(plane)[0]?.has("source_id")).toBe(false);
  });

  it("waits to load older runs while the runs refetch", async () => {
    let release: (() => void) | undefined;
    let calls = 0;
    const plane = controlPlane(viewer, {
      "GET /runs": () => {
        calls += 1;
        const page = { status: 200, body: { runs: [run], next_after: "page-2" } };
        if (calls === 1) return page;
        return new Promise((resolve) => {
          release = () => resolve(page);
        });
      },
    });
    renderApp("/history", { controlPlane: plane });
    const olderButton = await screen.findByRole("button", { name: "Show older runs" });
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(olderButton).toBeDisabled());
    await waitFor(() => expect(release).toBeDefined());
    release?.();
    await waitFor(() => expect(olderButton).toBeEnabled());
  });

  it("loads the runs again, not older ones, while those shown are from an earlier load", async () => {
    let firstPages = 0;
    const plane = controlPlane(viewer, {
      "GET /runs": (request) => {
        if (new URL(request.url).searchParams.get("after") !== null) {
          return { status: 200, body: { runs: [older] } };
        }
        firstPages += 1;
        return firstPages === 1
          ? { status: 200, body: { runs: [run], next_after: "page-2" } }
          : problem(400, "Refused.");
      },
    });
    renderApp("/history", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/could not refresh the runs/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Load the runs again" }));
    await waitFor(() => expect(firstPages).toBe(3));
    expect(runsQueries(plane).every((query) => !query.has("after"))).toBe(true);
  });

  it("loads older runs a page at a time", async () => {
    const plane = controlPlane(viewer, {
      "GET /runs": (request) => {
        const after = new URL(request.url).searchParams.get("after");
        return after === null
          ? { status: 200, body: { runs: [run], next_after: "page-2" } }
          : { status: 200, body: { runs: [older] } };
      },
    });
    renderApp("/history", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Show older runs" }));
    expect(await screen.findByText("#3")).toBeInTheDocument();
    expect(runsQueries(plane).at(-1)?.get("after")).toBe("page-2");
    expect(screen.queryByRole("button", { name: "Show older runs" })).not.toBeInTheDocument();
  });

  it("keeps the runs shown and says why older ones did not load", async () => {
    const plane = controlPlane(viewer, {
      "GET /runs": (request) =>
        new URL(request.url).searchParams.get("after") === null
          ? { status: 200, body: { runs: [run], next_after: "page-2" } }
          : problem(400, "after is not a cursor from a previous page"),
    });
    renderApp("/history", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Show older runs" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not load older runs: after is not a cursor from a previous page",
    );
    expect(screen.getByText("#12")).toBeInTheDocument();
  });
});

describe("the History tab when something fails", () => {
  it("says why the runs did not load", async () => {
    const plane = controlPlane(viewer, { "GET /runs": problem(400, "limit is too large") });
    renderApp("/history", { controlPlane: plane });
    expect(
      await screen.findByText(/Ilune could not load the runs: limit is too large/),
    ).toBeVisible();
  });

  it("says when there are no runs yet", async () => {
    const plane = controlPlane(viewer, { "GET /runs": { status: 200, body: { runs: [] } } });
    renderApp("/history", { controlPlane: plane });
    expect(await screen.findByText(/No runs yet/)).toBeInTheDocument();
  });

  it("says when the chosen source has no runs yet", async () => {
    const plane = controlPlane(viewer, { "GET /runs": { status: 200, body: { runs: [] } } });
    renderApp(`/history?source=${ENTRA}`, { controlPlane: plane });
    expect(await screen.findByText(/This source has no runs yet/)).toBeInTheDocument();
  });

  it("says only that it lists no runs for a source it does not list", async () => {
    const plane = controlPlane(viewer, { "GET /runs": { status: 200, body: { runs: [] } } });
    renderApp(`/history?source=${GONE}`, { controlPlane: plane });
    expect(await screen.findByDisplayValue("A source Ilune does not list")).toBeInTheDocument();
    expect(screen.getByText("Ilune lists no runs for this source.")).toBeInTheDocument();
  });

  it("says the sources did not load, so the filter lists none", async () => {
    const plane = controlPlane(viewer, { "GET /sources": problem(400, "Refused.") });
    renderApp("/history", { controlPlane: plane });
    expect(await screen.findByText(/the filter lists none/)).toBeInTheDocument();
  });

  it("calls a run's source unknown when the sources did not load, never absent", async () => {
    const plane = controlPlane(viewer, { "GET /sources": problem(400, "Refused.") });
    renderApp("/history", { controlPlane: plane });
    await screen.findByText("#12");
    await waitFor(() => expect(within(rowOf("#12")).getByText("Unknown")).toBeInTheDocument());
  });

  it("says when a run's source is not one Ilune lists", async () => {
    const plane = controlPlane(viewer, {
      "GET /runs": { status: 200, body: { runs: [{ ...run, source_id: GONE }] } },
    });
    renderApp("/history", { controlPlane: plane });
    expect(await screen.findByText("A source Ilune no longer lists")).toBeInTheDocument();
  });

  it("says the waiting scans are unknown when the scanners did not load", async () => {
    const plane = controlPlane(viewer, { "GET /scanners": problem(400, "Refused.") });
    renderApp("/history", { controlPlane: plane });
    expect(await screen.findByText(/the scans waiting for them are unknown/)).toBeInTheDocument();
  });

  it("refetches on Refresh and says when that failed", async () => {
    let calls = 0;
    const plane = controlPlane(viewer, {
      "GET /runs": () => {
        calls += 1;
        return calls === 1 ? { status: 200, body: { runs: [run] } } : problem(400, "Refused.");
      },
    });
    renderApp("/history", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/could not refresh the runs/)).toBeInTheDocument();
    expect(screen.getByText("#12")).toBeInTheDocument();
  });
});
