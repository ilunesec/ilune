import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };
const operator = { ...viewer, name: "Priya Nair", role: "operator" };

const SOURCE = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const SCANNER = "44444444-4444-4444-8444-444444444444";
const LATE = "66666666-6666-4666-8666-666666666666";

const scanner = {
  id: SCANNER,
  name: "ci-runner",
  environment: "production",
  expected_interval_hours: 24,
  last_contact_at: "2026-11-15T08:30:00Z",
  reported_version: "0.4.0",
  reported_host: "gh-runner-3",
  token_expires_at: "2099-02-01T00:00:00Z",
  late: false,
  sources: [
    { id: SOURCE, name: "contoso.onmicrosoft.com", integration: "entra", state: "configured" },
    { id: OTHER, name: "contoso-azure", integration: "azure", state: "not_detected" },
  ],
  not_allowed: [],
  scan_requests: [],
};

const lateScanner = {
  id: LATE,
  name: "dmz-scanner",
  environment: "staging",
  expected_interval_hours: 12,
  last_contact_at: "2026-11-10T08:30:00Z",
  late: true,
  sources: [],
  not_allowed: [],
  scan_requests: [],
};

const health = {
  database: {
    reachable: true,
    schema_version: 16,
    size_bytes: 412 * 1024 * 1024,
    connections_in_use: 6,
    connections_max: 20,
  },
  scheduler: {
    state: "running",
    last_heartbeat_at: "2026-11-15T09:00:00Z",
    next_scheduled_scan_at: "2026-11-16T06:00:00Z",
  },
  api_tokens: { expiring: 0, expired_in_use: 0 },
  sources: [
    {
      id: SOURCE,
      name: "contoso.onmicrosoft.com",
      integration: "entra",
      latest_run: { id: "r1", state: "partial", finished_at: "2026-11-14T06:00:00Z" },
      units_not_complete: [],
      held_units: [],
      expired_credentials: 0,
      expiring_credentials: 0,
      areas: [],
    },
  ],
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

function controlPlane(me: object, overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: me },
    "GET /sources": { status: 200, body: [] },
    "GET /integrations": { status: 200, body: [] },
    "GET /scanners": { status: 200, body: [scanner, lateScanner] },
    "GET /health": { status: 200, body: health },
    ...overrides,
  });
}

function enclosing(element: HTMLElement, selector: string): HTMLElement {
  const found = element.closest<HTMLElement>(selector);
  if (found === null) throw new Error(`no ${selector} encloses the element`);
  return found;
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

async function openSources(name: string) {
  await userEvent.click(await screen.findByRole("button", { name: `Show sources of ${name}` }));
}

describe("the Scanners tab", () => {
  it("shows each scanner's contact, version, token and the control plane's health", async () => {
    renderApp("/scans", { controlPlane: controlPlane(viewer) });
    const cells = within(enclosing(await screen.findByText("ci-runner"), "tr"));
    expect(cells.getByText("15 Nov 2026, 08:30 UTC")).toBeInTheDocument();
    expect(cells.getByText("Expected every 24 hours")).toBeInTheDocument();
    expect(cells.getByText("2 sources")).toBeInTheDocument();
    expect(cells.getByText("0.4.0")).toBeInTheDocument();
    expect(cells.getByText("gh-runner-3")).toBeInTheDocument();
    expect(cells.getByText("Expires 1 Feb 2099, 00:00 UTC")).toBeInTheDocument();
    expect(screen.getByText("Scheduler running")).toBeInTheDocument();
    expect(screen.getByText(/schema 16 · 412 MB · 6 of 20 connections in use/)).toBeInTheDocument();
    expect(screen.queryByText("This page is not built yet.")).not.toBeInTheDocument();
  });

  it("flags a late scanner in its row, and tells only who can request scans", async () => {
    renderApp("/scans", { controlPlane: controlPlane(viewer) });
    const row = enclosing(await screen.findByText("dmz-scanner"), "tr");
    expect(within(row).getByText("Late")).toBeInTheDocument();
    expect(within(row).getByText(/expected every 12 hours/)).toBeInTheDocument();
    expect(within(row).getByText("Not reported yet")).toBeInTheDocument();
    expect(screen.queryByText("dmz-scanner is late.")).not.toBeInTheDocument();
  });

  it("warns an Operator that a late scanner's requested scans wait", async () => {
    renderApp("/scans", { controlPlane: controlPlane(operator) });
    expect(await screen.findByText("dmz-scanner is late.")).toBeInTheDocument();
  });

  it("says a token that expired after the list loaded has expired", async () => {
    const expired = { ...scanner, token_expires_at: "2020-02-01T00:00:00Z" };
    renderApp("/scans", {
      controlPlane: controlPlane(viewer, { "GET /scanners": { status: 200, body: [expired] } }),
    });
    expect(await screen.findByText("Expired 1 Feb 2020, 00:00 UTC")).toBeInTheDocument();
  });

  it("says a scanner without a usable token has its uploads refused", async () => {
    const tokenless = { ...scanner, token_expires_at: undefined };
    renderApp("/scans", {
      controlPlane: controlPlane(viewer, { "GET /scanners": { status: 200, body: [tokenless] } }),
    });
    expect(await screen.findByText("No usable token")).toBeInTheDocument();
    expect(screen.getByText(/uploads are refused until it gets a new token/)).toBeInTheDocument();
  });

  it("lists a scanner's sources with their latest scans and links to each", async () => {
    renderApp("/scans", { controlPlane: controlPlane(viewer) });
    await openSources("ci-runner");
    const link = screen.getByRole("link", { name: "contoso.onmicrosoft.com" });
    expect(link).toHaveAttribute("href", `/sources/${SOURCE}`);
    expect(screen.getByText("Partial")).toBeInTheDocument();
    expect(screen.getByText(/Not in its ilune.yaml yet/)).toBeInTheDocument();
    // The health has no entry for contoso-azure, so it is unknown, never "never scanned".
    expect(screen.getByText("Unknown")).toBeInTheDocument();
    expect(screen.queryByText("Never scanned")).not.toBeInTheDocument();
  });

  it("links a scanner's name to its page", async () => {
    renderApp("/scans", { controlPlane: controlPlane(viewer) });
    expect(await screen.findByRole("link", { name: "ci-runner" })).toHaveAttribute(
      "href",
      `/scanners/${SCANNER}`,
    );
  });

  it("adds no scanner by itself: a scanner is connected from its source", async () => {
    renderApp("/scans?add=scanner", {
      controlPlane: controlPlane(operator, { "GET /scanners": { status: 200, body: [] } }),
    });
    expect(await screen.findByText(/open a source and connect a scanner to it/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Add a scanner" })).toBeNull();
    expect(screen.queryByRole("form")).toBeNull();
  });

  it("offers a Viewer no scan buttons", async () => {
    renderApp("/scans", { controlPlane: controlPlane(viewer) });
    await openSources("ci-runner");
    expect(screen.getByText("Requesting scans needs the Operator role.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Scan all/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  });
});

describe("the Scanners tab when data is missing or stopped", () => {
  it("loads the scanners and the health again when asked", async () => {
    let reads = 0;
    const plane = controlPlane(viewer, {
      "GET /scanners": () => {
        reads += 1;
        const renamed = { ...scanner, name: "ci-runner-2" };
        return { status: 200, body: reads === 1 ? [scanner] : [renamed] };
      },
    });
    renderApp("/scans", { controlPlane: plane });
    await screen.findByText("ci-runner");
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("ci-runner-2")).toBeInTheDocument();
    const healthReads = plane.requests.filter((request) => request.url.endsWith("/health"));
    expect(healthReads).toHaveLength(2);
  });

  it("says no scanners exist yet", async () => {
    renderApp("/scans", {
      controlPlane: controlPlane(viewer, { "GET /scanners": { status: 200, body: [] } }),
    });
    expect(await screen.findByText(/No scanners yet/)).toBeInTheDocument();
  });

  it("says when the scanners cannot load", async () => {
    renderApp("/scans", {
      controlPlane: controlPlane(viewer, { "GET /scanners": problem(403, "not allowed") }),
    });
    expect(
      await screen.findByText(/Ilune could not load the scanners: not allowed/),
    ).toBeInTheDocument();
  });

  it("calls the scheduler and each latest scan unknown when the health cannot load", async () => {
    renderApp("/scans", {
      controlPlane: controlPlane(viewer, { "GET /health": problem(403, "no") }),
    });
    expect(await screen.findByText(/Ilune could not load its health/)).toBeInTheDocument();
    await openSources("ci-runner");
    expect(screen.getAllByText("Unknown")).toHaveLength(2);
    expect(screen.queryByText("Scheduler running")).not.toBeInTheDocument();
  });

  it("says the scheduler has stopped requesting scheduled scans", async () => {
    const stopped = {
      ...health,
      scheduler: { state: "not_responding", last_heartbeat_at: "2026-11-15T07:00:00Z" },
    };
    renderApp("/scans", {
      controlPlane: controlPlane(viewer, { "GET /health": { status: 200, body: stopped } }),
    });
    expect(await screen.findByText("Scheduler not responding")).toBeInTheDocument();
    expect(screen.getByText(/no scheduled scans are being requested/)).toBeInTheDocument();
  });

  it("says when the next scheduled scan is already past due", async () => {
    const overdue = {
      ...health,
      scheduler: { state: "running", next_scheduled_scan_at: "2020-01-01T06:00:00Z" },
    };
    renderApp("/scans", {
      controlPlane: controlPlane(viewer, { "GET /health": { status: 200, body: overdue } }),
    });
    expect(await screen.findByText(/next scheduled scan was due/)).toBeInTheDocument();
  });

  it("shows a retired scanner without scan buttons", async () => {
    const retired = { ...scanner, retired_at: "2026-11-01T00:00:00Z" };
    renderApp("/scans", {
      controlPlane: controlPlane(operator, { "GET /scanners": { status: 200, body: [retired] } }),
    });
    expect(await screen.findByText("Retired")).toBeInTheDocument();
    expect(screen.getByText("Revoked")).toBeInTheDocument();
    await openSources("ci-runner");
    expect(screen.getByText(/This scanner is retired/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Scan all/ })).not.toBeInTheDocument();
  });
});

const pendingFor = (ids: string[]) =>
  ids.map((id, index) => ({
    id: `5555555${index}-5555-4555-8555-555555555555`,
    scanner_id: SCANNER,
    source_id: id,
    source_name: "x",
    trigger: "on_demand",
    requested_by: "Priya Nair",
    requested_at: "2026-11-15T09:00:00Z",
    tries: 0,
    state: "pending",
  }));

const scansPath = `POST /scanners/${SCANNER}/scans`;

describe("requesting scans from a scanner", () => {
  it("asks for every source and says how many wait", async () => {
    const plane = controlPlane(operator, {
      [scansPath]: {
        status: 202,
        body: { ...scanner, scan_requests: pendingFor([SOURCE, OTHER]) },
      },
    });
    renderApp("/scans", { controlPlane: plane });
    await openSources("ci-runner");
    await userEvent.click(screen.getByRole("button", { name: "Scan all 2 sources" }));
    expect(
      await screen.findByText(/2 sources wait for a scan; ci-runner picks them up/),
    ).toBeInTheDocument();
    const post = plane.requests.find((request) => request.method === "POST");
    expect(await post?.json()).toEqual({ override_deletion_threshold: false });
  });

  it("asks for the picked sources only, and counts only them", async () => {
    // contoso.onmicrosoft.com already waits from an earlier request, so it is not counted again.
    const both = pendingFor([SOURCE, OTHER]);
    const plane = controlPlane(operator, {
      [scansPath]: { status: 202, body: { ...scanner, scan_requests: both } },
    });
    renderApp("/scans", { controlPlane: plane });
    await openSources("ci-runner");
    const selected = screen.getByRole("button", { name: "Scan selected" });
    expect(selected).toBeDisabled();
    await userEvent.click(screen.getByRole("checkbox", { name: "Pick contoso-azure" }));
    await userEvent.click(screen.getByRole("button", { name: "Scan selected (1)" }));
    expect(await screen.findByText(/1 source waits for a scan/)).toBeInTheDocument();
    const post = plane.requests.find((request) => request.method === "POST");
    expect(await post?.json()).toEqual({ override_deletion_threshold: false, sources: [OTHER] });
  });

  it("says when the API leaves every source out for its end date", async () => {
    const plane = controlPlane(operator, { [scansPath]: { status: 202, body: scanner } });
    renderApp("/scans", { controlPlane: plane });
    await openSources("ci-runner");
    await userEvent.click(screen.getByRole("button", { name: "Scan all 2 sources" }));
    expect(await screen.findByText(/No scan is waiting/)).toBeInTheDocument();
  });

  it("says why a request was refused", async () => {
    const plane = controlPlane(operator, {
      [scansPath]: problem(409, "contoso-azure is past its end date."),
    });
    renderApp("/scans", { controlPlane: plane });
    await openSources("ci-runner");
    await userEvent.click(screen.getByRole("button", { name: "Scan all 2 sources" }));
    expect(
      await screen.findByText("Not requested: contoso-azure is past its end date."),
    ).toBeInTheDocument();
  });

  it("keeps a request's outcome while the sources are hidden", async () => {
    const plane = controlPlane(operator, {
      [scansPath]: problem(409, "contoso-azure is past its end date."),
    });
    renderApp("/scans", { controlPlane: plane });
    await openSources("ci-runner");
    await userEvent.click(screen.getByRole("button", { name: "Scan all 2 sources" }));
    await screen.findByText(/Not requested/);
    await userEvent.click(screen.getByRole("button", { name: "Hide sources of ci-runner" }));
    await openSources("ci-runner");
    expect(screen.getByText(/Not requested/)).toBeVisible();
  });

  it("says the scanners are from earlier when the refresh after a request fails", async () => {
    let reads = 0;
    const plane = controlPlane(operator, {
      "GET /scanners": () => {
        reads += 1;
        return reads === 1 ? { status: 200, body: [scanner] } : problem(500, "down");
      },
      [scansPath]: { status: 202, body: { ...scanner, scan_requests: pendingFor([SOURCE]) } },
    });
    renderApp("/scans", { controlPlane: plane });
    await openSources("ci-runner");
    await userEvent.click(screen.getByRole("button", { name: "Scan all 2 sources" }));
    await waitFor(
      () => expect(screen.getByText(/Ilune could not refresh the scanners/)).toBeInTheDocument(),
      { timeout: 4000 },
    );
    expect(screen.getByText("ci-runner")).toBeInTheDocument();
  });
});
