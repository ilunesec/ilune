import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };
const operator = { ...viewer, name: "Priya Nair", role: "operator" };
const admin = { ...viewer, name: "Grace Okafor", role: "administrator" };

const TENANT = "11111111-1111-4111-8111-111111111111";
const VAULT = "22222222-2222-4222-8222-222222222222";
const LOST = "33333333-3333-4333-8333-333333333333";
const SCANNER = "44444444-4444-4444-8444-444444444444";

const entra = {
  id: "entra",
  display_name: "Microsoft Entra ID",
  version: "1.0.0",
  settings: [
    { name: "tenant_id", help: "the ID of the Microsoft Entra tenant to scan", required: true },
  ],
  units: [
    {
      id: "applications",
      instance: "tenant",
      required: true,
      permissions: ["Application.Read.All"],
      produces: ["identity"],
    },
    {
      id: "sign_in_activity",
      instance: "tenant",
      required: false,
      permissions: ["AuditLog.Read.All"],
      produces: ["usage"],
    },
  ],
};
const github = { id: "github", display_name: "GitHub", version: "1.0.0", settings: [], units: [] };

const tenant = {
  id: TENANT,
  name: "contoso.onmicrosoft.com",
  integration: "entra",
  config: { tenant_id: "t-1" },
  environment: "production",
  enabled: true,
  created_at: "2026-11-01T08:00:00Z",
  schedule: { enabled: true, interval_hours: 24 },
};
const vault = {
  ...tenant,
  id: VAULT,
  name: "fabrikam.onmicrosoft.com",
  enabled: false,
  schedule: { enabled: false, interval_hours: 24 },
  ends_on: "2027-01-31",
};

const scanner = {
  id: SCANNER,
  name: "ci-runner",
  late: false,
  sources: [{ id: TENANT, name: tenant.name, integration: "entra", state: "configured" }],
  not_allowed: [],
  scan_requests: [],
};

const health = {
  database: {},
  scheduler: {},
  api_tokens: [],
  sources: [
    {
      id: TENANT,
      name: tenant.name,
      integration: "entra",
      latest_run: { id: "r1", state: "partial", finished_at: "2026-11-14T06:00:00Z" },
      problem: "read the scanner configuration: open ilune.yaml: failed",
      units_not_complete: [
        {
          unit: "sign_in_activity/tenant",
          status: "skipped",
          reason: "licence_required",
          reconciliation: "unit_not_complete",
          absent: 0,
        },
      ],
      held_units: [],
      expired_credentials: 0,
      expiring_credentials: 0,
      areas: [
        {
          area: "applications",
          read: true,
          read_at: "2026-11-14T06:00:00Z",
          run_id: "r1",
          reasons: [],
        },
        { area: "sign_in_activity", read: false, reasons: ["licence_required"] },
      ],
    },
  ],
};

/** The applications area, read by run r1. */
const appsRead = health.sources[0]?.areas[0];

function controlPlane(
  me: object,
  overrides: Record<string, Parameters<typeof fakeControlPlane>[0][string]> = {},
) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: me },
    "GET /sources": (request) => {
      const deleted = new URL(request.url).searchParams.get("deleted") === "true";
      return { status: 200, body: deleted ? [] : [tenant, vault] };
    },
    "GET /scanners": { status: 200, body: [scanner] },
    "GET /integrations": { status: 200, body: [github, entra] },
    "GET /health": { status: 200, body: health },
    ...overrides,
  });
}

const sent = (plane: ReturnType<typeof fakeControlPlane>, method: string) =>
  plane.requests.some((request) => request.method === method);

const row = async (name: string) => {
  const table = await screen.findByRole("table");
  const cell = within(table).getByText(name);
  const tr = cell.closest("tr");
  if (tr === null) throw new Error(`no row for ${name}`);
  return within(tr);
};

describe("the Sources tab", () => {
  it("shows each source's scanners, latest scan, unread areas, schedule and end date", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByText("ci-runner")).toBeVisible();
    expect(contoso.getByText("Partial")).toBeVisible();
    expect(contoso.getByText("Sign-in activity")).toBeVisible();
    expect(contoso.getByText(/licence does not include this data/)).toBeVisible();
    expect(contoso.getByText("Every 24 hours")).toBeVisible();
    expect(contoso.queryByText(/failed/i)).not.toBeInTheDocument();
    expect(contoso.getByText("None")).toBeVisible();

    const fabrikam = await row("fabrikam.onmicrosoft.com");
    expect(fabrikam.getByText("Disabled: not refreshing")).toBeVisible();
    expect(fabrikam.getByText("On no scanner's list")).toBeVisible();
    expect(fabrikam.getByText("Off")).toBeVisible();
    expect(fabrikam.getByText("31 Jan 2027")).toBeVisible();
  });

  it("says a source's reconciliation is held, beside its latest scan's state", async () => {
    const held = {
      ...health,
      sources: [{ ...health.sources[0], held_units: ["applications/tenant"] }],
    };
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /health": { status: 200, body: held } }),
    });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByText("Reconciliation held")).toBeVisible();
    expect(contoso.getByText("Partial")).toBeVisible();
  });

  it("does not say a reconciliation is held when none is", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.queryByText("Reconciliation held")).not.toBeInTheDocument();
  });

  it("names the sources no scanner may scan to whoever can change a scanner", async () => {
    renderApp("/sources", { controlPlane: controlPlane(operator) });
    const note = await screen.findByText(/on no scanner's list, so nothing may scan it/);
    expect(note).toHaveTextContent("fabrikam.onmicrosoft.com");
  });

  it("leaves the note out for a Viewer, who sees the status in the row", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    const fabrikam = await row("fabrikam.onmicrosoft.com");
    expect(fabrikam.getByText("On no scanner's list")).toBeVisible();
    expect(screen.queryByText(/so nothing may scan it/)).not.toBeInTheDocument();
  });

  it("links each scanner's name to the scanner", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByRole("link", { name: "ci-runner" })).toHaveAttribute(
      "href",
      `/scanners/${SCANNER}`,
    );
  });

  it("says Unknown for a source the scan health does not list yet", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    const fabrikam = await row("fabrikam.onmicrosoft.com");
    expect(fabrikam.getAllByText("Unknown")).toHaveLength(2);
    expect(fabrikam.queryByText("Never scanned")).not.toBeInTheDocument();
  });

  it("says when a scanner's check-in has not named the source yet", async () => {
    const pending = {
      ...scanner,
      sources: [{ ...scanner.sources[0], state: "not_detected" }],
    };
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /scanners": { status: 200, body: [pending] } }),
    });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByText(/no check-in or upload has named this source/)).toBeVisible();
  });

  it("offers Set up a new source and editable end dates only to an Operator", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    await row("contoso.onmicrosoft.com");
    expect(screen.queryByRole("link", { name: "Set up a new source" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/End date for/)).not.toBeInTheDocument();
  });
});

describe("the Sources tab's sign-in state", () => {
  it("says sign-in is failing when the latest scan could not sign in, and why", async () => {
    const failing = {
      ...health,
      sources: [
        {
          ...health.sources[0],
          latest_run: { id: "r2", state: "failed", finished_at: "2026-11-15T06:00:00Z" },
          units_not_complete: [
            {
              unit: "applications/tenant",
              status: "failed",
              reason: "sign_in_failed",
              reconciliation: "unit_not_complete",
              absent: 0,
            },
          ],
          areas: [{ area: "applications", read: false, reasons: ["sign_in_failed"] }],
        },
      ],
    };
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /health": { status: 200, body: failing } }),
    });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByText("Sign-in failing")).toBeVisible();
    expect(contoso.getByText("The scanner could not sign in to the source.")).toBeVisible();
  });

  it("does not say sign-in is failing for any other reason", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.queryByText("Sign-in failing")).not.toBeInTheDocument();
  });
});

describe("an end date", () => {
  it("saves an end date, keeping the environment and whether the source is enabled", async () => {
    const plane = controlPlane(operator, {
      "PUT /sources/11111111-1111-4111-8111-111111111111": { status: 200, body: tenant },
    });
    renderApp("/sources", { controlPlane: plane });
    expect(await screen.findByRole("link", { name: "Set up a new source" })).toBeVisible();
    const input = await screen.findByLabelText("End date for contoso.onmicrosoft.com");
    fireEvent.change(input, { target: { value: "2027-03-01" } });
    expect(sent(plane, "PUT")).toBe(false);
    fireEvent.blur(input);
    await waitFor(() => expect(sent(plane, "PUT")).toBe(true));
    const put = plane.requests.find((r) => r.method === "PUT");
    expect(await put?.json()).toEqual({
      enabled: true,
      environment: "production",
      ends_on: "2027-03-01",
    });
  });

  it("never saves a date whose year is still being typed", async () => {
    const plane = controlPlane(operator, {
      "PUT /sources/11111111-1111-4111-8111-111111111111": { status: 200, body: tenant },
    });
    renderApp("/sources", { controlPlane: plane });
    const input = await screen.findByLabelText("End date for contoso.onmicrosoft.com");
    fireEvent.change(input, { target: { value: "0002-03-01" } });
    fireEvent.blur(input);
    fireEvent.change(input, { target: { value: "2027-03-01" } });
    fireEvent.blur(input);
    await waitFor(() => expect(sent(plane, "PUT")).toBe(true));
    const puts = plane.requests.filter((r) => r.method === "PUT");
    expect(puts).toHaveLength(1);
    expect(await puts[0]?.json()).toMatchObject({ ends_on: "2027-03-01" });
  });

  it("puts a refused end date back and says why", async () => {
    renderApp("/sources", {
      controlPlane: controlPlane(operator, {
        "PUT /sources/11111111-1111-4111-8111-111111111111": {
          status: 400,
          body: { title: "Bad request", status: 400, detail: "ends_on is not a date" },
        },
      }),
    });
    const input = await screen.findByLabelText("End date for contoso.onmicrosoft.com");
    fireEvent.change(input, { target: { value: "2027-03-01" } });
    fireEvent.blur(input);
    expect(await screen.findByText(/Not saved: ends_on is not a date/)).toBeVisible();
    expect(input).toHaveValue("");
  });

  it("never clears an end date left half-typed", async () => {
    const dated = { ...tenant, ends_on: "2027-03-01" };
    const plane = controlPlane(operator, {
      "GET /sources": { status: 200, body: [dated] },
    });
    renderApp("/sources", { controlPlane: plane });
    const input = await screen.findByLabelText("End date for contoso.onmicrosoft.com");
    // A browser reports a part-typed date as empty, with badInput set.
    Object.defineProperty(input, "validity", { value: { badInput: true }, configurable: true });
    fireEvent.change(input, { target: { value: "" } });
    fireEvent.blur(input);
    expect(await screen.findByText(/enter a whole date/)).toBeVisible();
    expect(sent(plane, "PUT")).toBe(false);
  });

  it("saves one value once, however the field is left", async () => {
    const plane = controlPlane(operator, {
      "PUT /sources/11111111-1111-4111-8111-111111111111": { status: 200, body: tenant },
    });
    renderApp("/sources", { controlPlane: plane });
    const input = await screen.findByLabelText("End date for contoso.onmicrosoft.com");
    fireEvent.change(input, { target: { value: "2027-03-01" } });
    fireEvent.keyDown(input, { key: "Enter" });
    fireEvent.blur(input);
    await waitFor(() => expect(sent(plane, "PUT")).toBe(true));
    expect(plane.requests.filter((r) => r.method === "PUT")).toHaveLength(1);
  });
});

describe("the Sources tab's areas", () => {
  it("keeps a gap the integration list does not name", async () => {
    const unnamed = {
      ...health,
      sources: [
        {
          ...health.sources[0],
          areas: [
            appsRead,
            { area: "credential_activity", read: false, reasons: ["licence_required"] },
          ],
        },
      ],
    };
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /health": { status: 200, body: unnamed } }),
    });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByText("Credential activity")).toBeVisible();
    expect(contoso.queryByText(/areas read/)).not.toBeInTheDocument();
  });

  it("does not claim every area was read when the integration is unknown", async () => {
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /integrations": { status: 200, body: [] } }),
    });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.queryByText(/All 0 areas read/)).not.toBeInTheDocument();
    expect(contoso.getByText("Sign-in activity")).toBeVisible();
  });
});

describe("the Sources tab's states and roles", () => {
  it("explains a source when there are none, with one way to set it up", async () => {
    renderApp("/sources", {
      controlPlane: controlPlane(operator, { "GET /sources": { status: 200, body: [] } }),
    });
    const note = (await screen.findByText(/No sources yet/)).parentElement as HTMLElement;
    expect(note).toHaveTextContent("A source is a system that Ilune reads");
    const actions = screen.getAllByRole("link", { name: "Set up a new source" });
    expect(actions).toHaveLength(1);
    expect(note).toContainElement(actions[0] as HTMLElement);
  });

  it("shows no button in the heading while the list is loading", async () => {
    renderApp("/sources", { controlPlane: controlPlane(operator, { "GET /sources": never }) });
    expect(await screen.findByText("Loading sources…")).toBeVisible();
    expect(screen.queryByRole("link", { name: "Set up a new source" })).toBeNull();
  });

  it("does not ask a Viewer to set one up", async () => {
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /sources": { status: 200, body: [] } }),
    });
    await screen.findByText(/No sources yet/);
    expect(screen.queryByText(/Set one up/)).toBeNull();
    expect(screen.queryByRole("link", { name: "Set up a new source" })).toBeNull();
  });

  it("says when the sources cannot be loaded", async () => {
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, {
        "GET /sources": { status: 500, body: { title: "Internal error", status: 500 } },
      }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("could not load the sources");
  });

  it("lets an Administrator purge a deleted source after confirming", async () => {
    const lost = {
      ...tenant,
      id: LOST,
      name: "old-tenant",
      deleted_at: "2026-11-10T09:00:00Z",
      deleted_by: "Grace Okafor",
    };
    const plane = controlPlane(admin, {
      "GET /sources": (request) => ({
        status: 200,
        body: new URL(request.url).searchParams.get("deleted") === "true" ? [lost] : [tenant],
      }),
      "POST /sources/33333333-3333-4333-8333-333333333333/purge": { status: 202, body: lost },
    });
    renderApp("/sources", { controlPlane: plane });
    const section = await screen.findByRole("heading", { name: "Deleted sources" });
    expect(section).toBeVisible();
    expect(screen.getByText(/deleted on 10 Nov 2026 by Grace Okafor/)).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Purge permanently" }));
    expect(sent(plane, "POST")).toBe(false);
    expect(screen.getByText(/cannot be undone/)).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Purge" }));
    await waitFor(() => expect(sent(plane, "POST")).toBe(true));
  });

  it("hides deleted sources from an Operator", async () => {
    const plane = controlPlane(operator);
    renderApp("/sources", { controlPlane: plane });
    await row("contoso.onmicrosoft.com");
    expect(screen.queryByRole("heading", { name: "Deleted sources" })).not.toBeInTheDocument();
    expect(plane.requests.some((r) => r.url.includes("deleted=true"))).toBe(false);
  });
});

/** A reply that never arrives, so a request stays pending. */
const never = () => new Promise<never>(() => undefined);

describe("while a request is on its way", () => {
  it("holds the end date still while it is saved", async () => {
    renderApp("/sources", {
      controlPlane: controlPlane(operator, {
        "PUT /sources/11111111-1111-4111-8111-111111111111": never,
      }),
    });
    const input = await screen.findByLabelText("End date for contoso.onmicrosoft.com");
    fireEvent.change(input, { target: { value: "2027-03-01" } });
    fireEvent.blur(input);
    await waitFor(() => expect(input).toBeDisabled());
  });
});

describe("data the list could not load", () => {
  it("says Unknown, not on no list or never scanned, when scanners and scans fail", async () => {
    const failed = { status: 500, body: { title: "Internal error", status: 500 } };
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /scanners": failed, "GET /health": failed }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "could not load the scanners or the latest scans",
    );
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getAllByText("Unknown")).toHaveLength(3);
    expect(contoso.queryByText("On no scanner's list")).not.toBeInTheDocument();
    expect(contoso.queryByText("Never scanned")).not.toBeInTheDocument();
  });

  it("gives every distinct reason an area was not read", async () => {
    const twoReasons = {
      ...health,
      sources: [
        {
          ...health.sources[0],
          areas: [
            appsRead,
            {
              area: "sign_in_activity",
              read: false,
              reasons: ["licence_required", "permission_missing"],
            },
          ],
        },
      ],
    };
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /health": { status: 200, body: twoReasons } }),
    });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByText(/licence does not include this data/)).toBeVisible();
    expect(contoso.getByText(/lacks a permission for this area/)).toBeVisible();
    expect(contoso.getAllByText(/licence does not include this data/)).toHaveLength(1);
  });
});

describe("purging", () => {
  const lost = { ...tenant, id: LOST, name: "old-tenant", deleted_at: "2026-11-10T09:00:00Z" };
  const deletedPlane = (purge: Parameters<typeof fakeControlPlane>[0][string]) =>
    controlPlane(admin, {
      "GET /sources": (request) => ({
        status: 200,
        body: new URL(request.url).searchParams.get("deleted") === "true" ? [lost] : [tenant],
      }),
      "POST /sources/33333333-3333-4333-8333-333333333333/purge": purge,
    });

  it("sends nothing when the purge is cancelled", async () => {
    const plane = deletedPlane({ status: 202, body: lost });
    renderApp("/sources", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Purge permanently" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText(/cannot be undone/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Purge permanently" })).toBeVisible();
    expect(sent(plane, "POST")).toBe(false);
  });

  it("says why a purge was refused", async () => {
    renderApp("/sources", {
      controlPlane: deletedPlane({
        status: 409,
        body: { title: "Conflict", status: 409, detail: "the source is not deleted" },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Purge permanently" }));
    await userEvent.click(screen.getByRole("button", { name: "Purge" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not purged: the source is not deleted",
    );
  });
});

const posts = (plane: ReturnType<typeof fakeControlPlane>) =>
  plane.requests.filter((request) => request.method === "POST").length;

describe("a second click", () => {
  it("purges once however fast Purge is clicked", async () => {
    const lost = { ...tenant, id: LOST, name: "old-tenant", deleted_at: "2026-11-10T09:00:00Z" };
    const plane = controlPlane(admin, {
      "GET /sources": (request) => ({
        status: 200,
        body: new URL(request.url).searchParams.get("deleted") === "true" ? [lost] : [tenant],
      }),
      "POST /sources/33333333-3333-4333-8333-333333333333/purge": never,
    });
    renderApp("/sources", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Purge permanently" }));
    await userEvent.dblClick(screen.getByRole("button", { name: "Purge" }));
    await waitFor(() => expect(posts(plane)).toBe(1));
    expect(screen.getByRole("button", { name: "Purge" })).toBeDisabled();
  });
});

describe("integrations the list could not load", () => {
  it("names them in the alert that explains the Unknown cells", async () => {
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, {
        "GET /integrations": { status: 500, body: { title: "Internal error", status: 500 } },
      }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("could not load the integrations");
  });
});

describe("areas read by an earlier scan", () => {
  it("counts an area read before, even when the latest scan failed", async () => {
    const failedLatest = {
      ...health,
      sources: [
        {
          ...health.sources[0],
          latest_run: { id: "r2", state: "failed", finished_at: "2026-11-15T06:00:00Z" },
          areas: [appsRead, { ...appsRead, area: "sign_in_activity" }],
        },
      ],
    };
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /health": { status: 200, body: failedLatest } }),
    });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByText("Failed")).toBeVisible();
    expect(contoso.getByText("None. All 2 areas read.")).toBeVisible();
  });

  it("says an area no scan covered has not been read yet", async () => {
    const scoped = { ...health, sources: [{ ...health.sources[0], areas: [appsRead] }] };
    renderApp("/sources", {
      controlPlane: controlPlane(viewer, { "GET /health": { status: 200, body: scoped } }),
    });
    const contoso = await row("contoso.onmicrosoft.com");
    expect(contoso.getByText("Sign-in activity")).toBeVisible();
    expect(contoso.getByText("No scan has read it yet.")).toBeVisible();
    expect(contoso.queryByText(/areas read/)).not.toBeInTheDocument();
  });
});

/** Lets the test decide when a reply arrives. */

describe("a purge in progress", () => {
  it("offers Refresh rather than refreshing on its own", async () => {
    const purging = {
      ...tenant,
      id: LOST,
      name: "old-tenant",
      deleted_at: "2026-11-10T09:00:00Z",
      purge_requested_at: "2026-11-15T09:00:00Z",
    };
    let calls = 0;
    renderApp("/sources", {
      controlPlane: controlPlane(admin, {
        "GET /sources": (request) => {
          const deleted = new URL(request.url).searchParams.get("deleted") === "true";
          if (deleted) calls += 1;
          return { status: 200, body: deleted ? (calls === 1 ? [purging] : []) : [tenant] };
        },
      }),
    });
    expect(await screen.findByText("Purging in the background")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() =>
      expect(screen.queryByRole("heading", { name: "Deleted sources" })).not.toBeInTheDocument(),
    );
  });
});
