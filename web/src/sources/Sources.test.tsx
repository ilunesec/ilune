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

  it("offers Add a source and editable end dates only to an Operator", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    await row("contoso.onmicrosoft.com");
    expect(screen.queryByRole("link", { name: "Add a source" })).not.toBeInTheDocument();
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
    expect(await screen.findByRole("link", { name: "Add a source" })).toBeVisible();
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
  it("says when there are no sources yet", async () => {
    renderApp("/sources", {
      controlPlane: controlPlane(operator, { "GET /sources": { status: 200, body: [] } }),
    });
    expect(await screen.findByText(/No sources yet/)).toHaveTextContent("Add a source");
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

const created = { ...tenant, id: TENANT, name: "contoso.onmicrosoft.com", schedule: undefined };

function addPlane(overrides: Record<string, Parameters<typeof fakeControlPlane>[0][string]> = {}) {
  return controlPlane(operator, {
    "POST /sources": { status: 201, body: created },
    "GET /sources/11111111-1111-4111-8111-111111111111/scanner-entry": (request) => {
      const type = new URL(request.url).searchParams.get("credential_type") ?? "workload_identity";
      return {
        status: 200,
        body: {
          credential_type: type,
          credential_types: ["client_secret", "workload_identity"],
          entry:
            `contoso.onmicrosoft.com:\n  integration: "entra"\n` +
            `  credential:\n    type: "${type}"\n`,
        },
      };
    },
    ...overrides,
  });
}

async function fillIn() {
  await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
  await userEvent.type(screen.getByLabelText(/^Name/), "contoso.onmicrosoft.com");
  await userEvent.type(screen.getByLabelText(/^Tenant ID/), "t-1");
  await userEvent.selectOptions(
    await screen.findByLabelText(/^Scanner that scans it/),
    "ci-runner",
  );
}

describe("Add a source", () => {
  it("offers only Entra and Azure; the others are not yet supported", async () => {
    renderApp("/sources/new", { controlPlane: addPlane() });
    expect(await screen.findByRole("button", { name: "Microsoft Entra ID" })).toBeEnabled();
    expect(screen.getByRole("button", { name: /GitHub/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /GitHub/ })).toHaveTextContent("Not yet supported");
  });

  it("shows every integration's mark in the picker, supported or not", async () => {
    renderApp("/sources/new", { controlPlane: addPlane() });
    const step = (await screen.findByRole("heading", { name: "Choose a source" })).closest("li");
    const picks = within(step as HTMLElement).getAllByRole("button");
    expect(picks.length).toBeGreaterThan(1);
    const unmarked = picks.filter(
      (pick) => (pick.querySelector(".source-mark")?.childElementCount ?? 0) === 0,
    );
    expect(unmarked.map((pick) => pick.textContent)).toEqual([]);
  });

  it("creates the source on the chosen scanner, then shows its entry", async () => {
    const plane = addPlane();
    renderApp("/sources/new", { controlPlane: plane });
    await fillIn();
    expect(screen.getByText("Application.Read.All")).toBeVisible();
    expect(screen.getByText(/Create the source to get its entry/)).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    const post = plane.requests.find((r) => r.method === "POST");
    expect(await post?.json()).toEqual({
      name: "contoso.onmicrosoft.com",
      integration: "entra",
      config: { tenant_id: "t-1" },
      environment: "production",
      scanner_id: SCANNER,
    });
    expect(await screen.findByText(/type: "workload_identity"/)).toBeVisible();
    expect(screen.getByText(/is on the scanner's list/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Copy" })).toBeVisible();
    expect(screen.getByLabelText(/^Name/)).toBeDisabled();
  });

  it("writes the entry again for another credential type", async () => {
    const plane = addPlane();
    renderApp("/sources/new", { controlPlane: plane });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    await userEvent.selectOptions(
      await screen.findByLabelText(/^Credential type/),
      "client_secret",
    );
    expect(await screen.findByText(/type: "client_secret"/)).toBeVisible();
    expect(plane.requests.some((r) => r.url.includes("credential_type=client_secret"))).toBe(true);
  });

  it("waits for the name, every required setting and a scanner before creating", async () => {
    renderApp("/sources/new", { controlPlane: addPlane() });
    await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
    const create = screen.getByRole("button", { name: "Create source" });
    expect(create).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/^Name/), "contoso.onmicrosoft.com");
    await userEvent.type(screen.getByLabelText(/^Tenant ID/), "t-1");
    expect(create).toBeDisabled();
    await userEvent.selectOptions(await screen.findByLabelText(/^Scanner that scans it/), "later");
    expect(create).toBeEnabled();
  });

  it("leaves the scanner out when the source is for later", async () => {
    const plane = addPlane();
    renderApp("/sources/new", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
    await userEvent.type(screen.getByLabelText(/^Name/), "contoso.onmicrosoft.com");
    await userEvent.type(screen.getByLabelText(/^Tenant ID/), "t-1");
    await userEvent.selectOptions(await screen.findByLabelText(/^Scanner that scans it/), "later");
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    const post = plane.requests.find((r) => r.method === "POST");
    expect(await post?.json()).not.toHaveProperty("scanner_id");
    expect(await screen.findByText(/on no scanner's list yet/)).toBeVisible();
  });
});

describe("Add a source's guidance", () => {
  it("puts Entra first and says what each permission costs", async () => {
    renderApp("/sources/new", {
      controlPlane: addPlane({ "GET /integrations": { status: 200, body: [github, entra] } }),
    });
    const picks = await screen.findAllByRole("button", { name: /Microsoft Entra ID|GitHub/ });
    expect(picks[0]).toHaveTextContent("Microsoft Entra ID");
    await userEvent.click(picks[0] as HTMLElement);
    expect(screen.getByText(/needs Microsoft Entra ID P1 or P2/)).toBeVisible();
  });

  it("says why Create is waiting", async () => {
    renderApp("/sources/new", { controlPlane: addPlane() });
    await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
    expect(await screen.findByText(/and choose a scanner, first/)).toBeVisible();
  });
});

describe("Add a source when something is missing", () => {
  it("tells a Viewer that adding a source needs the Operator role", async () => {
    renderApp("/sources/new", { controlPlane: controlPlane(viewer) });
    expect(await screen.findByText(/needs the Operator role/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Create source" })).not.toBeInTheDocument();
  });

  it("keeps Create waiting when the scanners cannot be loaded", async () => {
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "GET /scanners": { status: 500, body: { title: "Internal error", status: 500 } },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
    await userEvent.type(screen.getByLabelText(/^Name/), "contoso.onmicrosoft.com");
    await userEvent.type(screen.getByLabelText(/^Tenant ID/), "t-1");
    expect(await screen.findByText(/could not load the scanners, so it cannot/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Create source" })).toBeDisabled();
  });

  it("keeps the type picker and the last entry when another type fails", async () => {
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "GET /sources/11111111-1111-4111-8111-111111111111/scanner-entry": (request) =>
          new URL(request.url).searchParams.has("credential_type")
            ? { status: 400, body: { title: "Bad request", status: 400, detail: "no such type" } }
            : {
                status: 200,
                body: {
                  credential_type: "workload_identity",
                  credential_types: ["client_secret", "workload_identity"],
                  entry: 'contoso:\n  credential:\n    type: "workload_identity"\n',
                },
              },
      }),
    });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    await userEvent.selectOptions(
      await screen.findByLabelText(/^Credential type/),
      "client_secret",
    );
    expect(await screen.findByText(/could not write the entry for client_secret/)).toBeVisible();
    expect(screen.getByLabelText(/^Credential type/)).toBeVisible();
    expect(screen.getByText(/type: "workload_identity"/)).toBeVisible();
  });

  it("says why the control plane refused the source", async () => {
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "POST /sources": {
          status: 400,
          body: {
            title: "Bad request",
            status: 400,
            detail: "a source named contoso already exists",
          },
        },
      }),
    });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not created: a source named contoso already exists",
    );
  });

  it("says there is no scanner yet, and still lets the source be created", async () => {
    renderApp("/sources/new", {
      controlPlane: addPlane({ "GET /scanners": { status: 200, body: [] } }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
    expect(await screen.findByText("No scanner yet.")).toBeVisible();
    await userEvent.type(screen.getByLabelText(/^Name/), "contoso.onmicrosoft.com");
    await userEvent.type(screen.getByLabelText(/^Tenant ID/), "t-1");
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    expect(await screen.findByText(/on no scanner's list yet/)).toBeVisible();
  });

  it("lists each permission once, with every area it reads", async () => {
    const shared = {
      ...entra,
      units: [...entra.units, { ...entra.units[0], id: "service_principals", required: true }],
    };
    renderApp("/sources/new", {
      controlPlane: addPlane({ "GET /integrations": { status: 200, body: [shared] } }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
    expect(screen.getAllByText("Application.Read.All")).toHaveLength(1);
    expect(screen.getByText("Applications, service principals")).toBeVisible();
  });
});

describe("Add a source: Entra permissions", () => {
  it("says what each one adds", async () => {
    const agentUsers = { ...entra.units[1], id: "agent_users", permissions: ["User.Read.All"] };
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "GET /integrations": {
          status: 200,
          body: [{ ...entra, units: [...entra.units, agentUsers] }],
        },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
    expect(screen.getByText("User.ReadBasic.All").parentElement).toHaveTextContent(
      "Optional" +
        "Adds the names and email addresses of human owners, who otherwise show as object IDs. " +
        "Not needed if you grant User.Read.All.",
    );
    expect(screen.getByText("User.Read.All").parentElement).toHaveTextContent(
      "Agent users. Also covers User.ReadBasic.All, and adds whether each human owner's " +
        "account is enabled or disabled.",
    );
  });

  it("does not name a required area's permission again for an optional area", async () => {
    const [applications, signIn] = entra.units;
    const units = [
      applications,
      { ...signIn, permissions: ["AuditLog.Read.All", "Application.Read.All"] },
      { ...signIn, id: "credential_activity" },
    ];
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "GET /integrations": { status: 200, body: [{ ...entra, units }] },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Microsoft Entra ID" }));
    expect(screen.getByText("AuditLog.Read.All").parentElement).toHaveTextContent(
      "Optional" +
        "Sign-in activity, credential activity. " +
        "The tenant also needs Microsoft Entra ID P1 or P2.",
    );
    expect(screen.getByText(/Application\.Read\.All/).parentElement).toHaveTextContent(
      "RequiredApplications",
    );
  });
});

/** A reply that never arrives, so a request stays pending. */
const never = () => new Promise<never>(() => undefined);

describe("Add a source the control plane refuses", () => {
  it("shows a refused setting on its field, until it is edited", async () => {
    const tenantProblem =
      "tenant_id must be the tenant ID, a GUID such as 00000000-0000-0000-0000-000000000000, " +
      "not a domain name. The Microsoft Entra admin center shows it under Overview as Tenant ID";
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "POST /sources": {
          status: 400,
          body: {
            title: "Bad request",
            status: 400,
            detail: tenantProblem,
            errors: [{ field: "tenant_id", detail: tenantProblem }],
          },
        },
      }),
    });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    const tenantField = screen.getByLabelText(/^Tenant ID/);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not created: correct the setting marked above.",
    );
    expect(tenantField).toHaveAttribute("aria-invalid", "true");
    expect(tenantField).toHaveAccessibleDescription(tenantProblem);
    await userEvent.type(tenantField, "0");
    expect(tenantField).toHaveAttribute("aria-invalid", "false");
    expect(screen.queryByText(tenantProblem)).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("drops a refusal when another integration is chosen", async () => {
    const azure = { ...entra, id: "azure", display_name: "Azure" };
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "GET /integrations": { status: 200, body: [entra, azure] },
        "POST /sources": {
          status: 400,
          body: {
            title: "Bad request",
            status: 400,
            detail: "tenant_id must be the tenant ID",
            errors: [{ field: "tenant_id", detail: "tenant_id must be the tenant ID" }],
          },
        },
      }),
    });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    expect(await screen.findByRole("alert")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Azure" }));
    expect(screen.getByLabelText(/^Tenant ID/)).toHaveAttribute("aria-invalid", "false");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("keeps a problem that no field shows in the form's message", async () => {
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "POST /sources": {
          status: 400,
          body: {
            title: "Bad request",
            status: 400,
            detail: 'tenant_id must be the tenant ID; client_secret is not a setting of "entra"',
            errors: [
              { field: "tenant_id", detail: "tenant_id must be the tenant ID" },
              { field: "client_secret", detail: 'client_secret is not a setting of "entra"' },
            ],
          },
        },
      }),
    });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      'Not created: client_secret is not a setting of "entra"',
    );
    expect(screen.getByLabelText(/^Tenant ID/)).toHaveAccessibleDescription(
      "tenant_id must be the tenant ID",
    );
  });
});

describe("Add a source for a system that Ilune reads already", () => {
  it("shows the conflict on the setting, which its text does not start with", async () => {
    const taken = 'source "contoso" already covers this system';
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "POST /sources": {
          status: 400,
          body: {
            title: "Bad request",
            status: 400,
            detail: taken,
            errors: [{ field: "tenant_id", detail: taken, source: { id: "s1", name: "contoso" } }],
          },
        },
      }),
    });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not created: correct the setting marked above.",
    );
    expect(screen.getByLabelText(/^Tenant ID/)).toHaveAccessibleDescription(taken);
  });
});

describe("Add an Azure source the control plane refuses", () => {
  it("names a subscription that is not a subscription ID on its field", async () => {
    const azure = {
      ...entra,
      id: "azure",
      display_name: "Azure",
      settings: [
        ...entra.settings,
        { name: "subscriptions", help: "the subscriptions to scan", required: false },
      ],
    };
    const subscriptionsProblem =
      'subscriptions lists "sub-one", which is not a subscription ID, a GUID such as ' +
      "00000000-0000-0000-0000-000000000000";
    let posted: unknown;
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "GET /integrations": { status: 200, body: [entra, azure] },
        "POST /sources": async (request) => {
          posted = await request.json();
          return {
            status: 400,
            body: {
              title: "Bad request",
              status: 400,
              detail: subscriptionsProblem,
              errors: [{ field: "subscriptions", detail: subscriptionsProblem }],
            },
          };
        },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Azure" }));
    await userEvent.type(screen.getByLabelText(/^Name/), "contoso");
    await userEvent.type(screen.getByLabelText(/^Tenant ID/), "t-1");
    const field = screen.getByLabelText(/^Subscriptions/);
    await userEvent.type(field, "sub-one, also bad");
    await userEvent.selectOptions(
      await screen.findByLabelText(/^Scanner that scans it/),
      "ci-runner",
    );
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not created: correct the setting marked above.",
    );
    expect(posted).toMatchObject({ config: { subscriptions: "sub-one, also bad" } });
    expect(field).toHaveAttribute("aria-invalid", "true");
    expect(field).toHaveAccessibleDescription(subscriptionsProblem);
    expect(screen.getByLabelText(/^Tenant ID/)).toHaveAttribute("aria-invalid", "false");
  });
});

describe("while a request is on its way", () => {
  it("locks the draft while the source is created", async () => {
    renderApp("/sources/new", { controlPlane: addPlane({ "POST /sources": never }) });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    expect(await screen.findByRole("button", { name: "Creating…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Microsoft Entra ID" })).toBeDisabled();
    expect(screen.getByLabelText(/^Name/)).toBeDisabled();
  });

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
  it("creates one source however fast Create is clicked", async () => {
    const plane = addPlane({ "POST /sources": never });
    renderApp("/sources/new", { controlPlane: plane });
    await fillIn();
    await userEvent.dblClick(screen.getByRole("button", { name: "Create source" }));
    await screen.findByRole("button", { name: "Creating…" });
    expect(posts(plane)).toBe(1);
  });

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
function deferred<T>() {
  let settle: ((value: T) => void) | undefined;
  const promise = new Promise<T>((resolve) => {
    settle = resolve;
  });
  return { promise, resolve: (value: T) => settle?.(value) };
}

describe("while another credential type is written", () => {
  it("says the entry shown is the previous type's and offers no Copy", async () => {
    const slow = deferred<{ status: number; body: unknown }>();
    renderApp("/sources/new", {
      controlPlane: addPlane({
        "GET /sources/11111111-1111-4111-8111-111111111111/scanner-entry": (request) =>
          new URL(request.url).searchParams.has("credential_type")
            ? slow.promise
            : {
                status: 200,
                body: {
                  credential_type: "workload_identity",
                  credential_types: ["client_secret", "workload_identity"],
                  entry: 'contoso:\n  credential:\n    type: "workload_identity"\n',
                },
              },
      }),
    });
    await fillIn();
    await userEvent.click(screen.getByRole("button", { name: "Create source" }));
    await userEvent.selectOptions(
      await screen.findByLabelText(/^Credential type/),
      "client_secret",
    );
    expect(await screen.findByText(/Writing the entry for client_secret/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Copy" })).not.toBeInTheDocument();
    slow.resolve({
      status: 200,
      body: {
        credential_type: "client_secret",
        credential_types: ["client_secret", "workload_identity"],
        entry: 'contoso:\n  credential:\n    type: "client_secret"\n',
      },
    });
    expect(await screen.findByRole("button", { name: "Copy" })).toBeVisible();
  });
});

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

describe("Add a source's loading and choices", () => {
  it("says the integrations are loading", async () => {
    renderApp("/sources/new", { controlPlane: addPlane({ "GET /integrations": never }) });
    expect(await screen.findByText("Loading the integrations…")).toBeVisible();
  });

  it("keeps typed settings when the chosen integration is clicked again", async () => {
    renderApp("/sources/new", { controlPlane: addPlane() });
    const entraPick = await screen.findByRole("button", { name: "Microsoft Entra ID" });
    await userEvent.click(entraPick);
    await userEvent.type(screen.getByLabelText(/^Tenant ID/), "t-1");
    await userEvent.click(entraPick);
    expect(screen.getByLabelText(/^Tenant ID/)).toHaveValue("t-1");
  });
});
