import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };
const operator = { ...viewer, name: "Priya Nair", role: "operator" };
const admin = { ...viewer, name: "Grace Okafor", role: "administrator" };

const ID = "11111111-1111-4111-8111-111111111111";
const SCANNER = "44444444-4444-4444-8444-444444444444";
const REQUEST = "55555555-5555-4555-8555-555555555555";
const PAGE = `/sources/${ID}`;

const entra = {
  id: "entra",
  display_name: "Microsoft Entra ID",
  version: "1.0.0",
  settings: [],
  units: [
    {
      id: "applications",
      instance: "tenant",
      required: true,
      permissions: [],
      produces: ["identity"],
    },
    {
      id: "sign_in_activity",
      instance: "tenant",
      required: false,
      permissions: [],
      produces: ["usage"],
    },
  ],
};

const source = {
  id: ID,
  name: "contoso.onmicrosoft.com",
  integration: "entra",
  config: { tenant_id: "t-1" },
  environment: "production",
  ends_on: "2027-01-31",
  enabled: true,
  created_at: "2026-11-01T08:00:00Z",
  schedule: { enabled: true, interval_hours: 24, next_scan_at: "2099-11-16T06:00:00Z" },
};

const pending = {
  id: REQUEST,
  scanner_id: SCANNER,
  source_id: ID,
  source_name: source.name,
  trigger: "on_demand",
  requested_by: "Priya Nair",
  requested_at: "2026-11-15T09:00:00Z",
  tries: 1,
  state: "pending",
};

const scanner = {
  id: SCANNER,
  name: "ci-runner",
  late: false,
  last_contact_at: "2026-11-15T08:30:00Z",
  sources: [{ id: ID, name: source.name, integration: "entra", state: "configured" }],
  not_allowed: [],
  scan_requests: [pending],
};

const sourceHealth = {
  id: ID,
  name: source.name,
  integration: "entra",
  latest_run: { id: "r1", state: "partial", finished_at: "2026-11-14T06:00:00Z" },
  units_not_complete: [],
  held_units: [],
  expired_credentials: 2,
  expiring_credentials: 1,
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
};

const run = {
  id: "r1",
  source_id: ID,
  sequence: 4,
  trigger: "scheduled",
  actor: "scanner",
  state: "partial",
  created_at: "2026-11-14T05:50:00Z",
  started_at: "2026-11-14T05:54:00Z",
  finished_at: "2026-11-14T06:00:00Z",
  coverage: [],
  statistics: {
    records: { identity: 1200, credential: 30, secret_entry: 0, relationship: 4, usage: 0 },
    appeared: 3,
    changed: 5,
    absent: 1,
    reappeared: 0,
    warnings: 0,
  },
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

function controlPlane(me: object, overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: me },
    "GET /sources": { status: 200, body: [source] },
    [`GET /sources/${ID}`]: { status: 200, body: source },
    "GET /scanners": { status: 200, body: [scanner] },
    "GET /integrations": { status: 200, body: [entra] },
    "GET /health": {
      status: 200,
      body: { database: {}, scheduler: {}, api_tokens: {}, sources: [sourceHealth] },
    },
    "GET /identities/facets": { status: 200, body: { total: 264 } },
    "GET /runs": { status: 200, body: { runs: [run] } },
    ...overrides,
  });
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

const requestsOf = (plane: ReturnType<typeof fakeControlPlane>, method: string) =>
  plane.requests.filter((request) => request.method === method);

const section = async (name: string) => {
  const heading = await screen.findByRole("heading", { name: new RegExp(`^${name}`) });
  const block = heading.closest("section");
  if (block === null) throw new Error(`no section ${name}`);
  return within(block);
};

describe("a source's page", () => {
  it("shows the source, who scans it, its health, schedule, areas and runs", async () => {
    renderApp(PAGE, { controlPlane: controlPlane(viewer) });
    expect(await screen.findByRole("heading", { name: source.name, level: 1 })).toBeVisible();
    expect(await screen.findByRole("link", { name: "264 identities" })).toHaveAttribute(
      "href",
      `/identities?source_id=${ID}`,
    );
    expect(screen.getByText(/Microsoft Entra ID · production/)).toBeVisible();
    expect(await screen.findByText("ci-runner")).toBeVisible();
    expect(screen.getByText("31 Jan 2027")).toBeVisible();

    const health = await section("Health");
    expect(health.getByText("No problem reported")).toBeVisible();
    expect(health.getByText("2 expired")).toBeVisible();
    expect(health.getByText("1 expiring within 30 days")).toBeVisible();
    expect(health.getByText("Applied to the areas the latest scan read completely")).toBeVisible();

    const schedule = await section("Schedule");
    expect(schedule.getByText("Every 24 hours")).toBeVisible();
    expect(schedule.getByText(/Next request: 16 Nov 2099, 06:00 UTC/)).toHaveTextContent(
      "Ilune sends it to ci-runner at its next check-in.",
    );

    const areas = await section("Areas");
    expect(areas.getByText("Applications")).toBeVisible();
    expect(areas.getByText("Read")).toBeVisible();
    expect(areas.getByText("Not read")).toBeVisible();
    expect(areas.getByText(/licence does not include this data/)).toBeVisible();

    const runs = await section("Runs");
    expect(await runs.findByText("1,234")).toBeVisible();
    expect(runs.getByText("6 min")).toBeVisible();
    expect(runs.getByText("3 new · 5 changed · 1 gone")).toBeVisible();
  });

  it.each([
    ["a scanner reads it", [scanner], "Connect another scanner", "/connect?another"],
    ["no scanner reads it", [], "Connect a scanner", "/connect"],
  ])("offers to connect a scanner when %s", async (_, listed, name, path) => {
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, { "GET /scanners": { status: 200, body: listed } }),
    });
    expect(await screen.findByRole("link", { name })).toHaveAttribute("href", `${PAGE}${path}`);
  });

  it("offers no scanner for a source that the connect page cannot set up", async () => {
    const vault = { status: 200, body: { ...source, integration: "vault" } };
    renderApp(PAGE, { controlPlane: controlPlane(operator, { [`GET /sources/${ID}`]: vault }) });
    expect(await screen.findByText("ci-runner")).toBeVisible();
    expect(screen.queryByRole("link", { name: /Connect .* scanner/ })).toBeNull();
  });

  it("offers a Viewer no scanner to connect", async () => {
    renderApp(PAGE, { controlPlane: controlPlane(viewer) });
    expect(await screen.findByText("ci-runner")).toBeVisible();
    expect(screen.queryByRole("link", { name: /Connect .* scanner/ })).toBeNull();
  });

  it("is reached from the source's name in the Sources tab", async () => {
    renderApp("/sources", { controlPlane: controlPlane(viewer) });
    await userEvent.click(await screen.findByRole("link", { name: source.name }));
    expect(await screen.findByRole("heading", { name: source.name, level: 1 })).toBeVisible();
  });

  it("links each scanner that scans it to the scanner", async () => {
    renderApp(PAGE, { controlPlane: controlPlane(viewer) });
    expect(await screen.findByRole("link", { name: "ci-runner" })).toHaveAttribute(
      "href",
      `/scanners/${SCANNER}`,
    );
  });

  it("says when no source has the ID", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        [`GET /sources/${ID}`]: problem(404, "source not found"),
      }),
    });
    expect(await screen.findByRole("heading", { name: "Source not found" })).toBeVisible();
    expect(screen.getByRole("link", { name: "Go to Source configurations" })).toBeVisible();
  });

  it("says when the source cannot be loaded", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        [`GET /sources/${ID}`]: problem(500, "database unreachable"),
      }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not load this source: database unreachable",
    );
  });
});

describe("a source's credentials it reported", () => {
  const withCredentials = {
    ...entra,
    units: [
      ...entra.units,
      {
        id: "credentials",
        instance: "tenant",
        required: true,
        permissions: [],
        produces: ["credential"],
      },
    ],
  };
  const credentialsRead = {
    area: "credentials",
    read: true,
    read_at: "2026-11-14T06:00:00Z",
    run_id: "r1",
    reasons: [],
  };
  const credentialsNotRead = { area: "credentials", read: false, reasons: ["permission_missing"] };
  const complete = {
    ...sourceHealth,
    latest_run: { id: "r1", state: "complete", finished_at: "2026-11-14T06:00:00Z" },
    expired_credentials: 0,
    expiring_credentials: 0,
    areas: [...sourceHealth.areas, credentialsRead],
  };

  const renderHealth = (
    health: object,
    integrations: Handlers[string] = { status: 200, body: [withCredentials] },
  ) =>
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /integrations": integrations,
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [health] },
        },
      }),
    });

  it("are not called fine before any scan", async () => {
    renderHealth({ ...complete, latest_run: undefined, areas: [] });
    const health = await section("Health");
    expect(await health.findAllByText("Not scanned yet")).toHaveLength(3);
    expect(health.queryByText("None expired or expiring")).not.toBeInTheDocument();
  });

  it("are none once a scan has read every area that holds them", async () => {
    renderHealth(complete);
    const health = await section("Health");
    expect(await health.findByText("None expired or expiring")).toBeVisible();
    expect(health.queryByText(/Areas not read/)).not.toBeInTheDocument();
  });

  it("are unknown when an area that holds them was not read", async () => {
    renderHealth({
      ...complete,
      latest_run: { id: "r2", state: "partial", finished_at: "2026-11-15T06:00:00Z" },
      areas: [...sourceHealth.areas, credentialsNotRead],
    });
    const health = await section("Health");
    expect(await health.findByText("Unknown")).toBeVisible();
    expect(health.getByText("Areas not read: Credentials.")).toBeVisible();
    expect(health.queryByText("None expired or expiring")).not.toBeInTheDocument();
  });

  it("are unknown when no scan has covered an area that holds them", async () => {
    renderHealth({
      ...complete,
      latest_run: { id: "r2", state: "failed", finished_at: "2026-11-15T06:00:00Z" },
      areas: [],
    });
    const health = await section("Health");
    expect(await health.findByText("Unknown")).toBeVisible();
    expect(health.getByText("Areas not read: Credentials.")).toBeVisible();
    expect(health.queryByText("None expired or expiring")).not.toBeInTheDocument();
  });

  it("say the counts may not be accurate when an area that holds them was not read", async () => {
    renderHealth({
      ...complete,
      expired_credentials: 2,
      areas: [...sourceHealth.areas, credentialsNotRead],
    });
    const health = await section("Health");
    expect(await health.findByText("2 expired")).toBeVisible();
    expect(health.getByText("(may not be accurate)")).toBeVisible();
    expect(health.getByText("Areas not read: Credentials.")).toBeVisible();
  });

  it("are unknown when Ilune could not load the integration's areas", async () => {
    renderHealth(complete, problem(500, "down"));
    const health = await section("Health");
    expect(
      await health.findByText("Ilune does not know which areas of this source hold them."),
    ).toBeVisible();
    expect(health.getByText("Unknown")).toBeVisible();
    expect(health.queryByText("None expired or expiring")).not.toBeInTheDocument();
  });
});

describe("a source page's states", () => {
  it("says when there are no runs or areas yet", async () => {
    const unscanned = { ...sourceHealth, latest_run: undefined, areas: [] };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /integrations": { status: 200, body: [] },
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [unscanned] },
        },
        "GET /runs": { status: 200, body: { runs: [] } },
      }),
    });
    expect(await screen.findByText(/No runs yet/)).toBeVisible();
    expect(await screen.findByText(/No scan has read an area of this source yet/)).toBeVisible();
    expect((await section("Health")).getAllByText("Not scanned yet")).toHaveLength(3);
  });

  it.each([
    ["running", "In progress", "Not applied yet: the latest scan has not finished"],
    ["cancelled", "Cancelled", "Not applied: the latest scan did not finish"],
  ])("does not call a %s scan free of problems", async (state, label, applied) => {
    const unfinished = { ...sourceHealth, latest_run: { id: "r2", state } };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [unfinished] },
        },
      }),
    });
    const health = await section("Health");
    expect(await health.findByText(label)).toBeVisible();
    expect(health.getByText(applied)).toBeVisible();
    expect(health.queryByText("No problem reported")).not.toBeInTheDocument();
  });

  it("names the latest scan's problem and that it applied nothing", async () => {
    const failing = {
      ...sourceHealth,
      latest_run: { id: "r2", state: "failed", finished_at: "2026-11-15T06:00:00Z" },
      problem: "credential profile entra-ci not found",
    };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [failing] },
        },
      }),
    });
    const health = await section("Health");
    expect(await health.findByText("Failed")).toBeVisible();
    expect(health.getByText(/credential profile entra-ci not found/)).toBeVisible();
    expect(health.getByText("Not applied: the latest scan did not finish")).toBeVisible();
  });

  it("calls a failed scan a failure even without a reason", async () => {
    const failed = {
      ...sourceHealth,
      latest_run: { id: "r2", state: "failed", finished_at: "2026-11-15T06:00:00Z" },
    };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [failed] },
        },
      }),
    });
    const health = await section("Health");
    expect(await health.findByText("The scanner gave no reason.")).toBeVisible();
    expect(health.queryByText("No problem reported")).not.toBeInTheDocument();
  });

  it("says a run of under a minute took under a minute", async () => {
    const quick = { ...run, finished_at: "2026-11-14T05:54:35Z" };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, { "GET /runs": { status: 200, body: { runs: [quick] } } }),
    });
    const runs = await section("Runs");
    expect(await runs.findByText("Under a minute")).toBeVisible();
  });

  it("says when the scanners cannot be loaded", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, { "GET /scanners": problem(500, "down") }),
    });
    expect(await screen.findByText(/Ilune could not load the scanners/)).toBeVisible();
    expect(screen.queryByText("On no scanner's list")).not.toBeInTheDocument();
  });
});

describe("a source page's partial loads", () => {
  it("says when the identity count cannot be loaded", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, { "GET /identities/facets": problem(500, "down") }),
    });
    expect(await screen.findByText(/identity count unknown/)).toBeVisible();
  });

  it("says Unknown when the scan health does not list the source", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [] },
        },
      }),
    });
    const health = await section("Health");
    expect(await health.findByText(/^Unknown/)).toBeVisible();
    expect(health.queryByText("Not scanned yet")).not.toBeInTheDocument();
  });

  it("says when the integration's areas cannot be loaded", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, { "GET /integrations": problem(500, "down") }),
    });
    const areas = await section("Areas");
    expect(await areas.findByText(/could not load the integration's areas/)).toBeVisible();
    expect(areas.getByText("Applications")).toBeVisible();
  });

  it("says Unknown when the scan health cannot be loaded", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, { "GET /health": problem(500, "down") }),
    });
    const health = await section("Health");
    expect(await health.findByText(/Unknown: Ilune could not load the latest scans/)).toBeVisible();
  });
});

describe("a source page's runs and roles", () => {
  it("says when the runs cannot be loaded", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, { "GET /runs": problem(500, "runs table locked") }),
    });
    expect(
      await screen.findByText(/Ilune could not load the runs: runs table locked/),
    ).toBeVisible();
  });
});

describe("a source page's run changes", () => {
  it("never says a run that did not finish changed nothing", async () => {
    const failed = {
      ...run,
      id: "r3",
      state: "failed",
      statistics: { ...run.statistics, appeared: 0, changed: 0, absent: 0, reappeared: 0 },
    };
    const unknown = { ...run, id: "r4", state: "cancelled", statistics: undefined };
    const still = {
      ...run,
      id: "r2",
      state: "complete",
      statistics: { ...run.statistics, appeared: 0, changed: 0, absent: 0, reappeared: 0 },
    };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /runs": { status: 200, body: { runs: [failed, unknown, still] } },
      }),
    });
    const runs = await section("Runs");
    const [failedRow, unknownRow, stillRow] = (await runs.findAllByRole("row")).slice(1);
    if (failedRow === undefined || unknownRow === undefined || stillRow === undefined) {
      throw new Error("missing rows");
    }
    expect(within(unknownRow).getByText("Unknown")).toBeVisible();
    expect(within(failedRow).getByText("None counted before it stopped")).toBeVisible();
    expect(within(failedRow).queryByText("No changes counted")).not.toBeInTheDocument();
    expect(within(stillRow).getByText("No changes counted")).toBeVisible();
  });

  it("shows records received and records back in the inventory", async () => {
    const failed = { ...run, id: "r3", state: "failed" };
    const back = { ...run, id: "r2", statistics: { ...run.statistics, reappeared: 2 } };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /runs": { status: 200, body: { runs: [failed, back] } },
      }),
    });
    const runs = await section("Runs");
    const [failedRow, backRow] = (await runs.findAllByRole("row")).slice(1);
    if (failedRow === undefined || backRow === undefined) throw new Error("missing rows");
    expect(within(failedRow).getByText("1,234")).toBeVisible();
    expect(within(backRow).getByText("3 new · 5 changed · 1 gone · 2 back")).toBeVisible();
  });

  it("says a partial run changed nothing only in the areas it read", async () => {
    const quiet = {
      ...run,
      statistics: { ...run.statistics, appeared: 0, changed: 0, absent: 0, reappeared: 0 },
    };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, { "GET /runs": { status: 200, body: { runs: [quiet] } } }),
    });
    const runs = await section("Runs");
    expect(await runs.findByText("No changes counted in the areas read")).toBeVisible();
  });

  it("says when the integration is unknown, so only covered areas are listed", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, { "GET /integrations": { status: 200, body: [] } }),
    });
    const areas = await section("Areas");
    expect(await areas.findByText(/does not know this integration's areas/)).toBeVisible();
  });

  it("shows what a failed run changed before it stopped", async () => {
    const failed = { ...run, state: "failed" };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /runs": { status: 200, body: { runs: [failed] } },
      }),
    });
    const runs = await section("Runs");
    expect(await runs.findByText("3 new · 5 changed · 1 gone")).toBeVisible();
    expect(runs.queryByText("None counted before it stopped")).not.toBeInTheDocument();
  });

  it("loads older runs on request", async () => {
    const older = { ...run, id: "r0", sequence: 3, statistics: { ...run.statistics, appeared: 9 } };
    const plane = controlPlane(viewer, {
      "GET /runs": (request) =>
        new URL(request.url).searchParams.get("after") === "c1"
          ? { status: 200, body: { runs: [older] } }
          : { status: 200, body: { runs: [run], next_after: "c1" } },
    });
    renderApp(PAGE, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Show older runs" }));
    expect(await screen.findByText("9 new · 5 changed · 1 gone")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Show older runs" })).not.toBeInTheDocument();
  });

  it("offers a Viewer no actions", async () => {
    renderApp(PAGE, { controlPlane: controlPlane(viewer) });
    await screen.findByText("Waiting for ci-runner");
    expect(screen.queryByRole("button", { name: "Disable" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Cancel/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/End date for/)).not.toBeInTheDocument();
  });
});

describe("disabling and enabling a source", () => {
  it("disables after asking, keeping the environment and end date", async () => {
    const plane = controlPlane(operator, {
      [`PUT /sources/${ID}`]: { status: 200, body: { ...source, enabled: false } },
    });
    renderApp(PAGE, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Disable" }));
    expect(screen.getByText(`Disable ${source.name}?`)).toBeVisible();
    expect(requestsOf(plane, "PUT")).toHaveLength(0);
    await userEvent.click(screen.getByRole("button", { name: "Disable source" }));
    await waitFor(() => expect(requestsOf(plane, "PUT")).toHaveLength(1));
    expect(await requestsOf(plane, "PUT")[0]?.json()).toEqual({
      enabled: false,
      environment: "production",
      ends_on: "2027-01-31",
    });
    await waitFor(() =>
      expect(screen.queryByText(`Disable ${source.name}?`)).not.toBeInTheDocument(),
    );
  });

  it("says why a disable was refused and keeps the panel open", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        [`PUT /sources/${ID}`]: problem(409, "the source changed meanwhile"),
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Disable" }));
    await userEvent.click(screen.getByRole("button", { name: "Disable source" }));
    expect(await screen.findByText(/Not disabled: the source changed meanwhile/)).toBeVisible();
    expect(screen.getByText(`Disable ${source.name}?`)).toBeVisible();
  });

  it("enables a disabled source from its note", async () => {
    const disabled = { ...source, enabled: false };
    const plane = controlPlane(operator, {
      [`GET /sources/${ID}`]: { status: 200, body: disabled },
      [`PUT /sources/${ID}`]: { status: 200, body: source },
    });
    renderApp(PAGE, { controlPlane: plane });
    expect(await screen.findByText("Disabled", { selector: ".chip" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Disable" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Enable it" }));
    await waitFor(() => expect(requestsOf(plane, "PUT")).toHaveLength(1));
    expect(await requestsOf(plane, "PUT")[0]?.json()).toMatchObject({ enabled: true });
  });

  it("offers a Viewer no Enable on a disabled source", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        [`GET /sources/${ID}`]: { status: 200, body: { ...source, enabled: false } },
      }),
    });
    expect(await screen.findByText(/Ilune requests no scans of this source/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Enable it" })).not.toBeInTheDocument();
  });

  it("says why an enable was refused", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        [`GET /sources/${ID}`]: { status: 200, body: { ...source, enabled: false } },
        [`PUT /sources/${ID}`]: problem(403, "you may not change sources"),
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Enable it" }));
    expect(await screen.findByText(/Not enabled: you may not change sources/)).toBeVisible();
  });
});

async function openDelete(plane: ReturnType<typeof fakeControlPlane>) {
  const view = renderApp(PAGE, { controlPlane: plane });
  await userEvent.click(await screen.findByRole("button", { name: "Delete" }));
  return view;
}

describe("deleting a source", () => {
  it("is offered only to an Administrator", async () => {
    renderApp(PAGE, { controlPlane: controlPlane(operator) });
    await screen.findByRole("button", { name: "Disable" });
    expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
  });

  it("refuses until the source's name is typed exactly", async () => {
    const plane = controlPlane(admin);
    await openDelete(plane);
    expect(await screen.findByText(/Its 264 identities, their history/)).toBeVisible();
    const confirm = screen.getByRole("button", { name: "Delete source" });
    expect(confirm).toBeDisabled();
    const name = screen.getByLabelText(/to confirm/);
    await userEvent.type(name, "contoso.onmicrosoft.co");
    expect(confirm).toBeDisabled();
    await userEvent.type(name, "M");
    expect(confirm).toBeDisabled();
    expect(requestsOf(plane, "DELETE")).toHaveLength(0);
  });

  it("deletes once the name matches, then goes back to the sources", async () => {
    const plane = controlPlane(admin, { [`DELETE /sources/${ID}`]: { status: 204 } });
    const { router } = await openDelete(plane);
    await userEvent.type(screen.getByLabelText(/to confirm/), source.name);
    await userEvent.click(screen.getByRole("button", { name: "Delete source" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/sources"));
    expect(requestsOf(plane, "DELETE")).toHaveLength(1);
  });

  it("says why a delete was refused and stays on the page", async () => {
    const plane = controlPlane(admin, {
      [`DELETE /sources/${ID}`]: problem(409, "an upload of the source is still being stored"),
    });
    const { router } = await openDelete(plane);
    await userEvent.type(screen.getByLabelText(/to confirm/), source.name);
    await userEvent.click(screen.getByRole("button", { name: "Delete source" }));
    expect(
      await screen.findByText(/Not deleted: an upload of the source is still being stored/),
    ).toBeVisible();
    expect(router.state.location.pathname).toBe(PAGE);
  });

  it("keeps the panel while the delete is on its way", async () => {
    const plane = controlPlane(admin, {
      [`DELETE /sources/${ID}`]: () => new Promise(() => {}),
    });
    await openDelete(plane);
    await userEvent.type(screen.getByLabelText(/to confirm/), source.name);
    await userEvent.click(screen.getByRole("button", { name: "Delete source" }));
    await waitFor(() => expect(requestsOf(plane, "DELETE")).toHaveLength(1));
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
  });

  it("closes without deleting on Cancel", async () => {
    const plane = controlPlane(admin);
    await openDelete(plane);
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText(`Delete ${source.name}?`)).not.toBeInTheDocument();
    expect(requestsOf(plane, "DELETE")).toHaveLength(0);
  });
});

describe("a source's requested scans", () => {
  it("lists a waiting request and cancels it", async () => {
    const plane = controlPlane(operator, {
      [`POST /scan-requests/${REQUEST}/cancel`]: {
        status: 200,
        body: { ...pending, state: "cancelled" },
      },
    });
    renderApp(PAGE, { controlPlane: plane });
    const requests = await section("Requested scan");
    expect(requests.getByText("Waiting for ci-runner")).toBeVisible();
    expect(requests.getByText("Priya Nair")).toBeVisible();
    await userEvent.click(
      requests.getByRole("button", { name: "Cancel the scan requested of ci-runner" }),
    );
    await waitFor(() => expect(requestsOf(plane, "POST")).toHaveLength(1));
    expect(new URL(requestsOf(plane, "POST")[0]?.url ?? "").pathname).toBe(
      `/api/v1/scan-requests/${REQUEST}/cancel`,
    );
  });

  it("says why a cancel was refused", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        [`POST /scan-requests/${REQUEST}/cancel`]: problem(409, "the request already closed"),
      }),
    });
    const requests = await section("Requested scan");
    await userEvent.click(
      requests.getByRole("button", { name: "Cancel the scan requested of ci-runner" }),
    );
    expect(await screen.findByText(/Not cancelled: the request already closed/)).toBeVisible();
  });

  it("offers to request a scan again after a scanner did not upload a scan", async () => {
    const failed = { ...pending, state: "failed", tries: 3 };
    const plane = controlPlane(operator, {
      "GET /scanners": { status: 200, body: [{ ...scanner, scan_requests: [failed] }] },
      [`POST /sources/${ID}/scans`]: { status: 202, body: [pending] },
    });
    renderApp(PAGE, { controlPlane: plane });
    const requests = await section("Requested scan");
    expect(requests.getByText("Not scanned")).toBeVisible();
    await userEvent.click(requests.getByRole("button", { name: "Request again" }));
    await waitFor(() => expect(requestsOf(plane, "POST")).toHaveLength(1));
    expect(await requestsOf(plane, "POST")[0]?.json()).toEqual({
      override_deletion_threshold: false,
    });
  });
});

describe("a source's failed scan requests", () => {
  it("drops a failed request once a later scan has finished", async () => {
    const failed = { ...pending, state: "failed", tries: 3, requested_at: "2026-11-13T09:00:00Z" };
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        "GET /scanners": { status: 200, body: [{ ...scanner, scan_requests: [failed] }] },
      }),
    });
    // The scanners, which hold the requests, have loaded once the scanner is named.
    await screen.findByText("ci-runner");
    expect(await screen.findByText("No problem reported")).toBeVisible();
    expect(screen.queryByText("Not scanned")).not.toBeInTheDocument();
  });

  it("keeps a failed request when the later scan failed too", async () => {
    const failedRequest = {
      ...pending,
      state: "failed",
      tries: 3,
      requested_at: "2026-11-13T09:00:00Z",
    };
    const failedRun = {
      ...sourceHealth,
      latest_run: { id: "r2", state: "failed", finished_at: "2026-11-14T06:00:00Z" },
    };
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        "GET /scanners": { status: 200, body: [{ ...scanner, scan_requests: [failedRequest] }] },
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [failedRun] },
        },
      }),
    });
    expect(await screen.findByText("Not scanned")).toBeVisible();
  });

  it("compares request and scan times as times, not as text", async () => {
    // Go trims trailing zeros, so the two times have fractions of different lengths.
    const failed = { ...pending, state: "failed", requested_at: "2026-11-14T06:00:00.4Z" };
    const finishedFirst = {
      ...sourceHealth,
      latest_run: { id: "r1", state: "complete", finished_at: "2026-11-14T06:00:00Z" },
    };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /scanners": { status: 200, body: [{ ...scanner, scan_requests: [failed] }] },
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [finishedFirst] },
        },
      }),
    });
    expect(await screen.findByText("Not scanned")).toBeVisible();
  });

  it("says why a request again was refused", async () => {
    const failed = { ...pending, state: "failed", tries: 3 };
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        "GET /scanners": { status: 200, body: [{ ...scanner, scan_requests: [failed] }] },
        [`POST /sources/${ID}/scans`]: problem(409, "the source is past its end date"),
      }),
    });
    const requests = await section("Requested scan");
    await userEvent.click(requests.getByRole("button", { name: "Request again" }));
    expect(await screen.findByText(/Not requested: the source is past its end date/)).toBeVisible();
  });

  it("hides requests that ended in an upload or a cancellation", async () => {
    const done = { ...pending, state: "uploaded", closed_at: "2026-11-15T09:10:00Z" };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /scanners": { status: 200, body: [{ ...scanner, scan_requests: [done] }] },
      }),
    });
    // The scanners, which hold the requests, have loaded once the scanner is named.
    await screen.findByText("ci-runner");
    expect(screen.queryByRole("heading", { name: /Requested scan/ })).not.toBeInTheDocument();
  });
});

describe("a source's schedule and held reconciliation", () => {
  it("changes how often a scan is requested", async () => {
    const plane = controlPlane(operator, {
      [`PUT /sources/${ID}/schedule`]: { status: 200, body: source },
    });
    renderApp(PAGE, { controlPlane: plane });
    await userEvent.selectOptions(await screen.findByLabelText("How often"), "every 6 hours");
    await waitFor(() => expect(requestsOf(plane, "PUT")).toHaveLength(1));
    expect(await requestsOf(plane, "PUT")[0]?.json()).toEqual({
      enabled: true,
      interval_hours: 6,
    });
  });

  it("shows the saved schedule even when refreshing the source fails", async () => {
    let reads = 0;
    const saved = { ...source, schedule: { enabled: true, interval_hours: 6 } };
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        [`GET /sources/${ID}`]: () => {
          reads += 1;
          return reads === 1 ? { status: 200, body: source } : problem(500, "down");
        },
        [`PUT /sources/${ID}/schedule`]: { status: 200, body: saved },
      }),
    });
    const often = await screen.findByLabelText("How often");
    await userEvent.selectOptions(often, "every 6 hours");
    await screen.findByText(/Ilune could not refresh the source/);
    expect(often).toHaveValue("6");
  });

  it("says why a schedule change was refused", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        [`PUT /sources/${ID}/schedule`]: problem(400, "interval_hours must be at least 1"),
      }),
    });
    await userEvent.click(await screen.findByRole("checkbox", { name: "Request a scan" }));
    expect(await screen.findByText(/Not saved: interval_hours must be at least 1/)).toBeVisible();
  });

  it("scans and applies a held change when asked", async () => {
    let requests: (typeof pending)[] = [];
    const held = { ...sourceHealth, held_units: ["applications/tenant"] };
    const plane = controlPlane(operator, {
      "GET /scanners": () => ({ status: 200, body: [{ ...scanner, scan_requests: requests }] }),
      "GET /health": {
        status: 200,
        body: { database: {}, scheduler: {}, api_tokens: {}, sources: [held] },
      },
      [`POST /sources/${ID}/scans`]: () => {
        requests = [pending];
        return { status: 202, body: [pending] };
      },
    });
    renderApp(PAGE, { controlPlane: plane });
    const health = await section("Health");
    expect(await health.findByText(/Records in Applications were not marked absent/)).toBeVisible();
    await userEvent.click(health.getByRole("button", { name: "Scan and apply anyway" }));
    await waitFor(() => expect(requestsOf(plane, "POST")).toHaveLength(1));
    expect(await requestsOf(plane, "POST")[0]?.json()).toEqual({
      override_deletion_threshold: true,
    });
    expect(await health.findByText(/Scan requested, applying the change/)).toBeVisible();
  });

  it("says why a held change's scan was refused", async () => {
    const held = { ...sourceHealth, held_units: ["applications/tenant"] };
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        "GET /scanners": { status: 200, body: [{ ...scanner, scan_requests: [] }] },
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [held] },
        },
        [`POST /sources/${ID}/scans`]: problem(409, "the source has an open scan request"),
      }),
    });
    const health = await section("Health");
    await userEvent.click(await health.findByRole("button", { name: "Scan and apply anyway" }));
    expect(
      await screen.findByText(/Not requested: the source has an open scan request/),
    ).toBeVisible();
  });
});

describe("changing a source's settings from its page", () => {
  it("disables from the end date just saved, not the one the page loaded", async () => {
    let current = { ...source };
    let release: (() => void) | undefined;
    const plane = controlPlane(operator, {
      [`GET /sources/${ID}`]: () => ({ status: 200, body: current }),
      [`PUT /sources/${ID}`]: async (request) => {
        const body = (await request.json()) as Partial<typeof source>;
        if (body.enabled === true) await new Promise<void>((resolve) => (release = resolve));
        current = { ...source, ...body, ends_on: body.ends_on ?? "" };
        return { status: 200, body: current };
      },
    });
    renderApp(PAGE, { controlPlane: plane });
    const date = await screen.findByLabelText(`End date for ${source.name}`);
    fireEvent.change(date, { target: { value: "2027-06-30" } });
    fireEvent.blur(date);
    await userEvent.click(screen.getByRole("button", { name: "Disable" }));
    await userEvent.click(screen.getByRole("button", { name: "Disable source" }));
    await waitFor(() => expect(requestsOf(plane, "PUT")).toHaveLength(1));
    release?.();
    await waitFor(() => expect(requestsOf(plane, "PUT")).toHaveLength(2));
    const [, disable] = requestsOf(plane, "PUT");
    expect(await disable?.json()).toEqual({
      enabled: false,
      environment: "production",
      ends_on: "2027-06-30",
    });
  });
});

describe("a source page's refreshes and held changes", () => {
  it("says when data shown was loaded earlier and could not be refreshed", async () => {
    let healthCalls = 0;
    const plane = controlPlane(operator, {
      "GET /health": () => {
        healthCalls += 1;
        return healthCalls === 1
          ? {
              status: 200,
              body: { database: {}, scheduler: {}, api_tokens: {}, sources: [sourceHealth] },
            }
          : problem(500, "health is down");
      },
      [`PUT /sources/${ID}`]: { status: 200, body: { ...source, enabled: false } },
    });
    renderApp(PAGE, { controlPlane: plane });
    await screen.findByText("No problem reported");
    await userEvent.click(screen.getByRole("button", { name: "Disable" }));
    await userEvent.click(screen.getByRole("button", { name: "Disable source" }));
    expect(
      await screen.findByText(/Ilune could not refresh the latest scans, so the page shows it/),
    ).toBeVisible();
  });

  it("drops the request note once that request closes", async () => {
    const held = { ...sourceHealth, held_units: ["applications/tenant"] };
    let requests: (typeof pending)[] = [];
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        "GET /scanners": () => ({ status: 200, body: [{ ...scanner, scan_requests: requests }] }),
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [held] },
        },
        [`POST /sources/${ID}/scans`]: () => {
          requests = [pending];
          return { status: 202, body: [pending] };
        },
        [`POST /scan-requests/${REQUEST}/cancel`]: () => {
          requests = [{ ...pending, state: "cancelled" }];
          return { status: 200, body: requests[0] };
        },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Scan and apply anyway" }));
    expect(await screen.findByText(/Scan requested, applying the change/)).toBeVisible();
    await userEvent.click(
      await screen.findByRole("button", { name: "Cancel the scan requested of ci-runner" }),
    );
    await waitFor(() =>
      expect(screen.queryByText(/Scan requested, applying the change/)).not.toBeInTheDocument(),
    );
  });
});

describe("a held change's Scan and apply anyway", () => {
  it("offers Scan and apply anyway again once its request is cancelled", async () => {
    const held = { ...sourceHealth, held_units: ["applications/tenant"] };
    let requests: (typeof pending)[] = [];
    const plane = controlPlane(operator, {
      "GET /scanners": () => ({ status: 200, body: [{ ...scanner, scan_requests: requests }] }),
      "GET /health": {
        status: 200,
        body: { database: {}, scheduler: {}, api_tokens: {}, sources: [held] },
      },
      [`POST /sources/${ID}/scans`]: () => {
        requests = [pending];
        return { status: 202, body: [pending] };
      },
      [`POST /scan-requests/${REQUEST}/cancel`]: () => {
        requests = [{ ...pending, state: "cancelled" }];
        return { status: 200, body: requests[0] };
      },
    });
    renderApp(PAGE, { controlPlane: plane });
    const button = await screen.findByRole("button", { name: "Scan and apply anyway" });
    await userEvent.click(button);
    await waitFor(() => expect(button).toBeDisabled());
    await userEvent.click(
      await screen.findByRole("button", { name: "Cancel the scan requested of ci-runner" }),
    );
    await waitFor(() => expect(button).toBeEnabled());
  });

  it("never says another request applies the held change", async () => {
    const held = { ...sourceHealth, held_units: ["applications/tenant"] };
    const scheduled = {
      ...pending,
      id: "66666666-6666-4666-8666-666666666666",
      trigger: "scheduled",
    };
    let requests: (typeof pending)[] = [];
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        "GET /scanners": () => ({ status: 200, body: [{ ...scanner, scan_requests: requests }] }),
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [held] },
        },
        [`POST /sources/${ID}/scans`]: () => {
          requests = [pending];
          return { status: 202, body: [pending] };
        },
        [`POST /scan-requests/${REQUEST}/cancel`]: () => {
          requests = [{ ...pending, state: "cancelled" }, scheduled];
          return { status: 200, body: { ...pending, state: "cancelled" } };
        },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Scan and apply anyway" }));
    await screen.findByText(/Scan requested, applying the change/);
    await userEvent.click(
      await screen.findByRole("button", { name: "Cancel the scan requested of ci-runner" }),
    );
    expect(await screen.findByText(/A scan is already requested/)).toBeVisible();
    expect(screen.queryByText(/Scan requested, applying the change/)).not.toBeInTheDocument();
  });

  it("waits for an open request before offering Scan and apply anyway", async () => {
    const held = { ...sourceHealth, held_units: ["applications/tenant"] };
    renderApp(PAGE, {
      controlPlane: controlPlane(operator, {
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [held] },
        },
      }),
    });
    await screen.findByText("Waiting for ci-runner");
    expect(screen.getByRole("button", { name: "Scan and apply anyway" })).toBeDisabled();
    expect(screen.getByText(/A scan is already requested/)).toBeVisible();
  });

  it("tells a Viewer that a change was held without asking them to act", async () => {
    const held = { ...sourceHealth, held_units: ["applications/tenant"] };
    renderApp(PAGE, {
      controlPlane: controlPlane(viewer, {
        "GET /health": {
          status: 200,
          body: { database: {}, scheduler: {}, api_tokens: {}, sources: [held] },
        },
      }),
    });
    const health = await section("Health");
    expect(await health.findByText(/the deletion threshold held them/)).toBeVisible();
    expect(health.queryByText(/scan again and apply the change/)).not.toBeInTheDocument();
  });
});

const failedArea = (unit: string, reason: string, cause?: string) => ({
  unit,
  status: "failed",
  reason,
  ...(cause === undefined ? {} : { cause }),
  reconciliation: "unit_not_complete",
  absent: 0,
});

/** The Health block of a source whose latest scan failed with these areas unread. */
async function healthOf(units: object[]) {
  const failed = {
    ...sourceHealth,
    latest_run: { id: "r2", state: "failed", finished_at: "2026-11-15T06:00:00Z" },
    units_not_complete: units,
  };
  renderApp(PAGE, {
    controlPlane: controlPlane(viewer, {
      "GET /health": {
        status: 200,
        body: { database: {}, scheduler: {}, api_tokens: {}, sources: [failed] },
      },
    }),
  });
  return section("Health");
}

describe("a source its scans could not reach", () => {
  it("says a failed scan could not reach the source, and why, without pointing at ilune.yaml", async () => {
    const health = await healthOf([
      failedArea("applications/tenant", "unreachable", "connection_refused"),
      failedArea("vaults/tenant", "unreachable", "connection_refused"),
    ]);
    expect(
      await health.findByText(
        /^The scanner could not reach the source\. The connection was refused\.$/,
      ),
    ).toBeVisible();
    expect(health.getByText(/Check that the source is running/)).toBeVisible();
    expect(health.queryByText("ilune.yaml")).not.toBeInTheDocument();
    expect(health.queryByText("The scanner gave no reason.")).not.toBeInTheDocument();
  });

  it("names each reason its areas give when they failed for different reasons", async () => {
    const health = await healthOf([
      failedArea("applications/tenant", "unreachable", "dns"),
      failedArea("vaults/tenant", "provider_error"),
      failedArea("secrets/tenant", "provider_error"),
    ]);
    expect(
      await health.findByText(
        /^The scanner could not reach the source\. The source's hostname did not resolve\.$/,
      ),
    ).toBeVisible();
    expect(health.getAllByText("The source answered with an error.")).toHaveLength(1);
    expect(health.queryByText("ilune.yaml")).not.toBeInTheDocument();
  });
});

const picked = (request: object) =>
  controlPlane(operator, {
    "GET /scanners": { status: 200, body: [{ ...scanner, scan_requests: [request] }] },
  });

describe("a scan request that a scanner picked up", () => {
  it("says the scanner is working on it", async () => {
    renderApp(PAGE, { controlPlane: picked({ ...pending, in_progress: true }) });
    const requests = await section("Requested scan");
    expect(requests.getByText("ci-runner is working on it")).toBeVisible();
    expect(requests.queryByText(/Waiting for/)).not.toBeInTheDocument();
    expect(requests.getByRole("button", { name: /^Cancel/ })).toBeVisible();
  });

  it("says when the scanner was last in contact, and that it tries again", async () => {
    renderApp(PAGE, { controlPlane: picked({ ...pending, in_progress: false }) });
    const requests = await section("Requested scan");
    expect(
      requests.getByText(/ci-runner picked it up, but has not been in contact since/),
    ).toHaveTextContent("since 15 Nov 2026, 08:30 UTC");
    expect(requests.getByText("It tries again at its next check-in.")).toBeVisible();
    expect(requests.queryByText(/is working on it/)).not.toBeInTheDocument();
  });

  it("promises no other try after the last one", async () => {
    renderApp(PAGE, { controlPlane: picked({ ...pending, in_progress: false, tries: 3 }) });
    const requests = await section("Requested scan");
    expect(requests.getByText(/has not been in contact since/)).toBeVisible();
    expect(requests.queryByText(/tries again/)).not.toBeInTheDocument();
  });

  it("says how a request that was given up ended", async () => {
    renderApp(PAGE, { controlPlane: picked({ ...pending, state: "failed", tries: 3 }) });
    const requests = await section("Requested scan");
    expect(requests.getByText("ci-runner did not upload a scan after 3 tries")).toBeVisible();
  });
});

describe("a page with a pending scan request", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("asks again every 10 seconds until the request ends, then reloads the runs", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let state = "pending";
    const plane = controlPlane(operator, {
      "GET /scanners": () => ({
        status: 200,
        body: [{ ...scanner, scan_requests: [{ ...pending, state, in_progress: true }] }],
      }),
    });
    const sent = (path: string) =>
      plane.requests.filter((request) => new URL(request.url).pathname.endsWith(path)).length;
    renderApp(PAGE, { controlPlane: plane });
    expect(await screen.findByText("ci-runner is working on it")).toBeVisible();
    const runsBefore = sent("/runs");

    state = "uploaded";
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    await waitFor(() => expect(screen.queryByText(/is working on it/)).not.toBeInTheDocument());
    await waitFor(() => expect(sent("/runs")).toBeGreaterThan(runsBefore));

    const scannersAfter = sent("/scanners");
    await act(() => vi.advanceTimersByTimeAsync(60_000));
    expect(sent("/scanners")).toBe(scannersAfter);
  });
});
