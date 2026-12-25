import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };

const SOURCE = "11111111-1111-4111-8111-111111111111";
const RUN = "77777777-7777-4777-8777-777777777777";
const PAGE = `/runs/${RUN}`;

const source = {
  id: SOURCE,
  name: "contoso.onmicrosoft.com",
  integration: "entra",
  config: {},
  enabled: true,
  created_at: "2026-11-01T08:00:00Z",
};

const statistics = {
  records: { identity: 1200, credential: 30, secret_entry: 2, relationship: 400, usage: 9 },
  appeared: 3,
  changed: 5,
  absent: 1,
  reappeared: 0,
  warnings: 4,
};

const run = {
  id: RUN,
  source_id: SOURCE,
  sequence: 41,
  trigger: "scheduled",
  actor: "api_token:99999999-9999-4999-8999-999999999999",
  actor_name: "scanner ci-runner",
  state: "partial",
  created_at: "2026-11-14T05:50:00Z",
  started_at: "2026-11-14T05:54:00Z",
  finished_at: "2026-11-14T06:00:00Z",
  coverage: [
    { unit: "applications", status: "complete", reconciliation: "applied", absent: 1 },
    { unit: "vaults/sub-1", status: "complete", reconciliation: "applied", absent: 0 },
    {
      unit: "sign_in_activity",
      status: "failed",
      reason: "licence_required",
      reconciliation: "unit_not_complete",
      absent: 0,
    },
  ],
  statistics,
  warnings: [
    { code: "permission_missing", unit: "sign_in_activity", message: "No licence", count: 4 },
  ],
  origin: {
    seen: { address: "10.20.4.17", client: "ilune/0.4.0 (linux/amd64)" },
    reported: { host: "gh-runner-3", ci_job_url: "https://ci.example.test/run/482" },
  },
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

function controlPlane(overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: viewer },
    [`GET /runs/${RUN}`]: { status: 200, body: run },
    [`GET /sources/${SOURCE}`]: { status: 200, body: source },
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

function withRun(change: object) {
  return controlPlane({ [`GET /runs/${RUN}`]: { status: 200, body: { ...run, ...change } } });
}

describe("a run's page", () => {
  it("shows what the run read, received and changed, and links to its source", async () => {
    renderApp(PAGE, { controlPlane: controlPlane() });
    expect(await screen.findByRole("heading", { name: "Run #41" })).toBeInTheDocument();
    const links = await screen.findAllByRole("link", { name: "contoso.onmicrosoft.com" });
    for (const link of links) expect(link).toHaveAttribute("href", `/sources/${SOURCE}`);
    expect(screen.getByText(/Some areas were not read completely/)).toBeInTheDocument();
    expect(screen.getByText("The source's schedule")).toBeInTheDocument();
    const why = enclosing(screen.getByText("Why it ran"), "div");
    expect(why).toHaveTextContent(/^Why it ranThe source's schedule$/);
    const uploader = enclosing(screen.getByText("Uploaded by"), "div");
    expect(uploader).toHaveTextContent(/^Uploaded byscanner ci-runner$/);
    expect(screen.getByText("6 min")).toBeInTheDocument();
    expect(screen.getByText("1,641")).toBeInTheDocument();
    expect(screen.getByText("Applied: 1 marked gone")).toBeInTheDocument();
    expect(screen.getByText("Vaults")).toBeInTheDocument();
    expect(screen.getByText("sub-1")).toBeInTheDocument();
    expect(screen.getByText("Not read")).toBeInTheDocument();
    expect(screen.getByText(/The source's licence does not include this data/)).toBeInTheDocument();
    expect(screen.getByText("No licence")).toBeInTheDocument();
    expect(screen.getByText("10.20.4.17")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "https://ci.example.test/run/482" })).toHaveAttribute(
      "rel",
      "noopener noreferrer",
    );
  });

  it("says no run lives at an unknown address", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane({ [`GET /runs/${RUN}`]: problem(404, "no such run") }),
    });
    expect(await screen.findByRole("heading", { name: "Run not found" })).toBeInTheDocument();
  });

  it("says no run lives at an address that holds no run ID", async () => {
    renderApp("/runs/not-a-uuid", {
      controlPlane: controlPlane({ "GET /runs/not-a-uuid": problem(400, "id must be a UUID") }),
    });
    expect(await screen.findByRole("heading", { name: "Run not found" })).toBeInTheDocument();
  });

  it("says when the run cannot load", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane({ [`GET /runs/${RUN}`]: problem(403, "not allowed") }),
    });
    expect(
      await screen.findByText(/Ilune could not load this run: not allowed/),
    ).toBeInTheDocument();
  });

  it("loads the run again when asked after a failed load", async () => {
    let reads = 0;
    renderApp(PAGE, {
      controlPlane: controlPlane({
        [`GET /runs/${RUN}`]: () => {
          reads += 1;
          return reads === 1 ? problem(403, "not allowed") : { status: 200, body: run };
        },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: "Run #41" })).toBeInTheDocument();
  });

  it("calls the source unknown when it cannot load, and still shows the run", async () => {
    renderApp(PAGE, {
      controlPlane: controlPlane({ [`GET /sources/${SOURCE}`]: problem(403, "not allowed") }),
    });
    expect(await screen.findByText(/could not load this run's source/)).toBeInTheDocument();
    expect(screen.getByText("Source unknown")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Run #41" })).toBeInTheDocument();
  });

  it("loads the source again when asked after it failed", async () => {
    let reads = 0;
    renderApp(PAGE, {
      controlPlane: controlPlane({
        [`GET /sources/${SOURCE}`]: () => {
          reads += 1;
          return reads === 1 ? problem(403, "not allowed") : { status: 200, body: source };
        },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    expect(
      await screen.findAllByRole("link", { name: "contoso.onmicrosoft.com" }),
    ).not.toHaveLength(0);
  });
});

describe("what a run's page says in each case", () => {
  it("says a failed run's changes are unknown without statistics", async () => {
    renderApp(PAGE, {
      controlPlane: withRun({
        state: "failed",
        statistics: undefined,
        warnings: [],
        coverage: [],
      }),
    });
    expect(
      await screen.findByText(/does not know what it applied before it stopped/),
    ).toBeInTheDocument();
    // Its areas and its warnings are both unknown, never "none".
    expect(screen.getAllByText("Unknown.")).toHaveLength(2);
    expect(screen.queryByText("This run reported no areas.")).not.toBeInTheDocument();
  });

  it("says what a failed run applied before it stopped", async () => {
    renderApp(PAGE, { controlPlane: withRun({ state: "failed" }) });
    expect(
      await screen.findByText(/It applied only what it had settled before it stopped/),
    ).toBeInTheDocument();
  });

  it("tells an area that could not reach the source from one the source answered", async () => {
    const failed = { status: "failed", reconciliation: "unit_not_complete", absent: 0 };
    renderApp(PAGE, {
      controlPlane: withRun({
        state: "failed",
        coverage: [
          { ...failed, unit: "kv_secrets", reason: "unreachable", cause: "tls_untrusted" },
          { ...failed, unit: "jwt_roles", reason: "provider_error" },
        ],
      }),
    });
    expect(
      await screen.findByText(
        /could not reach the source\. The scanner did not trust the source's TLS certificate\./,
      ),
    ).toBeVisible();
    expect(screen.getByText(/^The source answered with an error\./)).toBeVisible();
  });

  it("says the scanner could not sign in, apart from a connector that stopped", async () => {
    const failed = { status: "failed", reconciliation: "unit_not_complete", absent: 0 };
    renderApp(PAGE, {
      controlPlane: withRun({
        state: "failed",
        coverage: [
          { ...failed, unit: "kv_secrets", reason: "sign_in_failed" },
          { ...failed, unit: "jwt_roles", reason: "connector_error" },
        ],
      }),
    });
    expect(await screen.findByText(/^The scanner could not sign in to the source\./)).toBeVisible();
    expect(screen.getByText(/^The scan stopped with an error before this area\./)).toBeVisible();
  });

  it("says a run that reported no areas marked nothing gone", async () => {
    renderApp(PAGE, { controlPlane: withRun({ state: "complete", coverage: [] }) });
    expect(await screen.findByText(/reported no areas, so it marked nothing gone/)).toBeVisible();
  });
});

describe("a run's page with little to show", () => {
  it("says which areas a finished run read is unknown without its statistics", async () => {
    renderApp(PAGE, {
      controlPlane: withRun({ state: "complete", coverage: [], statistics: undefined }),
    });
    expect(await screen.findByText(/does not know which areas this run read/)).toBeVisible();
    expect(screen.queryByText(/marked nothing gone/)).not.toBeInTheDocument();
  });

  it("marks Scanner & Sources as the current section", async () => {
    renderApp(PAGE, { controlPlane: controlPlane() });
    await screen.findByRole("heading", { name: "Run #41" });
    expect(screen.getByRole("link", { name: "Scanner & Sources" })).toHaveAttribute(
      "aria-current",
      "page",
    );
  });

  it("says a run that stopped before counting a change counted none", async () => {
    const none = { ...statistics, appeared: 0, changed: 0, absent: 0, reappeared: 0 };
    renderApp(PAGE, { controlPlane: withRun({ state: "cancelled", statistics: none }) });
    expect(
      await screen.findByText(/was cancelled before it counted any change/),
    ).toBeInTheDocument();
  });

  it("says a run in progress has no results yet, and refreshes when asked", async () => {
    let reads = 0;
    const running = {
      ...run,
      state: "running",
      statistics: undefined,
      finished_at: undefined,
      coverage: [],
    };
    renderApp(PAGE, {
      controlPlane: controlPlane({
        [`GET /runs/${RUN}`]: () => {
          reads += 1;
          return { status: 200, body: reads === 1 ? running : run };
        },
      }),
    });
    expect(await screen.findByText(/This run has not finished/)).toBeInTheDocument();
    expect(screen.getByText("In progress")).toBeInTheDocument();
    expect(screen.queryByText("This run reported no areas.")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/Some areas were not read completely/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Refresh" })).not.toBeInTheDocument();
  });

  it("keeps Refresh when the source could not be refreshed", async () => {
    let runReads = 0;
    let sourceReads = 0;
    const running = { ...run, state: "running", statistics: undefined, finished_at: undefined };
    renderApp(PAGE, {
      controlPlane: controlPlane({
        [`GET /runs/${RUN}`]: () => {
          runReads += 1;
          return { status: 200, body: runReads === 1 ? running : run };
        },
        [`GET /sources/${SOURCE}`]: () => {
          sourceReads += 1;
          return sourceReads === 1 ? { status: 200, body: source } : problem(500, "down");
        },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Refresh" }));
    await waitFor(
      () => expect(screen.getByText(/Ilune could not refresh the source/)).toBeInTheDocument(),
      { timeout: 4000 },
    );
    expect(screen.getByRole("button", { name: "Refresh" })).toBeInTheDocument();
  });

  it("says a complete run left an area unread when its coverage says so", async () => {
    renderApp(PAGE, { controlPlane: withRun({ state: "complete_with_warnings" }) });
    expect(await screen.findByText(/Some areas were not read completely/)).toBeInTheDocument();
    expect(screen.queryByText(/Every area was read completely/)).not.toBeInTheDocument();
  });

  it("says one warning in the singular, and lists no lines it did not keep", async () => {
    renderApp(PAGE, {
      controlPlane: withRun({ statistics: { ...statistics, warnings: 1 }, warnings: [] }),
    });
    expect(await screen.findByText(/The run reported 1 warning\./)).toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Warning" })).not.toBeInTheDocument();
  });
});

describe("a run's held areas, warnings and origin", () => {
  it("tells an Operator to request a scan past the threshold", async () => {
    const coverage = [
      {
        unit: "applications",
        status: "complete",
        reconciliation: "held_by_deletion_threshold",
        absent: 9,
      },
    ];
    renderApp(PAGE, {
      controlPlane: controlPlane({
        "GET /me": { status: 200, body: { ...viewer, role: "operator" } },
        [`GET /runs/${RUN}`]: { status: 200, body: { ...run, state: "complete", coverage } },
      }),
    });
    expect(await screen.findByText(/request a scan past the threshold/)).toBeInTheDocument();
  });

  it("explains an area the deletion threshold held", async () => {
    const coverage = [
      {
        unit: "applications",
        status: "complete",
        reconciliation: "held_by_deletion_threshold",
        absent: 120,
      },
    ];
    renderApp(PAGE, { controlPlane: withRun({ state: "complete", coverage }) });
    expect(await screen.findByText(/The deletion threshold held 1 area/)).toBeInTheDocument();
    expect(screen.getByText("120 would be marked gone")).toBeInTheDocument();
    expect(screen.getByText(/but the deletion threshold held some of them/)).toBeInTheDocument();
    expect(screen.queryByText(/are marked gone\./)).not.toBeInTheDocument();
    // A Viewer cannot request the scan, so is not told to.
    expect(screen.queryByText(/request a scan past the threshold/)).not.toBeInTheDocument();
  });

  it("says when Ilune kept only some of the warning lines", async () => {
    renderApp(PAGE, {
      controlPlane: withRun({ statistics: { ...statistics, warnings: 5000 } }),
    });
    expect(await screen.findByText(/reported 5,000 warnings/)).toBeInTheDocument();
  });

  it("shows a scanner's job address as text unless it is a web address", async () => {
    const origin = { reported: { ci_job_url: "javascript:alert(1)" } };
    renderApp(PAGE, { controlPlane: withRun({ origin }) });
    expect(await screen.findByText("javascript:alert(1)")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).not.toBeInTheDocument();
    expect(screen.getAllByText("Not recorded")).toHaveLength(3);
  });

  it("keeps why a run ran apart from who uploaded it", async () => {
    renderApp(PAGE, { controlPlane: withRun({ trigger: "on_demand" }) });
    const why = enclosing(await screen.findByText("Why it ran"), "div");
    expect(why).toHaveTextContent(/^Why it ranA person's request$/);
    expect(enclosing(screen.getByText("Uploaded by"), "div")).toHaveTextContent(
      /^Uploaded byscanner ci-runner$/,
    );
  });

  it("says who uploaded a run when Ilune has no name for them", async () => {
    const { unmount } = renderApp(PAGE, { controlPlane: withRun({ actor_name: undefined }) });
    expect(await screen.findByText("An API token Ilune cannot name")).toBeVisible();
    unmount();
    const person = { actor: "user:https://idp.example.test#u1", actor_name: undefined };
    const second = renderApp(PAGE, { controlPlane: withRun(person) });
    expect(await screen.findByText("A person who gave no name")).toBeVisible();
    second.unmount();
    renderApp(PAGE, { controlPlane: withRun({ actor: "scheduler", actor_name: undefined }) });
    expect(await screen.findByText("scheduler")).toBeInTheDocument();
  });

  it("says when Ilune did not record where a scan came from", async () => {
    renderApp(PAGE, { controlPlane: withRun({ origin: undefined }) });
    expect(await screen.findByText(/did not record where this scan came from/)).toBeInTheDocument();
  });

  it("is reached from a source's runs", async () => {
    const plane = fakeControlPlane({
      "GET /me": { status: 200, body: viewer },
      [`GET /runs/${RUN}`]: { status: 200, body: run },
      [`GET /sources/${SOURCE}`]: { status: 200, body: source },
      "GET /sources": { status: 200, body: [source] },
      "GET /scanners": { status: 200, body: [] },
      "GET /integrations": { status: 200, body: [] },
      "GET /health": {
        status: 200,
        body: { database: {}, scheduler: {}, api_tokens: {}, sources: [] },
      },
      "GET /identities/facets": { status: 200, body: { total: 1 } },
      "GET /runs": { status: 200, body: { runs: [run] } },
    });
    renderApp(`/sources/${SOURCE}`, { controlPlane: plane });
    const runs = enclosing(await screen.findByRole("heading", { name: "Runs" }), "section");
    await userEvent.click(
      await within(runs).findByRole("link", { name: "14 Nov 2026, 06:00 UTC" }),
    );
    expect(await screen.findByRole("heading", { name: "Run #41" })).toBeInTheDocument();
  });
});
