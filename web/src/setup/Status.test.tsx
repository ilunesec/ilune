import { act, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const SOURCE = "11111111-1111-4111-8111-111111111111";
const SCANNER = "44444444-4444-4444-8444-444444444444";
const CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e";
const PATH = `/sources/${SOURCE}/connect`;

/** When the scanner was created: what came before it is not its result. */
const CREATED = "2026-12-31T10:00:00Z";
const BEFORE = "2026-12-31T09:59:00Z";
const AFTER = "2026-12-31T10:01:00Z";

interface World {
  integration?: "entra" | "azure";
  /** The scanner's entry for the source. */
  entry?: object;
  scanner?: object;
  others?: object[];
  runs?: object[];
  schedule?: object;
  disabled?: boolean;
  runsError?: string;
  role?: string;
}

const listed = (entry: object = {}) => ({
  id: SOURCE,
  name: "contoso",
  integration: "entra",
  state: "configured",
  ...entry,
});

const connected = { last_contact_at: AFTER };
const signIn = (result: string, checked_at = AFTER) => ({ sign_in: { result, checked_at } });

const run = (state: string, more: object = {}) => ({
  id: "r1",
  source_id: SOURCE,
  sequence: 1,
  trigger: "scheduled",
  actor: "token:t1",
  state,
  created_at: AFTER,
  coverage: [],
  ...more,
});

function scannerOf(world: World) {
  return {
    id: SCANNER,
    name: "contoso-scanner",
    created_at: CREATED,
    late: false,
    sources: [listed(world.entry)],
    not_allowed: [],
    scan_requests: [],
    ...world.scanner,
  };
}

/** `world` is read on each request, so a test can change it while the page is open. */
function plane(world: World) {
  const integration = world.integration ?? "entra";
  return fakeControlPlane({
    "GET /me": () => ({
      status: 200,
      body: { kind: "user", name: "Priya Nair", role: world.role ?? "operator" },
    }),
    "GET /scanners": () => ({ status: 200, body: [scannerOf(world), ...(world.others ?? [])] }),
    "GET /runs": () =>
      world.runsError === undefined
        ? { status: 200, body: { runs: world.runs ?? [] } }
        : { status: 500, body: { title: "Error", status: 500, detail: world.runsError } },
    "GET /integrations": {
      status: 200,
      body: [
        { id: "entra", display_name: "Microsoft Entra ID", version: "1", settings: [], units: [] },
        { id: "azure", display_name: "Microsoft Azure", version: "1", settings: [], units: [] },
      ],
    },
    "GET /health": {
      status: 200,
      body: { database: {}, scheduler: {}, api_tokens: {}, sources: [] },
    },
    [`GET /sources/${SOURCE}`]: () => ({
      status: 200,
      body: {
        id: SOURCE,
        name: "contoso",
        integration,
        config: {},
        enabled: world.disabled !== true,
        schedule: world.schedule ?? { enabled: true, interval_hours: 24 },
      },
    }),
    [`GET /sources/${SOURCE}/scanner-entry`]: {
      status: 200,
      body: {
        credential_type: "client_secret",
        credential_types: [],
        entry: "contoso:\n  integration: x\n",
        secret_env: "ILUNE_CONTOSO_SECRET",
      },
    },
  });
}

function open(world: World, place = "docker", method = "client_secret") {
  const control = plane(world);
  const page = renderApp(
    {
      pathname: PATH,
      search: `?scanner=${SCANNER}&place=${place}`,
      state: { method, clientId: CLIENT },
    },
    { controlPlane: control },
  );
  return { ...page, requests: control.requests };
}

const title = (text: string) => screen.findByText(text, { selector: "strong" });
const commands = () => [...document.querySelectorAll("pre")].map((pre) => pre.textContent ?? "");
const steps = () => screen.queryByRole("group", { name: "Where will the scanner run?" });

afterEach(() => {
  vi.useRealTimers();
});

const failed = (result: string) => ({ scanner: connected, entry: signIn(result) });

const signedIn = (more: object = {}) => ({
  scanner: { ...connected, ...more },
  entry: signIn("signed_in"),
});

const skipped = (unit: string, reason = "permission_missing") => ({
  unit,
  status: "skipped",
  reason,
  reconciliation: "unit_not_complete",
  absent: 0,
});

describe("before the scanner is heard from", () => {
  it.each([
    ["docker", "Waiting for the scanner to start", /compose\.yaml logs ilune-scanner/],
    ["server", "Waiting for the scanner to start", /ilune run/],
    ["ci", "Waiting for the pipeline to run", /pipeline job log/],
  ])("says what to do in %s, and where to look", async (place, heading, where) => {
    open({}, place);
    expect(await title(heading)).toBeVisible();
    const help = screen.getByText("If no result appears").closest("details") as HTMLElement;
    expect(help.textContent).toMatch(where);
    expect(steps()).toBeVisible();
  });

  it("shows no result that is older than the scanner", async () => {
    open({
      entry: signIn("signed_in", BEFORE),
      runs: [run("complete", { created_at: BEFORE })],
    });
    expect(await title("Waiting for the scanner to start")).toBeVisible();
    expect(screen.queryByText(/Signed in to|scan is complete/)).toBeNull();
  });
});

describe("a connected scanner without a result", () => {
  it("is testing, then not confirmed after 5 minutes", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    open({ scanner: connected });
    expect(await title("The scanner is connected. Testing the sign-in")).toBeVisible();
    expect(screen.getByText(/No new token is required/)).toBeVisible();
    await act(() => vi.advanceTimersByTimeAsync(5 * 60_000));
    expect(await title("The sign-in is not confirmed")).toBeVisible();
    expect(screen.getByText(/Verify that admin consent is granted/)).toBeVisible();
    expect(commands()).toContain("./deploy/scanner/start.sh");
  });

  it("says that its file does not name the source", async () => {
    open({ scanner: connected, entry: { state: "not_detected" } });
    expect(await title("The scanner's file does not have this source")).toBeVisible();
    expect(screen.getByText(/does not name contoso/)).toBeVisible();
  });

  it("says so too when an earlier file did, and the sign-in worked", async () => {
    open({ scanner: connected, entry: { state: "not_detected", ...signIn("signed_in") } });
    expect(await title("The scanner's file does not have this source")).toBeVisible();
  });
});

describe("a failed sign-in", () => {
  it.each([
    ["sign_in_failed", "The scanner could not sign in to Microsoft Entra ID", /Secret ID/],
    ["unreachable", "The scanner could not reach Microsoft Entra ID", /graph\.microsoft\.com/],
    ["setup_failed", "The scanner's configuration is not complete", /client secret is set/],
  ])("has its own message for %s", async (result, heading, text) => {
    open(failed(result));
    expect(await title(heading)).toBeVisible();
    expect(screen.getByText(text)).toBeVisible();
    await vi.waitFor(() => expect(commands().join("\n")).toContain("--source contoso"));
    expect(commands().join("\n")).toContain("check --config /etc/ilune/ilune.yaml");
    // The steps stay, so that the person can correct what they did.
    expect(steps()).toBeVisible();
  });

  it("asks again for a wrong client secret, under its own variable", async () => {
    open(failed("sign_in_failed"));
    await title("The scanner could not sign in to Microsoft Entra ID");
    await vi.waitFor(() =>
      expect(commands()).toContain("./deploy/scanner/start.sh --replace ILUNE_CONTOSO_SECRET"),
    );
  });

  it("replaces the secret in the file on another server", async () => {
    open(failed("sign_in_failed"), "server");
    await title("The scanner could not sign in to Microsoft Entra ID");
    await vi.waitFor(() =>
      expect(commands().join("\n")).toContain(
        "sed -i '/^ILUNE_CONTOSO_SECRET=/d' scanner.env\nprintf 'Client secret: '",
      ),
    );
  });

  it("says to run the pipeline again, and wins over its failed scan", async () => {
    open({ ...failed("sign_in_failed"), runs: [run("failed")] }, "ci");
    await title("The scanner could not sign in to Microsoft Entra ID");
    expect(screen.getByText("Then run the pipeline again.")).toBeVisible();
    expect(screen.queryByText("The first scan failed")).toBeNull();
  });
});

describe("a sign-in that worked", () => {
  const request = { source_id: SOURCE, state: "pending", id: "q1" };

  it("does not claim a running scan before the scanner has picked it up", async () => {
    open(signedIn({ scan_requests: [request] }));
    expect(await screen.findByText(/The first scan then starts by itself/)).toBeVisible();
    expect(screen.queryByText(/first scan is running/)).toBeNull();
  });

  it("says that the first scan is running once the scanner has picked it up", async () => {
    open(signedIn({ scan_requests: [{ ...request, in_progress: true }] }));
    expect(await title("Signed in to contoso")).toBeVisible();
    expect(screen.getByText("The first scan is running. You can leave this page.")).toBeVisible();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "Microsoft Entra ID is set up",
    );
    expect(steps()).toBeNull();
    expect(screen.queryByRole("heading", { name: "Run the scanner as a service" })).toBeNull();
  });

  it("does not claim a running scan before that", async () => {
    open(signedIn());
    expect(await screen.findByText(/The first scan then starts by itself/)).toBeVisible();
  });

  it("keeps how to run it as a service on another server", async () => {
    open(signedIn(), "server");
    await title("Signed in to contoso");
    expect(screen.getByRole("heading", { name: "Run the scanner as a service" })).toBeVisible();
    expect(screen.getByText("Show the steps")).toBeVisible();
  });

  it("leaves another scanner's scans out when the source has one", async () => {
    const other = { ...scannerOf({}), id: "55555555-5555-4555-8555-555555555555" };
    open({ ...signedIn(), others: [other], runs: [run("complete")] });
    expect(await screen.findByText(/takes part in the source's next scheduled/)).toBeVisible();
    expect(screen.queryByText("The first scan is complete")).toBeNull();
  });
});

const another = { ...scannerOf({}), id: "55555555-5555-4555-8555-555555555555" };

describe("a scan that another scanner may have run", () => {
  it("is not this scanner's, also when the other has been retired since", async () => {
    open({ others: [{ ...another, retired_at: AFTER }], runs: [run("complete")] });
    expect(await title("Waiting for the scanner to start")).toBeVisible();
    expect(screen.queryByText("The first scan is complete")).toBeNull();
  });

  it("is this scanner's when the other was retired before", async () => {
    open({ others: [{ ...another, retired_at: BEFORE }], runs: [run("complete")] });
    expect(await title("The first scan is complete")).toBeVisible();
  });
});

describe("a source that the first scan does not follow", () => {
  const off = { enabled: false, interval_hours: 24 };

  it.each([
    ["before the sign-in", {}],
    ["after the first scan", { runs: [run("complete")] }],
  ])("is not promised a scan while it is disabled, %s", async (_, world) => {
    open({ ...world, disabled: true });
    expect(await screen.findByText(/This source is disabled/)).toBeVisible();
    expect(screen.queryByText(/first scan then starts|scans this source every/)).toBeNull();
  });

  it("is not promised a scan when its schedule is off", async () => {
    open({ schedule: off });
    expect(await screen.findByText(/This source has no scheduled scans/)).toBeVisible();
    expect(screen.queryByText(/first scan then starts/)).toBeNull();
  });

  it("is not promised a scheduled one when another scanner reads it with no schedule", async () => {
    open({ schedule: off, others: [another] });
    expect(await screen.findByText(/This source has no scheduled scans/)).toBeVisible();
    expect(screen.queryByText(/next scheduled scan/)).toBeNull();
  });

  it("is not promised one when another scanner reads it", async () => {
    open({ others: [another] });
    expect(await screen.findByText(/takes part in the source's next scheduled/)).toBeVisible();
    expect(screen.queryByText(/first scan then starts/)).toBeNull();
  });
});

describe("the first scan", () => {
  it("is complete: when the next one is, what was not read, and the identities", async () => {
    open({
      integration: "azure",
      runs: [
        run("complete_with_warnings", {
          coverage: [
            skipped("secrets/kv-payments"),
            skipped("secrets/kv-billing"),
            { unit: "vaults/sub", status: "complete", reconciliation: "applied", absent: 0 },
          ],
        }),
      ],
    });
    expect(await title("The first scan is complete")).toBeVisible();
    expect(screen.getByText("Ilune scans this source every 24 hours.")).toBeVisible();
    expect(screen.getByRole("listitem")).toHaveTextContent(
      "Key Vault secrets in kv-payments, kv-billing. The scanner's identity lacks a permission",
    );
    expect(screen.getByText(/its firewall allows the scanner/)).toBeVisible();
    expect(screen.getByRole("link", { name: "View identities" })).toHaveAttribute(
      "href",
      `/identities?source_id=${SOURCE}`,
    );
    expect(steps()).toBeNull();
  });

  it("names the licence that sign-in activity needs", async () => {
    const unit = { ...skipped("sign_in_activity/tenant"), reason: "licence_required" };
    open({ runs: [run("complete_with_warnings", { coverage: [unit] })] });
    expect(await title("The first scan is complete")).toBeVisible();
    expect(screen.getByRole("listitem")).toHaveTextContent(
      "Sign-in activity. It requires Microsoft Entra ID P1 or P2.",
    );
  });

  it("says when a pipeline scans again", async () => {
    open({ runs: [run("complete")] }, "ci");
    expect(await screen.findByText(/each time the pipeline runs/)).toBeVisible();
    expect(screen.queryByText("Not read:")).toBeNull();
  });

  it.each([
    ["failed", "The first scan failed"],
    ["partial", "The first scan is not complete"],
    ["cancelled", "The first scan was cancelled"],
  ])("that ended %s links to its details", async (state, heading) => {
    open({ runs: [run(state)] });
    expect(await title(heading)).toBeVisible();
    expect(screen.getByRole("link", { name: "See the scan's details" })).toHaveAttribute(
      "href",
      "/runs/r1",
    );
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Connect a scanner");
  });

  it("is still running while the control plane takes it in", async () => {
    open({ ...signedIn(), runs: [run("running")] });
    expect(await title("Signed in to contoso")).toBeVisible();
    expect(screen.getByText(/^The first scan is running\./)).toBeVisible();
  });
});

const asked = (requests: Request[], path: string) =>
  requests.filter((request) => new URL(request.url).pathname.endsWith(path)).length;

describe("what the page reads", () => {
  it("is nothing for a role that cannot add a source", async () => {
    const { requests } = open({ role: "viewer", runs: [run("complete")] });
    expect(await screen.findByText(/needs the Operator role/)).toBeVisible();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Connect a scanner");
    expect(asked(requests, "/scanners") + asked(requests, "/runs")).toBe(0);
  });

  it("is no scans, when another scanner reads the source", async () => {
    const other = { ...scannerOf({}), id: "55555555-5555-4555-8555-555555555555" };
    const { requests } = open({ others: [other], runsError: "database down" });
    expect(await title("Waiting for the scanner to start")).toBeVisible();
    expect(asked(requests, "/runs")).toBe(0);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("claims no sign-in while the control plane takes in a pipeline's upload", async () => {
    open({ runs: [run("running")] }, "ci");
    expect(await title("Waiting for the pipeline to run")).toBeVisible();
    expect(screen.queryByText(/^Signed in to/)).toBeNull();
    expect(steps()).toBeVisible();
  });
});

describe("while the page is open", () => {
  it("moves from waiting to the result on its own", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const world: World = {};
    open(world);
    await title("Waiting for the scanner to start");
    world.scanner = connected;
    world.entry = signIn("signed_in");
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(await title("Signed in to contoso")).toBeVisible();
    world.runs = [run("complete")];
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(await title("The first scan is complete")).toBeVisible();
  });

  it("announces only the headline of a result", async () => {
    open({});
    const headline = await title("Waiting for the scanner to start");
    const live = headline.closest("output") as HTMLElement;
    expect(within(live).queryByText(/Start the scanner to test/)).toBeNull();
  });

  it("says that it cannot show a result when the scans do not load", async () => {
    open({ runsError: "database down" });
    expect(await screen.findByRole("alert")).toHaveTextContent("database down");
    expect(screen.queryByText(/Waiting for the scanner/)).toBeNull();
  });

  it("keeps the place in the address", async () => {
    const { router } = open({});
    await title("Waiting for the scanner to start");
    await userEvent.click(screen.getByRole("radio", { name: "On another server" }));
    expect(router.state.location.search).toBe(`?scanner=${SCANNER}&place=server`);
  });
});
