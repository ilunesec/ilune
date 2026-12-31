import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const SOURCE = "11111111-1111-4111-8111-111111111111";
const SCANNER = "44444444-4444-4444-8444-444444444444";
const OLD = "22222222-2222-4222-8222-222222222222";
const CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e";
const PATH = `/sources/${SOURCE}/connect`;

const read = (id: string, name: string, integration = "entra", more: object = {}) => ({
  id,
  name,
  integration,
  state: "configured",
  ...more,
});

const scanner = {
  id: SCANNER,
  name: "ci-runner",
  environment: "production",
  expected_interval_hours: 24,
  created_at: "2026-12-01T10:00:00Z",
  last_contact_at: "2026-12-31T10:00:00Z",
  late: false,
  sources: [read(OLD, "old-entra")],
  not_allowed: [],
  scan_requests: [],
};

const run = (id: string, state = "complete") => ({
  id,
  source_id: SOURCE,
  sequence: 1,
  trigger: "upload",
  actor: "token:t1",
  scanner_id: SCANNER,
  state,
  created_at: "2026-12-30T10:00:00Z",
  coverage: [],
});

interface World {
  integration?: string;
  listed: typeof scanner;
  /** What GET /scanners/{id} answers, if it differs: another person may have changed it. */
  now?: object;
  others?: object[];
  runs: object[];
}

/** The control plane saves the source onto the scanner's list. */
function plane(world: World, overrides: Parameters<typeof fakeControlPlane>[0] = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: { kind: "user", name: "Priya Nair", role: "operator" } },
    "GET /scanners": () => ({ status: 200, body: [world.listed, ...(world.others ?? [])] }),
    [`GET /scanners/${SCANNER}`]: () => ({ status: 200, body: world.now ?? world.listed }),
    [`PUT /scanners/${SCANNER}`]: () => {
      world.listed = {
        ...world.listed,
        sources: [...world.listed.sources, read(SOURCE, "contoso", "entra", { state: "x" })],
      };
      return { status: 200, body: world.listed };
    },
    "GET /runs": (request) => {
      // As the control plane filters them, newest first.
      const query = new URL(request.url).searchParams;
      const runs = world.runs as { scanner_id?: string }[];
      const asked = query.get("scanner_id");
      const found = asked === null ? runs : runs.filter((one) => one.scanner_id === asked);
      return { status: 200, body: { runs: found.slice(0, Number(query.get("limit"))) } };
    },
    "GET /integrations": {
      status: 200,
      body: [
        { id: "entra", display_name: "Microsoft Entra ID", version: "1", settings: [], units: [] },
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
        integration: world.integration ?? "entra",
        environment: "production",
        config: {},
        enabled: true,
      },
    }),
    [`GET /sources/${SOURCE}/scanner-entry`]: (request) => {
      const query = new URL(request.url).searchParams;
      const secret =
        query.get("credential_type") === "client_secret"
          ? { secret_env: "ILUNE_CONTOSO_SECRET" }
          : {};
      return {
        status: 200,
        body: {
          credential_type: query.get("credential_type"),
          credential_types: [],
          entry: `contoso:\n  asked: "${query.toString()}"\n`,
          ...secret,
        },
      };
    },
    ...overrides,
  });
}

const world = (more: Partial<World> = {}): World => ({ listed: scanner, runs: [], ...more });

function open(state: World, { search = "", method = "client_certificate", overrides = {} } = {}) {
  const control = plane(state, overrides);
  const page = renderApp(
    { pathname: PATH, search, state: { method, clientId: CLIENT } },
    { controlPlane: control },
  );
  return { ...page, requests: control.requests };
}

const add = () => screen.findByRole("button", { name: "Add to the scanner's list" });
const commands = () => [...document.querySelectorAll("pre")].map((pre) => pre.textContent ?? "");
const entry = async () => {
  await screen.findByText(/contoso:/, { selector: "pre" });
  return commands().find((text) => text.includes("contoso:")) ?? "";
};

afterEach(() => {
  vi.useRealTimers();
});

describe("Connect a scanner with one that exists", () => {
  it("offers it first, and asks where it runs, before a new one", async () => {
    open(world());
    expect(await screen.findByRole("radio", { name: "ci-runner" })).toBeChecked();
    expect(screen.getByRole("group", { name: "Where does this scanner run?" })).toBeVisible();
    await userEvent.click(screen.getByRole("radio", { name: "A new scanner" }));
    expect(screen.getByRole("button", { name: "Create token" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Add to the scanner's list" })).toBeNull();
  });

  it("changes nothing and shows no steps before the click", async () => {
    const { requests } = open(world());
    await add();
    expect(commands()).toEqual([]);
    expect(requests.some((request) => request.method === "PUT")).toBe(false);
  });

  it("keeps another person's change to the same scanner", async () => {
    const theirs = read("33333333-3333-4333-8333-333333333333", "theirs");
    const { requests } = open(
      world({ now: { ...scanner, name: "renamed", sources: [...scanner.sources, theirs] } }),
    );
    await userEvent.click(await add());
    await screen.findByText(/already has its token/);
    const put = requests.find((request) => request.method === "PUT");
    expect(await put?.json()).toEqual({
      name: "renamed",
      environment: "production",
      expected_interval_hours: 24,
      sources: [OLD, theirs.id, SOURCE],
    });
  });

  it("asks for the environment of a scanner that has none", async () => {
    open(world({ listed: { ...scanner, environment: "" } }));
    expect(await screen.findByRole("link", { name: "its page" })).toHaveAttribute(
      "href",
      `/scanners/${SCANNER}`,
    );
    expect(await add()).toBeDisabled();
  });

  it("says why the list was not changed, and shows no steps", async () => {
    const taken = { status: 409, body: { title: "Conflict", status: 409, detail: "name taken" } };
    open(world(), { overrides: { [`PUT /scanners/${SCANNER}`]: taken } });
    await userEvent.click(await add());
    expect(await screen.findByRole("alert")).toHaveTextContent("Not added: name taken");
    expect(commands()).toEqual([]);
  });

  it("shows the steps again for a source on its list, with no result to claim", async () => {
    const listed = { ...scanner, sources: [read(SOURCE, "contoso")] };
    open(world({ listed, runs: [run("r1")] }));
    expect(await screen.findByText(/has this source on its list already/)).toBeVisible();
    await entry();
    expect(screen.queryByRole("button", { name: "Add to the scanner's list" })).toBeNull();
    expect(screen.queryByText(/scan is complete|Waiting for/)).toBeNull();
  });
});

async function addAt(place: string, state = world(), method = "client_certificate") {
  const page = open(state, { method });
  if (method !== "workload_identity") {
    await userEvent.click(await screen.findByRole("radio", { name: place }));
  }
  await userEvent.click(await add());
  await entry();
  return page;
}

describe("the steps for a scanner that exists", () => {
  it("adds the entry to Docker's file and restarts, with no new token", async () => {
    await addAt("In Docker, with Ilune");
    expect(await entry()).toContain("certificate_file=%2Fetc%2Filune%2Fsecrets%2Fcontoso.pem");
    expect(
      screen.getByRole("heading", { name: "Add this source to deploy/scanner/ilune.yaml" }),
    ).toBeVisible();
    expect(commands()).toContain("./deploy/scanner/start.sh");
    expect(screen.queryByText("Your scanner's token")).toBeNull();
    expect(await screen.findByText("Waiting for ci-runner to restart")).toBeVisible();
  });

  it("suggests the file of the application that the scanner reads already", async () => {
    await addAt("In Docker, with Ilune", world({ integration: "azure" }));
    expect(await entry()).toContain("secrets%2Fold-entra.pem");
    expect(screen.getByText(/asks only for what the scanner does not have/)).toBeVisible();
  });

  it("saves a client secret on another server, and restarts in a terminal or service", async () => {
    await addAt("On another server", world(), "client_secret");
    expect(commands().join("\n")).toContain("ILUNE_CONTOSO_SECRET=");
    expect(commands()).toContain("sudo systemctl restart ilune-scanner");
    expect(screen.queryByRole("heading", { name: "Run the scanner as a service" })).toBeNull();
  });

  it("adds a step to a GitHub workflow, without a new token or workflow", async () => {
    await addAt("In a CI/CD pipeline");
    const step = commands().find((text) => text.includes("- name: Scan and upload"));
    expect(step).toContain("ilune scan --source contoso");
    expect(step).not.toContain("jobs:");
    const names = screen.getAllByRole("cell").map((cell) => cell.textContent);
    expect(names).not.toContain("ILUNE_TOKEN");
    expect(names).toContain("ILUNE_CONTOSO_111111_PEM");
  });

  it("adds lines to a GitLab job, with id_tokens for federation", async () => {
    await addAt("", world(), "workload_identity");
    await userEvent.click(screen.getByRole("radio", { name: "GitLab CI/CD" }));
    expect(commands().some((text) => text.startsWith("  id_tokens:"))).toBe(true);
    expect(commands().join("\n")).toContain("    - ilune scan --source contoso");
    expect(screen.queryByRole("heading", { name: "Store the secrets" })).toBeNull();
  });
});

const added = `?existing=${SCANNER}&after=r1`;
const listed = (more: object) => ({
  ...scanner,
  sources: [...scanner.sources, read(SOURCE, "contoso", "entra", more)],
});

describe("the result of a scanner that exists", () => {
  it("waits for the restart while the scanner still has its old file", async () => {
    open(world({ listed: listed({ state: "not_detected" }), runs: [run("r1")] }), {
      search: added,
    });
    expect(await screen.findByText("Waiting for ci-runner to restart")).toBeVisible();
    expect(screen.queryByText(/does not have this source|scan is complete/)).toBeNull();
  });

  it("takes only a run newer than the one there was when it was added", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const state = world({ listed: listed({ state: "not_detected" }), runs: [run("r1")] });
    open(state, { search: added });
    await screen.findByText("Waiting for ci-runner to restart");
    state.runs = [run("r2"), run("r1")];
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(await screen.findByText("The first scan is complete")).toBeVisible();
  });

  it("replaces a wrong secret where the scanner keeps it, and restarts either way", async () => {
    const failed = listed({ sign_in: { result: "sign_in_failed", checked_at: "2026-12-31Z" } });
    open(world({ listed: failed, runs: [run("r1")] }), {
      search: `${added}&place=server`,
      method: "client_secret",
    });
    await screen.findByText(/could not sign in/);
    await waitFor(() => expect(commands().join("\n")).toContain("sed -i"));
    const replace = commands().find((text) => text.startsWith("sed -i")) ?? "";
    expect(replace).toContain("ILUNE_CONTOSO_SECRET=");
    expect(replace).not.toContain("cd ~/ilune-scanner");
    const check = commands().find((text) => text.includes("ilune check")) ?? "";
    expect(check).toContain("--source contoso");
    expect(check).not.toContain("cd ~/ilune-scanner");
    expect(commands()).toContain("sudo systemctl restart ilune-scanner");
    expect(
      screen.getAllByText("If it runs in a terminal, stop it there, and then run:"),
    ).not.toHaveLength(0);
  });

  it("shows its own scan of a source that another scanner reads", async () => {
    const nightly = { ...scanner, id: OLD, name: "nightly", sources: [read(SOURCE, "contoso")] };
    const theirs = { ...run("r3"), scanner_id: OLD };
    const state = world({
      listed: listed({ state: "not_detected" }),
      others: [nightly],
      runs: [theirs, run("r1")],
    });
    vi.useFakeTimers({ shouldAdvanceTime: true });
    open(state, { search: added });
    expect(await screen.findByText("Waiting for ci-runner to restart")).toBeVisible();
    state.runs = [{ ...theirs, id: "r4" }, run("r2"), theirs, run("r1")];
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(await screen.findByText("The first scan is complete")).toBeVisible();
  });

  it("remembers its own newest run when it adds the source", async () => {
    const theirs = { ...run("r9"), scanner_id: OLD };
    const { router } = open(world({ runs: [theirs, run("r7")] }));
    await userEvent.click(await add());
    await waitFor(() => expect(router.state.location.search).toBe(`?existing=${SCANNER}&after=r7`));
  });
});

const second = () => world({ listed: { ...scanner, sources: [read(SOURCE, "contoso")] } });

const never = () => new Promise<never>(() => undefined);

describe("the choice of scanner", () => {
  it("is held while a new one is created", async () => {
    open(world(), { overrides: { "POST /scanners": never } });
    await userEvent.click(await screen.findByRole("radio", { name: "A new scanner" }));
    await userEvent.click(screen.getByRole("button", { name: "Create token" }));
    expect(screen.getByRole("radio", { name: "ci-runner" })).toBeDisabled();
    // Its place too, because the new scanner's ID is written to the same address.
    expect(screen.getByRole("radio", { name: "On another server" })).toBeDisabled();
  });

  it("goes back to the first one when the chosen scanner is gone", async () => {
    const state = world({ others: [{ ...scanner, id: OLD, name: "nightly" }] });
    const { client } = open(state);
    await userEvent.click(await screen.findByRole("radio", { name: "nightly" }));
    state.others = [];
    await client.invalidateQueries({ queryKey: ["scanners"] });
    await waitFor(() => expect(screen.queryByRole("radio", { name: "nightly" })).toBeNull());
    expect(screen.getByRole("radio", { name: "ci-runner" })).toBeChecked();
  });
});

describe("adding the source", () => {
  it("records the add although the list reloads before the rest", async () => {
    let reads = 0;
    const source = {
      id: SOURCE,
      name: "contoso",
      integration: "entra",
      environment: "production",
      config: {},
      enabled: true,
    };
    const slow = async () => {
      reads += 1;
      // The save reloads the source too, which may take longer than the list.
      if (reads > 1) await new Promise((done) => setTimeout(done, 100));
      return { status: 200, body: source };
    };
    const state = world({ runs: [run("r7")] });
    const { router } = open(state, { overrides: { [`GET /sources/${SOURCE}`]: slow } });
    await userEvent.click(await add());
    await waitFor(() => expect(router.state.location.search).toContain("after=r7"));
  });
});

/** A save that answers when the test says so. */
function heldSave() {
  let send: (() => void) | undefined;
  const reply = new Promise<{ status: number; body: object }>((done) => {
    send = () => done({ status: 200, body: scanner });
  });
  return { overrides: { [`PUT /scanners/${SCANNER}`]: () => reply }, answer: () => send?.() };
}

describe("while the source is being added", () => {
  it("holds the choice of scanner, and the place", async () => {
    const save = heldSave();
    const { router } = open(world(), { overrides: save.overrides });
    await userEvent.click(await add());
    expect(screen.getByRole("radio", { name: "A new scanner" })).toBeDisabled();
    expect(screen.getByRole("radio", { name: "On another server" })).toBeDisabled();
    save.answer();
    await waitFor(() => expect(router.state.location.search).toContain("existing="));
  });
});

describe("Connect another scanner", () => {
  it("goes straight to a new one with a credential of its own, on another server", async () => {
    open(second(), { search: "?another", method: "client_certificate" });
    expect(await screen.findByRole("link", { name: "contoso" })).toHaveAttribute(
      "href",
      `/sources/${SOURCE}`,
    );
    expect(screen.queryByText(/Set up a new source/)).toBeNull();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Connect another scanner");
    expect(screen.getByText(/Give this scanner its own credential/)).toBeVisible();
    expect(screen.getByRole("heading", { name: "In Microsoft Entra ID" })).toBeVisible();
    expect(
      screen.queryByRole("group", { name: "Which scanner will read this source?" }),
    ).toBeNull();
    expect(screen.getByRole("radio", { name: "On another server" })).toBeChecked();
    expect(screen.getByRole("button", { name: "Create token" })).toBeVisible();
  });
});

describe("Connect a scanner when something is wrong", () => {
  it.each([
    ["source", `GET /sources/${SOURCE}`],
    ["scanners", "GET /scanners"],
  ])("says when the %s cannot be loaded", async (what, request) => {
    open(world(), {
      overrides: { [request]: { status: 404, body: { title: "No", status: 404 } } },
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(`could not load the ${what}`);
  });
});
