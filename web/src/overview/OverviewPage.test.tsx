import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { daysBefore, utcDay } from "@/overview/counts";
import { fakeControlPlane, renderApp } from "@/test/render";

const admin = { kind: "user", name: "Ada Admin", role: "administrator" };
const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };

const ENTRA = "11111111-1111-4111-8111-111111111111";
const AZURE = "22222222-2222-4222-8222-222222222222";
const DAY = 86_400_000;
const today = utcDay(new Date());
const weekAgo = daysBefore(today, 7);
const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();

function source(id: string, name: string, integration: string) {
  return { id, name, integration, config: {}, enabled: true, created_at: ago(30) };
}

const sources = [source(ENTRA, "contoso", "entra"), source(AZURE, "contoso-azure", "azure")];

function daily(id: string, day: string, counts: Record<string, number | boolean> = {}) {
  return {
    source_id: id,
    day,
    identities: 0,
    high: 0,
    medium: 0,
    low: 0,
    privileged: 0,
    agents: 0,
    external: 0,
    backfilled: false,
    ...counts,
  };
}

/** A week ago: 100 identities, 5 high, 20 medium, 4 privileged, 2 agents, 1 external. */
const dailyRows = [
  daily(ENTRA, weekAgo, { identities: 90, high: 5, medium: 15, privileged: 4, agents: 2 }),
  daily(AZURE, weekAgo, { identities: 10, medium: 5, external: 1 }),
  daily(ENTRA, today, { identities: 95, high: 8, medium: 12, privileged: 4, agents: 2 }),
  daily(AZURE, daysBefore(today, 2), { identities: 10, medium: 5, external: 1 }),
];

function healthOf(id: string, name: string, integration: string, area: string) {
  return {
    id,
    name,
    integration,
    latest_run: { id: `run-${name}`, state: "complete", finished_at: ago(1) },
    units_not_complete: [],
    held_units: [],
    expired_credentials: 0,
    expiring_credentials: 0,
    areas: [{ area, read: true, reasons: [] }],
  };
}

const health = {
  database: { reachable: true },
  scheduler: { state: "running" },
  api_tokens: { expiring: 0, expired_in_use: 0 },
  sources: [
    healthOf(ENTRA, "contoso", "entra", "applications"),
    healthOf(AZURE, "contoso-azure", "azure", "vaults"),
  ],
};

const integrations = [
  {
    id: "entra",
    display_name: "Microsoft Entra ID",
    version: "1",
    settings: [],
    units: [{ id: "applications" }],
  },
  {
    id: "azure",
    display_name: "Microsoft Azure",
    version: "1",
    settings: [],
    units: [{ id: "vaults" }],
  },
];

const summary = {
  total: 105,
  unverified: 0,
  by_kind: { "entra.service_principal": 80, "entra.application": 15, "azure.storage_account": 10 },
  by_origin: { internal: 104, third_party: 1 },
};

const breakdown = {
  authentication: {
    stored_only: 40,
    stored_and_federated: 3,
    federated_only: 12,
    platform_managed: 30,
    none_recorded: 20,
    unverified: 0,
  },
  identity_age: {
    under_90_days: 10,
    from_90_days_to_1_year: 20,
    from_1_to_3_years: 30,
    over_3_years: 5,
    unknown: 40,
    unverified: 0,
  },
  credential_age: {
    under_90_days: 2,
    from_90_days_to_1_year: 0,
    over_1_year: 9,
    unknown: 7,
    unverified: 0,
  },
  top_owners: [
    {
      key: "user:ada",
      display_name: "Ada Lovelace",
      contact: "ada@example.test",
      owns: { identities: 12, sole: 4, high: 1, medium: 0, privileged: 0 },
    },
    {
      key: "user:grace",
      display_name: "",
      contact: "",
      owns: { identities: 1, sole: 1, high: 0, medium: 0, privileged: 0 },
    },
  ],
};

const findings = [
  { check: "no_owner", severity: "medium", open: 30 },
  { check: "credential_expired", severity: "high", open: 2 },
  { check: "owner_gone", severity: "high", open: 6 },
];

const facets = {
  total: 105,
  record_type: { identity: 105 },
  source_id: {},
  presence: { present: 105 },
  unverified: 0,
  severity: {},
  check: {},
  owner_state: { has: 60, none: 30, gone: 5, disabled: 1, not_recorded: 9 },
  use: { recent: 40, stale: 7, not_measured: 58 },
};

function identity(name: string, check: string, severity: string) {
  return {
    object_id: `obj-${name}`,
    source_id: ENTRA,
    record_type: "identity",
    key: `key-${name}`,
    kind: "entra.application",
    category: "application",
    display_name: name,
    origin: "internal",
    agent: false,
    presence: "present",
    unverified: false,
    last_seen_at: ago(1),
    owners: [],
    owner_state: "none",
    credentials: { count: 1 },
    grants: { count: 0, privileged: 0 },
    usage: { known: false },
    use: "not_measured",
    issues: { severity, count: 2, new: 0, checks: [check] },
  };
}

function event(id: number, kind: string, type: string, daysAgo: number) {
  return {
    id,
    source_id: ENTRA,
    run_id: "run-1",
    type,
    key: `key-${id}`,
    event: kind,
    changed_fields: [],
    occurred_at: ago(daysAgo),
  };
}

/** Two pages: this week's events, then older events only, where reading stops. */
const eventPages = [
  {
    events: [
      event(9, "appeared", "identity", 1),
      event(8, "appeared", "credential", 1),
      event(7, "absent", "identity", 2),
      event(6, "changed", "identity", 3),
      event(5, "appeared", "identity", 9),
    ],
    next_before_id: 5,
  },
  { events: [event(4, "appeared", "identity", 10)], next_before_id: 4 },
];

function events(request: Request) {
  const page = new URL(request.url).searchParams.has("before_id") ? 1 : 0;
  return { status: 200, body: eventPages[page] };
}

const lateScanner = {
  id: "33333333-3333-4333-8333-333333333333",
  name: "ci-entra-scan",
  late: true,
  last_contact_at: ago(3),
  token_expires_at: ago(-100),
  sources: [{ id: ENTRA, name: "contoso", integration: "entra", state: "configured" }],
  not_allowed: [],
  scan_requests: [],
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

const problem = (status: number) => ({ status, body: { title: "Refused", status } });
const hang = () => new Promise<never>(() => {});

function controlPlane(overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: admin },
    "GET /sources": { status: 200, body: sources },
    "GET /health": { status: 200, body: health },
    "GET /integrations": { status: 200, body: integrations },
    "GET /identities/daily-counts": { status: 200, body: dailyRows },
    "GET /identities/summary": { status: 200, body: summary },
    "GET /findings/summary": { status: 200, body: findings },
    "GET /identities/facets": { status: 200, body: facets },
    "GET /identities": {
      status: 200,
      body: { identities: [identity("billing-sync", "owner_gone", "high")] },
    },
    "GET /events": events,
    "GET /scanners": { status: 200, body: [lateScanner] },
    "GET /identities/breakdown": { status: 200, body: breakdown },
    ...overrides,
  });
}

function stat(label: string): HTMLElement {
  const cell = screen.getByText(label, { selector: ".hl" }).parentElement;
  if (cell === null) throw new Error(`no stat ${label}`);
  return cell;
}

function panel(title: string): HTMLElement {
  return screen.getByRole("region", { name: title });
}

async function ready() {
  await waitFor(() => expect(within(stat("Identities")).getByText("105")).toBeInTheDocument());
}

describe("the overview's headline counts", () => {
  it("says the counts load while they do", async () => {
    renderApp("/", { controlPlane: controlPlane({ "GET /identities/daily-counts": hang }) });
    await screen.findByText("With high findings");
    expect(within(stat("Identities")).getByText("Loading…")).toBeInTheDocument();
  });

  it("shows each count with its rise, fall or no change since 7 days ago", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    expect(within(stat("Identities")).getByText(/Up/).parentElement).toHaveTextContent("Up 5");
    const high = stat("With high findings");
    expect(high).toHaveTextContent("8");
    expect(high).toHaveTextContent("Up 3");
    expect(high.querySelector(".dl")).toHaveClass("bad");
    const medium = stat("With medium findings");
    expect(medium).toHaveTextContent("Down 3");
    expect(medium.querySelector(".dl")).toHaveClass("good");
    expect(stat("With privileged access")).toHaveTextContent("No change");
    expect(stat("From other organizations")).toHaveTextContent("1No change");
  });

  it("links the counts the Identities list can filter by, identities only", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    expect(stat("Identities")).toHaveAttribute("href", "/identities?record_type=identity");
    expect(stat("With high findings")).toHaveAttribute(
      "href",
      "/identities?record_type=identity&severity=high",
    );
    expect(stat("With medium findings")).toHaveAttribute(
      "href",
      "/identities?record_type=identity&severity=medium",
    );
    expect(stat("With privileged access").tagName).toBe("DIV");
    expect(stat("AI agents").tagName).toBe("DIV");
  });

  it("calls a change unknown, with why, when a source has no counts from a week ago", async () => {
    const rows = dailyRows.filter((row) => !(row.source_id === AZURE && row.day === weekAgo));
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": { status: 200, body: rows } }),
    });
    await ready();
    expect(within(stat("Identities")).getByText("Change unknown")).toBeInTheDocument();
    expect(screen.queryByText("No change")).not.toBeInTheDocument();
    expect(
      screen.getByText("Every change is unknown: no counts from 7 days ago for contoso-azure."),
    ).toBeInTheDocument();
  });

  it("calls only the rebuilt counts' changes unknown when a week-old row was rebuilt", async () => {
    const rows = dailyRows.map((row) =>
      row.day === weekAgo && row.source_id === ENTRA ? { ...row, backfilled: true } : row,
    );
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": { status: 200, body: rows } }),
    });
    await ready();
    expect(stat("Identities")).toHaveTextContent("Up 5");
    expect(stat("With privileged access")).toHaveTextContent("Change unknown");
    expect(stat("AI agents")).toHaveTextContent("Change unknown");
    expect(stat("From other organizations")).toHaveTextContent("Change unknown");
    expect(
      screen.getByText(/^Changes unknown for with privileged access, ai agents, from other/),
    ).toBeInTheDocument();
  });

  it("leaves a source with no counts out, and says so", async () => {
    const rows = dailyRows.filter((row) => row.source_id === ENTRA);
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": { status: 200, body: rows } }),
    });
    await waitFor(() => expect(stat("Identities")).toHaveTextContent("95"));
    expect(
      screen.getByText("The counts leave out contoso-azure: no counted scan in the last 90 days."),
    ).toBeInTheDocument();
  });
});

describe("the overview's headline counts when they are unknown", () => {
  it("calls every count unknown, never zero, before any source has counts", async () => {
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": { status: 200, body: [] } }),
    });
    expect(
      await screen.findByText("Every count is unknown: no source has a counted scan yet."),
    ).toBeInTheDocument();
    expect(within(stat("Identities")).getByText("Unknown")).toBeInTheDocument();
    expect(within(stat("With high findings")).queryByText("0")).not.toBeInTheDocument();
  });

  it("calls every count unknown when the daily counts cannot load", async () => {
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": problem(500) }),
    });
    expect(
      await screen.findByText(/^Ilune could not load the daily counts, so every count above/),
    ).toBeInTheDocument();
    expect(within(stat("Identities")).getByText("Unknown")).toBeInTheDocument();
  });

  it("says when the role may not read the daily counts", async () => {
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": problem(403) }),
    });
    expect(
      await screen.findByText(/^Your role cannot see the daily counts, so every count above/),
    ).toBeInTheDocument();
  });

  it("calls the counts unknown when the sources cannot load", async () => {
    renderApp("/", { controlPlane: controlPlane({ "GET /sources": problem(500) }) });
    expect(await screen.findByText(/^Ilune could not load the sources, so/)).toBeInTheDocument();
    expect(within(stat("Identities")).getByText("Unknown")).toBeInTheDocument();
  });
});

describe("the lede", () => {
  it("names the latest finished scan", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    expect(await screen.findByText(/^2 sources · latest scan /)).toBeVisible();
  });

  it("claims no finished scan while one is still running", async () => {
    const running = {
      ...health,
      sources: health.sources.map((entry) => ({
        ...entry,
        latest_run: { id: "r", state: "running" },
      })),
    };
    renderApp("/", {
      controlPlane: controlPlane({ "GET /health": { status: 200, body: running } }),
    });
    expect(await screen.findByText("2 sources · changes compared with 7 days ago")).toBeVisible();
  });

  it("leaves the date out while any source is scanning, as its last finish is hidden", async () => {
    const [first, second] = health.sources;
    const mixed = {
      ...health,
      sources: [first, { ...second, latest_run: { id: "r", state: "running" } }],
    };
    renderApp("/", { controlPlane: controlPlane({ "GET /health": { status: 200, body: mixed } }) });
    expect(await screen.findByText("2 sources · changes compared with 7 days ago")).toBeVisible();
  });

  it("says no scan yet when no source has been scanned", async () => {
    const never = {
      ...health,
      sources: health.sources.map((entry) => ({ ...entry, latest_run: undefined })),
    };
    renderApp("/", { controlPlane: controlPlane({ "GET /health": { status: 200, body: never } }) });
    expect(
      await screen.findByText("2 sources · no scan yet · changes compared with 7 days ago"),
    ).toBeVisible();
  });
});

describe("an install with no sources", () => {
  it("points to Set up a new source for a role that may add one", async () => {
    renderApp("/", { controlPlane: controlPlane({ "GET /sources": { status: 200, body: [] } }) });
    expect(await screen.findByText("No sources yet.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Set up a new source" })).toHaveAttribute(
      "href",
      "/sources/new",
    );
    expect(screen.queryByText("With high findings")).not.toBeInTheDocument();
  });

  it("does not call the install empty when refreshing the sources failed", async () => {
    let calls = 0;
    const view = renderApp("/", {
      controlPlane: controlPlane({
        "GET /sources": () => {
          calls += 1;
          return calls === 1 ? { status: 200, body: [] } : problem(500);
        },
      }),
    });
    await screen.findByText("No sources yet.");
    await view.client.refetchQueries({ queryKey: ["sources"] });
    await waitFor(() => expect(screen.queryByText("No sources yet.")).not.toBeInTheDocument());
    expect(await screen.findByText(/^Ilune could not refresh the sources/)).toBeVisible();
  });

  it("tells a Viewer who can add one", async () => {
    renderApp("/", {
      controlPlane: controlPlane({
        "GET /me": { status: 200, body: viewer },
        "GET /sources": { status: 200, body: [] },
      }),
    });
    expect(await screen.findByText("An Operator or Administrator can add one.")).toBeVisible();
    expect(screen.queryByRole("link", { name: "Set up a new source" })).not.toBeInTheDocument();
  });
});

describe("coverage", () => {
  it("names each source whose latest scan did not read everything", async () => {
    const partial = {
      ...health,
      sources: [
        { ...healthOf(ENTRA, "contoso", "entra", "applications"), latest_run: undefined },
        {
          ...healthOf(AZURE, "contoso-azure", "azure", "vaults"),
          areas: [{ area: "vaults", read: false, reasons: ["permission_missing"] }],
        },
      ],
    };
    renderApp("/", {
      controlPlane: controlPlane({
        "GET /health": { status: 200, body: partial },
        "GET /identities/summary": { status: 200, body: { ...summary, unverified: 4 } },
      }),
    });
    expect(await screen.findByText("These counts may not match every source.")).toBeVisible();
    const note = screen.getByText("These counts may not match every source.").closest("div");
    if (note === null) throw new Error("no coverage note");
    expect(note).toHaveTextContent("contoso: not scanned yet");
    expect(note).toHaveTextContent(/contoso-azure: not read completely: /);
    expect(within(note).getByRole("link", { name: "4 identities come" })).toHaveAttribute(
      "href",
      "/identities?record_type=identity&unverified=true",
    );
  });

  it("says nothing when every scan read everything", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    expect(screen.queryByText("These counts may not match every source.")).not.toBeInTheDocument();
  });

  it("says the unverified count is unknown, not none, when it cannot load", async () => {
    renderApp("/", { controlPlane: controlPlane({ "GET /identities/summary": problem(500) }) });
    expect(
      await screen.findByText(
        "Ilune could not load how many identities come from areas not read completely. " +
          "Try again in a moment.",
      ),
    ).toBeVisible();
  });

  it("says completeness is unknown when the health cannot load", async () => {
    renderApp("/", {
      controlPlane: controlPlane({
        "GET /health": problem(500),
        "GET /identities/summary": { status: 200, body: { ...summary, unverified: 4 } },
      }),
    });
    expect(
      await screen.findByText(/^Ilune could not load which areas the latest scans read/),
    ).toBeVisible();
    expect(await screen.findByRole("link", { name: "4 identities come" })).toBeVisible();
  });
});

describe("the panels", () => {
  it("lists the top findings worst first, each linked to its identities", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    const top = await screen.findByRole("region", { name: "Top findings" });
    await waitFor(() => expect(within(top).getAllByRole("row")).toHaveLength(4));
    const rows = within(top).getAllByRole<HTMLTableRowElement>("row").slice(1);
    expect(rows.map((row) => row.cells[0]?.textContent)).toEqual([
      "Orphaned: owner removed",
      "Credential expired",
      "Orphaned: no owner",
    ]);
    expect(within(top).getByRole("link", { name: "Credential expired" })).toHaveAttribute(
      "href",
      "/identities?check=credential_expired",
    );
  });

  it("shows credential tiles, a check with none open as zero", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    const tiles = panel("Credentials");
    expect(within(tiles).getByRole("link", { name: "2 Expired" })).toHaveAttribute(
      "href",
      "/identities?check=credential_expired",
    );
    expect(within(tiles).getByRole("link", { name: "0 Never expire" })).toBeInTheDocument();
  });

  it("shows owners and use, linked to the list", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    expect(
      within(panel("Ownership")).getByRole("link", { name: "Orphaned: no owner 30" }),
    ).toHaveAttribute("href", "/identities?record_type=identity&owner_state=none");
    expect(within(panel("Ownership")).getByText(/^9 more identities$/)).toBeVisible();
    expect(
      within(panel("Use in the last 90 days")).getByRole("link", { name: "7 Stale: not used" }),
    ).toHaveAttribute("href", "/identities?record_type=identity&use=stale");
  });

  it("asks for the worst identities only, and links each", async () => {
    const plane = controlPlane();
    renderApp("/", { controlPlane: plane });
    const link = await screen.findByRole("link", { name: "billing-sync" });
    expect(link).toHaveAttribute("href", "/identities/obj-billing-sync");
    const asked = plane.requests
      .map((request) => new URL(request.url))
      .find((url) => url.pathname === "/api/v1/identities");
    expect(asked?.searchParams.getAll("severity")).toEqual(["high", "medium"]);
    expect(asked?.searchParams.get("record_type")).toBe("identity");
    expect(asked?.searchParams.get("sort")).toBe("attention");
  });
});

const RING = 2 * Math.PI * 52;

interface Arc {
  state: string | undefined;
  tone: string | undefined;
  start: number;
  length: number;
}

/** Each arc of the ownership donut, in drawing order: where on the ring it starts and ends. */
function arcs(): Arc[] {
  const drawn = panel("Ownership").querySelectorAll<SVGCircleElement>("circle[data-state]");
  return [...drawn].map((arc) => ({
    state: arc.dataset["state"],
    tone: ["good", "warn", "bad"].find((tone) => arc.classList.contains(tone)),
    start: -Number(arc.getAttribute("stroke-dashoffset")),
    length: Number(arc.getAttribute("stroke-dasharray")?.split(" ")[0]),
  }));
}

/** How far each arc runs before the next one starts. The last one runs up to the top. */
function spans(drawn: Arc[]): number[] {
  return drawn.map((arc, index) => (drawn[index + 1]?.start ?? RING) - arc.start);
}

describe("the ownership donut", () => {
  it("draws one arc per owner state, coloured by state and sized by its count", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    await within(panel("Ownership")).findByRole("link", { name: "Has an owner 60" });
    const drawn = arcs();
    expect(drawn.map((arc) => [arc.state, arc.tone])).toEqual([
      ["has", "good"],
      ["none", "warn"],
      ["gone", "bad"],
      ["disabled", "bad"],
    ]);
    const [has = 0, none = 0, gone = 0] = spans(drawn);
    expect(has / none).toBeCloseTo(60 / 30, 2);
    expect(none / gone).toBeCloseTo(30 / 5, 2);
    expect(panel("Ownership").querySelector(".dn")).toHaveTextContent("35");
    expect(within(panel("Ownership")).getByText("35 orphaned.")).toBeInTheDocument();
  });

  it("counts a state the facets leave out as none, with no arc", async () => {
    const some = { ...facets, owner_state: { has: 4, none: 2 } };
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/facets": { status: 200, body: some } }),
    });
    await ready();
    const owned = within(panel("Ownership"));
    expect(await owned.findByRole("link", { name: "Orphaned: owner removed 0" })).toBeVisible();
    const drawn = arcs();
    expect(drawn.map((arc) => arc.state)).toEqual(["has", "none"]);
    const [has = 0, none = 0] = spans(drawn);
    expect(has / none).toBeCloseTo(2, 2);
    expect(panel("Ownership").querySelector(".dn")).toHaveTextContent("2");
    expect(owned.queryByText(/more identit/)).not.toBeInTheDocument();
  });

  it("keeps a state with a few identities among thousands visible and apart", async () => {
    const lopsided = { ...facets, owner_state: { has: 10_000, none: 1, gone: 1, disabled: 1 } };
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/facets": { status: 200, body: lopsided } }),
    });
    await ready();
    await within(panel("Ownership")).findByRole("link", { name: "Owner disabled 1" });
    const drawn = arcs();
    expect(drawn).toHaveLength(4);
    for (const [index, arc] of drawn.entries()) {
      expect(arc.length).toBeGreaterThanOrEqual(1.999);
      expect(arc.start + arc.length).toBeLessThan(drawn[index + 1]?.start ?? RING);
    }
  });

  it("closes the ring when every identity has an owner", async () => {
    const owned = { ...facets, owner_state: { has: 50 } };
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/facets": { status: 200, body: owned } }),
    });
    await ready();
    await within(panel("Ownership")).findByRole("link", { name: "Has an owner 50" });
    const [arc] = arcs();
    expect(arc?.length).toBeCloseTo(RING, 5);
    expect(panel("Ownership").querySelector(".dn")).toHaveTextContent("0");
  });

  it("draws no ring and no zero when the owner counts are unknown", async () => {
    renderApp("/", { controlPlane: controlPlane({ "GET /identities/facets": problem(500) }) });
    await ready();
    const owned = panel("Ownership");
    expect(
      await within(owned).findByText(
        "Ilune could not load who owns the identities. Try again in a moment.",
      ),
    ).toBeVisible();
    expect(owned.querySelector("svg")).toBeNull();
    expect(owned).not.toHaveTextContent(/\d/);
  });
});

describe("the changes panel", () => {
  it("counts the identity changes of the last 7 days and stops at older ones", async () => {
    const plane = controlPlane();
    renderApp("/", { controlPlane: plane });
    const changes = await screen.findByRole("region", { name: "Changes in the last 7 days" });
    await waitFor(() =>
      expect(within(changes).getByText("Appeared").parentElement).toHaveTextContent("1 Appeared"),
    );
    expect(within(changes).getByText("Became absent").parentElement).toHaveTextContent(
      "1 Became absent",
    );
    expect(within(changes).getByText("Changed").parentElement).toHaveTextContent("1 Changed");
    expect(within(changes).getByText("Reappeared").parentElement).toHaveTextContent("0 Reappeared");
    const pages = plane.requests.filter((request) => request.url.includes("/events"));
    expect(pages).toHaveLength(2);
  });

  it("counts a whole page, as events written together can be out of time order", async () => {
    const page = {
      events: [
        event(9, "appeared", "identity", 1),
        event(8, "appeared", "identity", 8),
        event(7, "appeared", "identity", 2),
      ],
    };
    renderApp("/", { controlPlane: controlPlane({ "GET /events": { status: 200, body: page } }) });
    const changes = await screen.findByRole("region", { name: "Changes in the last 7 days" });
    await waitFor(() =>
      expect(within(changes).getByText("Appeared").parentElement).toHaveTextContent("2 Appeared"),
    );
  });

  it("marks the change counts as a floor when the week has more events than it reads", async () => {
    let next = 1000;
    const plane = controlPlane({
      "GET /events": () => {
        next -= 1;
        return {
          status: 200,
          body: { events: [event(next, "appeared", "identity", 1)], next_before_id: next },
        };
      },
    });
    renderApp("/", { controlPlane: plane });
    const changes = await screen.findByRole("region", { name: "Changes in the last 7 days" });
    await waitFor(() =>
      expect(within(changes).getByText("Appeared").parentElement).toHaveTextContent(
        "At least4+ Appeared",
      ),
    );
    expect(within(changes).getByText(/Too many changes to count here/)).toBeVisible();
  });
});

describe("the health and source panels", () => {
  it("shows each source's latest scan and a late scanner", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    expect(within(panel("Source health")).getAllByText("Complete")).toHaveLength(2);
    expect(within(panel("Scanner health")).getByText("0 of 1 not late")).toBeVisible();
  });

  it("tells who can act about a late scanner", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    expect(await screen.findByText("ci-entra-scan is late.")).toBeVisible();
  });

  it("does not alert a Viewer, who cannot act on a late scanner", async () => {
    renderApp("/", { controlPlane: controlPlane({ "GET /me": { status: 200, body: viewer } }) });
    await ready();
    await within(panel("Scanner health")).findByText("0 of 1 not late");
    expect(screen.queryByText("ci-entra-scan is late.")).not.toBeInTheDocument();
  });

  it("links each source's counts to its identities", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    const row = within(panel("By source")).getByRole("link", { name: /^contoso: 95 identities/ });
    expect(row).toHaveAttribute("href", `/identities?record_type=identity&source_id=${ENTRA}`);
  });

  it("says there is no trend yet after one day of counts", async () => {
    const rows = [daily(ENTRA, today, { identities: 95 })];
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": { status: 200, body: rows } }),
    });
    expect(
      await within(await screen.findByRole("region", { name: "Identities over time" })).findByText(
        /^Only one day of counts so far, so there is no trend yet\. .*: Identities 95$/,
      ),
    ).toBeVisible();
  });

  it("leaves a source with no counts out of the trend, not as zero, and names it", async () => {
    const rows = dailyRows.filter((row) => row.source_id === ENTRA);
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": { status: 200, body: rows } }),
    });
    await waitFor(() => expect(stat("Identities")).toHaveTextContent("95"));
    const trend = panel("Identities over time");
    await userEvent.click(within(trend).getByRole("button", { name: "By source" }));
    expect(within(trend).getByText("contoso")).toBeVisible();
    expect(within(trend).getByText(/^Identities per day from /)).not.toHaveTextContent(
      "contoso-azure",
    );
    const note = await within(trend).findByText(/^No counts from the last 90 days, so left out/);
    expect(within(note).getByRole("link", { name: "contoso-azure" })).toHaveAttribute(
      "href",
      `/sources/${AZURE}`,
    );
  });

  it("starts the by-source trend once every source has counts, never drawing zero", async () => {
    const rows = dailyRows.filter((row) => !(row.source_id === AZURE && row.day === weekAgo));
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/daily-counts": { status: 200, body: rows } }),
    });
    await waitFor(() => expect(stat("Identities")).toHaveTextContent("105"));
    const trend = panel("Identities over time");
    await userEvent.click(within(trend).getByRole("button", { name: "By source" }));
    const azureStart = new Intl.DateTimeFormat("en-GB", {
      day: "numeric",
      month: "short",
      year: "numeric",
      timeZone: "UTC",
    }).format(new Date(`${daysBefore(today, 2)}T00:00:00Z`));
    expect(
      within(trend).getByText(new RegExp(`^Identities per day from ${azureStart}: `)),
    ).toBeInTheDocument();
  });

  it("switches the trend between total, severity and source", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    const trend = panel("Identities over time");
    await userEvent.click(within(trend).getByRole("button", { name: "By severity" }));
    expect(within(trend).getByText("Nothing flagged")).toBeVisible();
    // The chart is visual, so words give each series to a screen reader.
    expect(
      within(trend).getByText(/^Identities per day from .*; High 5 then, 8 today\.$/),
    ).toBeInTheDocument();
    await userEvent.click(within(trend).getByRole("button", { name: "By source" }));
    expect(within(trend).getByText("contoso-azure")).toBeVisible();
    expect(within(trend).getByRole("button", { name: "By source" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
  });
});

describe("a source whose scan could not sign in", () => {
  it("says sign-in is failing for a source whose scan could not sign in, not for a crash", async () => {
    const failedRun = { id: "run-failed", state: "failed", finished_at: ago(1) };
    const failing = {
      ...health,
      sources: [
        {
          ...healthOf(ENTRA, "contoso", "entra", "applications"),
          latest_run: failedRun,
          units_not_complete: [
            { unit: "applications/tenant", status: "failed", reason: "sign_in_failed" },
          ],
        },
        {
          ...healthOf(AZURE, "contoso-azure", "azure", "vaults"),
          latest_run: failedRun,
          units_not_complete: [{ unit: "vaults/sub", status: "failed", reason: "connector_error" }],
        },
      ],
    };
    renderApp("/", {
      controlPlane: controlPlane({ "GET /health": { status: 200, body: failing } }),
    });
    await ready();
    const rows = await within(panel("Source health")).findAllByText(/^(Sign-in failing|Failed)$/);
    expect(rows.map((row) => row.textContent)).toEqual(["Sign-in failing", "Failed"]);
  });
});

describe("the trend and a source never scanned", () => {
  const rows = dailyRows.filter((row) => row.source_id === ENTRA);
  const unscanned = {
    ...health,
    sources: [
      healthOf(ENTRA, "contoso", "entra", "applications"),
      { ...healthOf(AZURE, "contoso-azure", "azure", "vaults"), latest_run: undefined },
    ],
  };
  const leftOut = /^No counts from the last 90 days, so left out/;

  it("leaves it to the coverage note, which names it as not scanned yet", async () => {
    renderApp("/", {
      controlPlane: controlPlane({
        "GET /identities/daily-counts": { status: 200, body: rows },
        "GET /health": { status: 200, body: unscanned },
      }),
    });
    const coverage = await screen.findByText("These counts may not match every source.");
    expect(coverage.closest("div")).toHaveTextContent("contoso-azure: not scanned yet");
    expect(within(panel("Identities over time")).queryByText(leftOut)).toBeNull();
  });

  it("names it under the trend when the coverage note cannot", async () => {
    renderApp("/", {
      controlPlane: controlPlane({
        "GET /identities/daily-counts": { status: 200, body: rows },
        "GET /health": { status: 200, body: unscanned },
        "GET /integrations": problem(500),
      }),
    });
    const trend = await screen.findByRole("region", { name: "Identities over time" });
    const note = await within(trend).findByText(leftOut);
    expect(within(note).getByRole("link", { name: "contoso-azure" })).toBeInTheDocument();
    expect(screen.queryByText(/contoso-azure: not scanned yet/)).toBeNull();
  });
});

describe("a request failing on its own", () => {
  const cases: [string, string, string][] = [
    ["GET /findings/summary", "Top findings", "the findings"],
    ["GET /identities/facets", "Ownership", "who owns the identities"],
    ["GET /identities", "Identities needing attention", "the identities needing attention"],
    ["GET /events", "Changes in the last 7 days", "the changes"],
    ["GET /scanners", "Scanner health", "the scanners"],
    ["GET /identities/summary", "By type", "the identities by type"],
    ["GET /health", "Source health", "each source's latest scan"],
    ["GET /identities/breakdown", "Stored secrets", "how the identities sign in"],
    ["GET /identities/breakdown", "Age", "how old the credentials and identities are"],
    ["GET /identities/breakdown", "Top owners", "who owns the most identities"],
  ];

  it.each(cases)("%s fails: only its panel says so", async (route, title, what) => {
    renderApp("/", { controlPlane: controlPlane({ [route]: problem(500) }) });
    await ready();
    const failed = panel(title);
    expect(
      await within(failed).findByText(`Ilune could not load ${what}. Try again in a moment.`),
    ).toBeVisible();
    expect(within(stat("With high findings")).getByText("8")).toBeVisible();
  });

  it.each(cases)(
    "%s refused: its panel says the role cannot see it",
    async (route, title, what) => {
      renderApp("/", { controlPlane: controlPlane({ [route]: problem(403) }) });
      await ready();
      expect(await within(panel(title)).findByText(`Your role cannot see ${what}.`)).toBeVisible();
    },
  );
});

function zero(counts: Record<string, number>) {
  return Object.fromEntries(Object.keys(counts).map((name) => [name, 0]));
}

describe("how identities sign in, their age and their owners", () => {
  it("counts identities by how they sign in, with those that record none apart", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    const secrets = panel("Stored secrets");
    expect(
      await within(secrets).findByText("Stored secret only", { selector: ".tl" }),
    ).toBeVisible();
    for (const [label, count] of [
      ["Stored secret only", "40"],
      ["Secret and federated", "3"],
      ["Federated only", "12"],
      ["Managed by the platform", "30"],
    ]) {
      const tile = within(secrets).getByText(label as string).parentElement;
      expect(tile).toHaveTextContent(`${count} ${label}`);
    }
    expect(secrets).toHaveTextContent("20 more identities have no credential recorded");
    expect(within(secrets).queryByText(/did not read completely/)).not.toBeInTheDocument();
  });

  it("marks a stored secret alone as a warning, federated and platform sign-in as good", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    const secrets = panel("Stored secrets");
    const count = async (label: string) =>
      (await within(secrets).findByText(label, { selector: ".tl" })).parentElement?.querySelector(
        ".tn",
      );
    /** The tones on a tile's count. hi and me mark findings, and ok marks a good state. */
    const tonesOf = async (label: string) => {
      const element = await count(label);
      return ["hi", "me", "ok"].filter((tone) => element?.classList.contains(tone));
    };
    expect(await tonesOf("Stored secret only")).toEqual(["me"]);
    expect(await tonesOf("Secret and federated")).toEqual([]);
    expect(await tonesOf("Federated only")).toEqual(["ok"]);
    expect(await tonesOf("Managed by the platform")).toEqual(["ok"]);
  });

  it("says how many counted records the latest scan did not read completely", async () => {
    const partial = {
      ...breakdown,
      authentication: { ...breakdown.authentication, unverified: 6 },
      credential_age: { ...breakdown.credential_age, unverified: 1 },
    };
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/breakdown": { status: 200, body: partial } }),
    });
    await ready();
    const secrets = panel("Stored secrets");
    const link = await within(secrets).findByRole("link", { name: "6 identities" });
    expect(link).toHaveAttribute("href", "/identities?record_type=identity&unverified=true");
    expect(panel("Age")).toHaveTextContent(
      "Of these, 1 credential comes from an area the latest scan did not read completely",
    );
  });
});

describe("the age panel and the top owners", () => {
  it("keeps unknown creation dates in their own bar and switches to identity age", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    const age = panel("Age");
    const credentials = await within(age).findByRole("list", { name: "Credentials by age" });
    // Each bar reads as its label, then its count.
    const bars = within(credentials).getAllByRole("listitem");
    const read = [
      ["Unknown", "7"],
      ["Under 90 days", "2"],
      ["90 days to 1 year", "0"],
      ["Over 1 year", "9"],
    ];
    expect(bars).toHaveLength(read.length);
    read.forEach(([label, count], index) => {
      const bar = bars[index] as HTMLElement;
      expect(bar).toHaveTextContent(new RegExp(`^${label}: `));
      expect(within(bar).getByText(count as string)).toBeInTheDocument();
    });
    await userEvent.click(within(age).getByRole("button", { name: "Identity age" }));
    const identities = within(age).getByRole("list", { name: "Identities by age" });
    expect(within(identities).getAllByRole("listitem")).toHaveLength(5);
    expect(identities).toHaveTextContent("Unknown: 40");
    expect(identities).toHaveTextContent("Over 3 years: 5");
  });

  it("says when there is nothing to age yet", async () => {
    const empty = {
      ...breakdown,
      credential_age: zero(breakdown.credential_age),
      identity_age: zero(breakdown.identity_age),
      top_owners: [],
    };
    renderApp("/", {
      controlPlane: controlPlane({ "GET /identities/breakdown": { status: 200, body: empty } }),
    });
    await ready();
    const age = panel("Age");
    expect(await within(age).findByText("No credentials yet.")).toBeVisible();
    await userEvent.click(within(age).getByRole("button", { name: "Identity age" }));
    expect(within(age).getByText("No identities yet.")).toBeVisible();
    expect(
      within(panel("Top owners")).getByText("No source names a person as an owner yet."),
    ).toBeVisible();
  });

  it("ranks the top owners, each linking to the person", async () => {
    renderApp("/", { controlPlane: controlPlane() });
    await ready();
    const owners = panel("Top owners");
    const ada = await within(owners).findByRole("link", { name: "Ada Lovelace" });
    expect(ada).toHaveAttribute("href", "/identities/people/user%3Aada");
    expect(ada.parentElement).toHaveTextContent("12 identities");
    // A person the source names without a display name is shown by key.
    const grace = within(owners).getByRole("link", { name: "user:grace" });
    expect(grace.parentElement).toHaveTextContent("1 identity");
    expect(within(owners).getByRole("link", { name: "People" })).toHaveAttribute(
      "href",
      "/identities/people",
    );
  });

  it("says the panels load while the counts do", async () => {
    renderApp("/", { controlPlane: controlPlane({ "GET /identities/breakdown": hang }) });
    await ready();
    for (const title of ["Stored secrets", "Age", "Top owners"]) {
      expect(within(panel(title)).getByText("Loading…")).toBeVisible();
    }
  });
});

describe("the overview while a scan is requested", () => {
  const PANELS = [
    "/identities/daily-counts",
    "/identities/summary",
    "/identities/breakdown",
    "/findings/summary",
    "/identities/facets",
    "/identities",
    "/events",
    "/sources",
    "/health",
  ];

  it("reloads every panel when the scan finishes, and not before", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let state = "pending";
    const plane = controlPlane({
      "GET /scanners": () => ({
        status: 200,
        body: [
          {
            ...lateScanner,
            scan_requests: [{ id: "request-1", source_id: ENTRA, state, requested_at: ago(0) }],
          },
        ],
      }),
    });
    const sent = (path: string) =>
      plane.requests.filter((request) => new URL(request.url).pathname === `/api/v1${path}`).length;
    const counts = () => PANELS.map(sent);
    renderApp("/", { controlPlane: plane });
    await ready();
    await act(() => vi.advanceTimersByTimeAsync(1000));
    const loaded = counts();

    await act(() => vi.advanceTimersByTimeAsync(30_000));
    expect(sent("/scanners")).toBeGreaterThan(1);
    expect(counts()).toEqual(loaded);

    state = "uploaded";
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    const unchanged = () => PANELS.filter((path, index) => sent(path) <= (loaded[index] ?? 0));
    await waitFor(() => expect(unchanged()).toEqual([]));

    const after = [...counts(), sent("/scanners")];
    await act(() => vi.advanceTimersByTimeAsync(60_000));
    expect([...counts(), sent("/scanners")]).toEqual(after);
    expect([sent("/me"), sent("/integrations")]).toEqual([1, 1]);
    vi.useRealTimers();
  });
});

const OWNER_LINE =
  "did not read whether owners' accounts are enabled. To see this, grant User.Read.All.";
const FLAGGED = "“Nothing flagged” includes identities on which some checks did not run.";

describe("a source whose owners' account states were not read", () => {
  const unread = {
    ...health,
    sources: health.sources.map((each) =>
      each.id === ENTRA ? { ...each, owner_states_unread: true } : each,
    ),
  };

  it.each([
    ["Unknown", {}],
    ["At least 2", { disabled: 2 }],
  ])("shows the disabled owners as %s, and says why", async (shown, owner_state) => {
    renderApp("/", {
      controlPlane: controlPlane({
        "GET /health": { status: 200, body: unread },
        "GET /identities/facets": {
          status: 200,
          body: { ...facets, owner_state: { ...owner_state, has: 3 } },
        },
      }),
    });
    const key = await screen.findByRole("link", { name: /^Owner disabled/ });
    await waitFor(() => expect(key).toHaveTextContent(`Owner disabled ${shown}`));
    const note = screen.getByText(/These counts may not match/).closest(".coverage-gaps");
    expect(note).toHaveTextContent(`contoso: ${OWNER_LINE}`);
    expect(note).toHaveTextContent(FLAGGED);
  });
});
