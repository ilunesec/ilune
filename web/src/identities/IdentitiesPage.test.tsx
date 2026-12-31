import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const operator = { kind: "user", name: "Priya Nair", role: "operator" };
const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };
const TENANT = "11111111-1111-4111-8111-111111111111";
const SUBS = "22222222-2222-4222-8222-222222222222";

const summary = {
  source_id: TENANT,
  presence: "present",
  unverified: false,
  last_seen_at: "2026-11-03T08:00:00Z",
  owners: [],
  owner_state: "none",
  credentials: { count: 0 },
  grants: { count: 0, privileged: 0 },
  usage: { known: false },
  use: "not_measured",
  issues: { severity: "none", count: 0, new: 0, checks: [] },
  record_type: "identity",
  category: "workload",
  origin: "internal",
  agent: false,
};

const billing = {
  ...summary,
  object_id: "aaaaaaaa-0000-4000-8000-000000000001",
  key: "entra-app:billing",
  kind: "entra.application",
  display_name: "billing-api",
  owners: [
    { key: "entra-user:alice", display_name: "Alice Moreau", ref_kind: "human" },
    { key: "entra-group:ops", display_name: "Ops team", ref_kind: "group" },
  ],
  owner_state: "has",
  credentials: { count: 2, nearest_expiry: "2020-01-01T00:00:00Z" },
  issues: { severity: "high", count: 2, new: 0, checks: ["credential_expired", "stale"] },
};

const secret = {
  ...summary,
  source_id: SUBS,
  object_id: "aaaaaaaa-0000-4000-8000-000000000002",
  key: "azure-kv-secret:kv.vault.azure.net/db-password",
  kind: "azure.key_vault_secret",
  display_name: "db-password",
  record_type: "secret_entry",
  category: "secret_entry",
  origin: "unknown",
  owner_state: "not_recorded",
  entry: {
    store: { key: "azure-resource:/subscriptions/s/vaults/kv" },
    expiry: "none",
    state: "active",
    class: "secret",
  },
  issues: { severity: "medium", count: 1, new: 0, checks: ["secret_no_expiry"] },
};

const facets = {
  total: 2,
  record_type: { identity: 1, secret_entry: 1 },
  source_id: { [TENANT]: 1, [SUBS]: 1 },
  presence: { present: 2 },
  unverified: 0,
  severity: { high: 1, medium: 1 },
  check: { credential_expired: 1, stale: 1, secret_no_expiry: 1 },
  owner_state: { has: 1, not_recorded: 1 },
  use: { not_measured: 2 },
};

const SOURCES = [
  {
    id: TENANT,
    name: "contoso tenant",
    integration: "entra",
    config: {},
    enabled: true,
    created_at: "2026-10-01T00:00:00Z",
  },
  {
    id: SUBS,
    name: "contoso subscriptions",
    integration: "azure",
    config: {},
    enabled: true,
    created_at: "2026-10-01T00:00:00Z",
  },
];

const CONNECTORS = [
  {
    id: "entra",
    display_name: "Microsoft Entra ID",
    version: "1",
    settings: [],
    units: [
      {
        id: "applications",
        instance: "tenant",
        required: true,
        permissions: [],
        produces: [],
      },
    ],
  },
  {
    id: "azure",
    display_name: "Microsoft Azure",
    version: "1",
    settings: [],
    units: [
      {
        id: "vaults",
        instance: "subscription",
        required: true,
        permissions: [],
        produces: [],
      },
      {
        id: "roles",
        instance: "subscription",
        required: false,
        permissions: [],
        produces: [],
      },
    ],
  },
];

const HEALTH = {
  database: {},
  scheduler: {},
  api_tokens: {},
  sources: [
    {
      id: TENANT,
      name: "contoso tenant",
      integration: "entra",
      latest_run: { id: "r1", state: "complete", finished_at: "2026-11-03T08:00:00Z" },
      units_not_complete: [],
      held_units: [],
      expired_credentials: 0,
      expiring_credentials: 0,
      areas: [
        {
          area: "applications",
          read: true,
          read_at: "2026-11-03T08:00:00Z",
          run_id: "r1",
          reasons: [],
        },
      ],
    },
    {
      id: SUBS,
      name: "contoso subscriptions",
      integration: "azure",
      latest_run: { id: "r2", state: "partial", finished_at: "2026-11-03T08:00:00Z" },
      units_not_complete: [
        {
          unit: "roles/s1",
          status: "failed",
          reconciliation: "unit_not_complete",
          absent: 0,
        },
      ],
      held_units: [],
      expired_credentials: 0,
      expiring_credentials: 0,
      areas: [
        {
          area: "vaults",
          read: true,
          read_at: "2026-11-03T08:00:00Z",
          run_id: "r2",
          reasons: [],
        },
        { area: "roles", read: false, reasons: [] },
      ],
    },
  ],
};

function controlPlane(
  options: {
    me?: object;
    identities?: (url: URL) => object;
    sources?: object[];
    health?: object;
    integrations?: { status: number; body: object };
    routes?: Parameters<typeof fakeControlPlane>[0];
  } = {},
) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: options.me ?? operator },
    "GET /sources": { status: 200, body: options.sources ?? SOURCES },
    "GET /integrations": options.integrations ?? { status: 200, body: CONNECTORS },
    "GET /health": { status: 200, body: options.health ?? HEALTH },
    "GET /identities/facets": { status: 200, body: facets },
    "GET /identities": (request) => ({
      status: 200,
      body: options.identities?.(new URL(request.url)) ?? {
        identities: [billing, secret],
        total: 2,
      },
    }),
    ...options.routes,
  });
}

const identityRequests = (cp: ReturnType<typeof fakeControlPlane>) =>
  cp.requests.map((r) => new URL(r.url)).filter((u) => u.pathname.endsWith("/identities"));

/** A stored entry like the secret above, with no end date and no finding. */
const entryOf = (id: string, name: string, kind: string, entryClass: string) => ({
  ...secret,
  object_id: `aaaaaaaa-0000-4000-8000-0000000000${id}`,
  key: `${kind}:kv.vault.azure.net/${name}`,
  kind,
  display_name: name,
  entry: { ...secret.entry, class: entryClass },
  issues: summary.issues,
});

async function neverExpires(name: string) {
  const row = (await screen.findByRole("link", { name })).closest("tr") as HTMLElement;
  return within(row).getByText("Never expires");
}

describe("the identities list", () => {
  it("warns of a secret with no end date, but not of a key or certificate", async () => {
    const entries = [
      secret,
      entryOf("31", "signing-key", "azure.key_vault_key", "key"),
      entryOf("32", "tls-cert", "azure.key_vault_certificate", "certificate"),
    ];
    renderApp("/identities", {
      controlPlane: controlPlane({ identities: () => ({ identities: entries, total: 3 }) }),
    });
    expect(await neverExpires("db-password")).toHaveClass("owner-warn");
    expect(await neverExpires("signing-key")).not.toHaveClass("owner-warn");
    expect(await neverExpires("tls-cert")).not.toHaveClass("owner-warn");
  });

  it("shows an expiry that is unknown as unknown", async () => {
    const entry = { ...secret, entry: { ...secret.entry, expiry: "unknown" } };
    renderApp("/identities", {
      controlPlane: controlPlane({ identities: () => ({ identities: [entry], total: 1 }) }),
    });
    const row = (await screen.findByRole("link", { name: "db-password" })).closest("tr");
    expect(within(row as HTMLElement).getByText("Unknown")).toBeVisible();
  });

  it("lists identities and stored secrets with what needs attention", async () => {
    renderApp("/identities", { controlPlane: controlPlane() });
    const row = (await screen.findByRole("link", { name: "billing-api" })).closest("tr");
    expect(row).not.toBeNull();
    const cells = within(row as HTMLElement);
    expect(cells.getByText("App registration")).toBeVisible();
    expect(cells.getByRole("link", { name: "Alice Moreau" })).toBeVisible();
    // A group has no person page, so it is named with its kind and without a link.
    expect(cells.getByText("Ops team", { exact: false })).toHaveTextContent("Ops team (group)");
    expect(cells.queryByRole("link", { name: /Ops team/ })).toBeNull();
    expect(cells.getByText("2 credentials")).toBeVisible();
    expect(cells.getByText(/expired 1 Jan 2020/)).toBeVisible();
    expect(cells.getByText("Last use unknown")).toBeVisible();
    expect(cells.getByText("Credential expired")).toBeVisible();
    expect(cells.getByText("and 1 more")).toBeVisible();

    const entry = within(
      screen.getByRole("link", { name: "db-password" }).closest("tr") as HTMLElement,
    );
    expect(entry.getByText("Key Vault secret")).toBeVisible();
    expect(entry.getByText("Not recorded")).toBeVisible();
    expect(entry.getByText("Never expires")).toBeVisible();
    expect(entry.getByText("Long-lived secret: never expires")).toBeVisible();
    // Two sources use different integrations, so neither row needs the source's name.
    expect(screen.getByRole("status")).toHaveTextContent("Showing all 2 present records");
  });

  it("shows each source's coverage, with the areas its last scan did not read", async () => {
    renderApp("/identities", { controlPlane: controlPlane() });
    const strip = await screen.findByRole("region", { name: "Sources" });
    const tile = await within(strip).findByRole("button", { name: /contoso subscriptions/ });
    await waitFor(() => expect(tile).toHaveTextContent("1 of 2 areas not read"));
    expect(within(strip).getByRole("button", { name: /contoso tenant/ })).toHaveTextContent(
      "Read completely",
    );
  });
});

describe("the identities list's rows and types", () => {
  it("opens an identity from anywhere in its row", async () => {
    const detail = { object_id: billing.object_id, key: billing.key, summaries: [billing] };
    renderApp("/identities", {
      controlPlane: controlPlane({
        routes: {
          [`GET /identities/${billing.object_id}`]: {
            status: 200,
            body: { ...detail, credentials: [], findings: [] },
          },
        },
      }),
    });
    const row = (await screen.findByRole("link", { name: "billing-api" })).closest("tr");
    await userEvent.click(within(row as HTMLElement).getByText("App registration"));
    expect(await screen.findByRole("heading", { name: "billing-api", level: 1 })).toBeVisible();
  });

  it("leaves a modified click in a row to the name's link, which can open a new tab", async () => {
    renderApp("/identities", { controlPlane: controlPlane() });
    const row = (await screen.findByRole("link", { name: "billing-api" })).closest("tr");
    const user = userEvent.setup();
    await user.keyboard("{Control>}");
    await user.click(within(row as HTMLElement).getByText("App registration"));
    await user.keyboard("{/Control}");
    expect(screen.getByRole("link", { name: "billing-api" })).toBeVisible();
    expect(screen.queryByRole("heading", { name: "billing-api", level: 1 })).toBeNull();
  });

  it("filters by one type through the API's kind filter, and says so", async () => {
    const cp = controlPlane({
      routes: {
        "GET /identities/summary": {
          status: 200,
          body: {
            total: 3,
            unverified: 0,
            by_kind: { "entra.service_principal": 3 },
            by_origin: {},
          },
        },
      },
    });
    renderApp("/identities", { controlPlane: cp });
    const type = await screen.findByRole("combobox", { name: "Type" });
    expect(await within(type).findByRole("option", { name: "Service principal" })).toBeVisible();
    await userEvent.selectOptions(type, "Key Vault secret");
    await waitFor(() =>
      expect(identityRequests(cp).at(-1)?.searchParams.get("kind")).toBe("azure.key_vault_secret"),
    );
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("Showing 2 records: Key Vault secret."),
    );
  });
});

describe("the identities list's last use", () => {
  it.each([
    ["no record", { known: false }, "Last use unknown"],
    ["a record with no use", { known: true }, "No use in the source's window"],
    ["a use too old to count", { known: true, last_used_at: "2020-01-01T00:00:00Z" }, /days ago/],
  ])("shows %s as the identity's page does", async (_, usage, text) => {
    renderApp("/identities", {
      controlPlane: controlPlane({
        identities: () => ({ identities: [{ ...billing, usage }], total: 1 }),
      }),
    });
    const row = (await screen.findByRole("link", { name: "billing-api" })).closest("tr");
    expect(within(row as HTMLElement).getByText(text)).toBeVisible();
  });
});

describe("the identities list's warning on a use", () => {
  it.each([
    ["warns about", "stale", true],
    ["does not warn about", "not_measured", false],
  ])("%s no recorded use of a %s identity", async (_, use, warns) => {
    renderApp("/identities", {
      controlPlane: controlPlane({
        identities: () => ({
          identities: [{ ...billing, use, usage: { known: true } }],
          total: 1,
        }),
      }),
    });
    const cell = await screen.findByText("No use in the source's window");
    expect(cell.classList.contains("owner-warn")).toBe(warns);
  });
});

describe("the identities list's type from the address", () => {
  it("shows a kind it has no name for as it is, even one an object holds", async () => {
    renderApp("/identities?kind=constructor", { controlPlane: controlPlane() });
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("Showing 2 records: constructor."),
    );
    expect(screen.getByRole("combobox", { name: "Type" })).toHaveValue("constructor");
  });
});

describe("the identities list's source tiles", () => {
  it("says coverage is unknown without the integration list", async () => {
    renderApp("/identities", {
      controlPlane: controlPlane({
        integrations: { status: 500, body: { title: "Internal error", status: 500 } },
      }),
    });
    const strip = await screen.findByRole("region", { name: "Sources" });
    const tile = await within(strip).findByRole("button", { name: /contoso tenant/ });
    await waitFor(() => expect(tile).toHaveTextContent("Coverage unknown"));
  });

  it("filters through the legend and restates the filters in words", async () => {
    const cp = controlPlane();
    renderApp("/identities", { controlPlane: cp });
    const legend = await screen.findByRole("complementary", { name: "Legend and filters" });
    const high = await within(legend).findByRole("button", { name: /^High\s*1$/ });
    await userEvent.click(high);
    expect(high).toHaveAttribute("aria-pressed", "true");
    await waitFor(() =>
      expect(identityRequests(cp).at(-1)?.searchParams.getAll("severity")).toEqual(["high"]),
    );
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("Showing 2 records: high."),
    );
    await userEvent.click(within(legend).getByRole("button", { name: "Clear filters" }));
    await waitFor(() =>
      expect(identityRequests(cp).at(-1)?.searchParams.has("severity")).toBe(false),
    );
  });

  it("sorts by a column, then the other way", async () => {
    const cp = controlPlane();
    renderApp("/identities", { controlPlane: cp });
    const name = await screen.findByRole("button", { name: "Name" });
    await userEvent.click(name);
    await waitFor(() => expect(identityRequests(cp).at(-1)?.searchParams.get("sort")).toBe("name"));
    expect(identityRequests(cp).at(-1)?.searchParams.get("order")).toBe("asc");
    await userEvent.click(screen.getByRole("button", { name: "Name" }));
    await waitFor(() =>
      expect(identityRequests(cp).at(-1)?.searchParams.get("order")).toBe("desc"),
    );
  });

  it("pages forward with the cursor and back again", async () => {
    const cp = controlPlane({
      identities: (url) =>
        url.searchParams.get("after") === "page-2"
          ? { identities: [secret], total: 51 }
          : { identities: [billing], total: 51, next_after: "page-2" },
    });
    renderApp("/identities", { controlPlane: cp });
    await screen.findByRole("link", { name: "billing-api" });
    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("link", { name: "db-password" })).toBeVisible();
    expect(screen.getByText("51–51 of 51")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByRole("link", { name: "billing-api" })).toBeVisible();
  });

  it("says when nothing matches the filters", async () => {
    renderApp("/identities?severity=low", {
      controlPlane: controlPlane({ identities: () => ({ identities: [], total: 0 }) }),
    });
    expect(await screen.findByText("No records match these filters.")).toBeVisible();
  });

  it("offers Set up a new source only to roles that may create one", async () => {
    renderApp("/identities", { controlPlane: controlPlane({ me: viewer }) });
    await screen.findByRole("link", { name: "billing-api" });
    expect(screen.queryByRole("link", { name: "Set up a new source" })).toBeNull();
  });

  it("links an Operator to Set up a new source", async () => {
    renderApp("/identities", { controlPlane: controlPlane({ me: operator }) });
    expect(await screen.findByRole("link", { name: "Set up a new source" })).toHaveAttribute(
      "href",
      "/sources/new",
    );
  });
});

describe("the identities list as it changes", () => {
  it("filters by a source from its tile", async () => {
    const cp = controlPlane();
    renderApp("/identities", { controlPlane: cp });
    const strip = await screen.findByRole("region", { name: "Sources" });
    const tile = await within(strip).findByRole("button", { name: /contoso tenant/ });
    await userEvent.click(tile);
    expect(tile).toHaveAttribute("aria-pressed", "true");
    await waitFor(() =>
      expect(identityRequests(cp).at(-1)?.searchParams.getAll("source_id")).toEqual([TENANT]),
    );
  });

  it("shows six sources, then all of them on request", async () => {
    const many = Array.from({ length: 8 }, (_, n) => ({
      ...SOURCES[0],
      id: `00000000-0000-4000-8000-00000000000${n}`,
      name: `tenant ${n}`,
    }));
    renderApp("/identities", { controlPlane: controlPlane({ sources: many }) });
    const strip = await screen.findByRole("region", { name: "Sources" });
    await within(strip).findByRole("button", { name: /tenant 0/ });
    expect(within(strip).getAllByRole("button", { name: /^MICROSOFT ENTRA ID/i })).toHaveLength(6);
    await userEvent.click(within(strip).getByRole("button", { name: "Show all 8 sources" }));
    expect(within(strip).getAllByRole("button", { name: /^MICROSOFT ENTRA ID/i })).toHaveLength(8);
  });

  it("does not call a scan that failed read", async () => {
    const failed = {
      ...HEALTH,
      sources: HEALTH.sources.map((c) => ({
        ...c,
        latest_run: { id: "r", state: "failed" },
        units_not_complete: [],
      })),
    };
    renderApp("/identities", { controlPlane: controlPlane({ health: failed }) });
    const strip = await screen.findByRole("region", { name: "Sources" });
    const tile = await within(strip).findByRole("button", { name: /contoso tenant/ });
    await waitFor(() => expect(tile).toHaveTextContent("Latest scan failed"));
    expect(tile).not.toHaveTextContent("read completely");
    expect(tile.querySelector(".st.run")).toBeNull();
  });

  it("searches once typing pauses, and Clear filters empties the box", async () => {
    const cp = controlPlane();
    renderApp("/identities", { controlPlane: cp });
    const box = await screen.findByRole("searchbox", { name: "Search identities" });
    await userEvent.type(box, "bill");
    await waitFor(() => expect(identityRequests(cp).at(-1)?.searchParams.get("q")).toBe("bill"));
    expect(identityRequests(cp).filter((u) => u.searchParams.has("q"))).toHaveLength(1);
    const legend = screen.getByRole("complementary", { name: "Legend and filters" });
    await userEvent.click(within(legend).getByRole("button", { name: "Clear filters" }));
    await waitFor(() => expect(box).toHaveValue(""));
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(identityRequests(cp).at(-1)?.searchParams.has("q")).toBe(false);
  });

  it("starts again on page one when the order changes", async () => {
    const cp = controlPlane({
      identities: (url) =>
        url.searchParams.get("after") === "page-2"
          ? { identities: [secret], total: 51 }
          : { identities: [billing], total: 51, next_after: "page-2" },
    });
    renderApp("/identities", { controlPlane: cp });
    await screen.findByRole("link", { name: "billing-api" });
    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByRole("link", { name: "db-password" });
    await userEvent.click(screen.getByRole("button", { name: "Name" }));
    await waitFor(() => expect(identityRequests(cp).at(-1)?.searchParams.get("sort")).toBe("name"));
    expect(identityRequests(cp).at(-1)?.searchParams.has("after")).toBe(false);
  });
});

/** The Contoso tile, with every source's latest run in the given state. */
async function tileWithRun(state: string, problem?: string) {
  const health = {
    ...HEALTH,
    sources: HEALTH.sources.map((c) => ({
      ...c,
      latest_run: { id: "r", state },
      units_not_complete: [],
      ...(problem === undefined ? {} : { problem }),
    })),
  };
  renderApp("/identities", { controlPlane: controlPlane({ health }) });
  const strip = await screen.findByRole("region", { name: "Sources" });
  return within(strip).findByRole("button", { name: /contoso tenant/ });
}

describe("a source tile while its scan runs", () => {
  it("keeps a source's problem apart from the running state of its scan", async () => {
    const tile = await tileWithRun("running", "The scanner is late.");
    await waitFor(() => expect(tile).toHaveTextContent("Scan in progress"));
    expect(tile.querySelector(".st.run")).toHaveTextContent(/^Scan in progress$/);
    expect(tile).toHaveTextContent("Scan in progress. The scanner is late.");
  });

  it("shows a run state it does not know as still running, as the run pages do", async () => {
    const tile = await tileWithRun("paused");
    await waitFor(() => expect(tile).toHaveTextContent("Latest scan paused"));
    expect(tile.querySelector(".st.run")).toHaveTextContent("Latest scan paused");
  });
});

const principal = {
  ...billing,
  kind: "entra.service_principal",
  owners: [],
  issues: { severity: "none", count: 0, new: 0, checks: [] },
};
const usageUnit = {
  id: "sign_in_activity",
  instance: "tenant",
  required: false,
  permissions: ["AuditLog.Read.All"],
  produces: ["usage"],
};
const WITH_USE = [{ ...CONNECTORS[0], units: [...(CONNECTORS[0]?.units ?? []), usageUnit] }];

describe("the identities list's checks not run", () => {
  it.each([
    ["some checks not run", { usage: { known: false } }, "Nothing flagged, some checks not run"],
    ["nothing flagged", { usage: { known: true }, use: "recent" }, "Nothing flagged"],
  ])("says %s for a row without findings", async (_, use, text) => {
    renderApp("/identities", {
      controlPlane: controlPlane({
        integrations: { status: 200, body: WITH_USE },
        identities: () => ({ identities: [{ ...principal, ...use }], total: 1 }),
      }),
    });
    const row = (await screen.findByRole("link", { name: "billing-api" })).closest("tr");
    await waitFor(() => expect(within(row as HTMLElement).getByText(text)).toBeVisible());
  });
});

describe("the identities list's credentials of an unverified record", () => {
  it.each([
    [2, "At least 2 credentials"],
    [0, "Unknown"],
  ])("says so for %i credentials", async (count, text) => {
    const identity = { ...billing, unverified: true, credentials: { count } };
    renderApp("/identities", {
      controlPlane: controlPlane({ identities: () => ({ identities: [identity], total: 1 }) }),
    });
    const row = (await screen.findByRole("link", { name: "billing-api" })).closest("tr");
    expect(within(row as HTMLElement).getByText(text)).toBeVisible();
  });
});

describe("the list when a source did not read whether owners' accounts are enabled", () => {
  const unread = {
    ...HEALTH,
    sources: HEALTH.sources.map((source) => ({ ...source, owner_states_unread: true })),
  };
  const missing = /so this list may miss identities/;

  it.each(["owner_state=disabled", "check=owner_disabled"])(
    "says that a list filtered by %s may be short",
    async (filter) => {
      renderApp(`/identities?${filter}`, { controlPlane: controlPlane({ health: unread }) });
      expect(await screen.findByText(missing)).toHaveTextContent(
        "Ilune did not read whether owners' accounts are enabled in contoso tenant",
      );
      expect(screen.getByRole("button", { name: /^Owner disabled/ })).toHaveTextContent(
        /Unknown|At least/,
      );
    },
  );

  it("says it of no other list, and what Nothing flagged includes", async () => {
    renderApp("/identities", { controlPlane: controlPlane({ health: unread }) });
    expect(await screen.findByText(/“Nothing flagged” includes identities/)).toBeVisible();
    expect(screen.queryByText(missing)).toBeNull();
  });
});

const disabledOwners = () => screen.getByRole("button", { name: /^Owner disabled/ });

const READ = "aaaaaaaa-1111-4111-8111-111111111111";
const UNREAD = "bbbbbbbb-1111-4111-8111-111111111111";

describe("what the list says of owners' account states", () => {
  const [first] = HEALTH.sources;
  const two = {
    ...HEALTH,
    sources: [
      { ...first, id: READ, name: "read tenant" },
      { ...first, id: UNREAD, name: "unread tenant", owner_states_unread: true },
    ],
  };
  it("does not count disabled owners as known when health cannot be loaded", async () => {
    renderApp("/identities", {
      controlPlane: controlPlane({
        routes: { "GET /health": { status: 500, body: { title: "Internal error" } } },
      }),
    });
    await waitFor(() => expect(disabledOwners()).toHaveTextContent(/Unknown|At least/));
  });

  it("leaves out the sources that the source filter leaves out", async () => {
    renderApp(`/identities?source_id=${READ}&owner_state=disabled`, {
      controlPlane: controlPlane({ health: two }),
    });
    await waitFor(() => expect(disabledOwners()).not.toHaveTextContent(/Unknown|At least/));
    expect(screen.queryByText(/so this list may miss identities/)).toBeNull();
    expect(screen.queryByText(/“Nothing flagged” includes/)).toBeNull();
  });
});
