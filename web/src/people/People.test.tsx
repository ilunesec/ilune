import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };
const OMAR = "entra-user:t/omar";
const APP = "aaaaaaaa-0000-4000-8000-000000000001";
const SP = "aaaaaaaa-0000-4000-8000-000000000002";

const omar = {
  key: OMAR,
  display_name: "Omar Haddad",
  contact: "omar@example.test",
  account_state: "disabled",
  owns: { identities: 2, sole: 2, high: 1, medium: 0, privileged: 1 },
};
const alice = {
  key: "entra-user:t/alice",
  display_name: "Alice Moreau",
  contact: "alice@example.test",
  account_state: "enabled",
  owns: { identities: 1, sole: 0, high: 0, medium: 1, privileged: 0 },
};

const owned = (id: string, name: string, severity: string) => ({
  object_id: id,
  source_id: "11111111-1111-4111-8111-111111111111",
  record_type: "identity",
  key: `entra-app:${name}`,
  kind: "entra.application",
  category: "workload",
  display_name: name,
  origin: "internal",
  agent: false,
  presence: "present",
  unverified: false,
  last_seen_at: "2026-11-03T08:00:00Z",
  owners: [{ key: OMAR, display_name: "Omar Haddad" }],
  owner_state: "disabled",
  credentials: { count: 0 },
  grants: { count: 1, privileged: 1 },
  usage: { known: false },
  use: "not_measured",
  issues: {
    severity,
    count: severity === "none" ? 0 : 1,
    new: 0,
    checks: severity === "none" ? [] : ["owner_disabled"],
  },
});

const grantTo = (id: string) => ({
  object_id: id,
  key: id,
  records: [],
  incoming: [],
  outgoing: [
    {
      object_id: id,
      source_id: "11111111-1111-4111-8111-111111111111",
      type: "relationship",
      key: `g-${id}`,
      kind: "has_permission",
      unit: "u",
      presence: "present",
      unverified: false,
      version: 1,
      last_seen_at: "2026-11-03T08:00:00Z",
      content: {
        to: { key: "graph", display_name: "Microsoft Graph" },
        attributes: {
          grant: { key: "r", display_name: "Directory.ReadWrite.All" },
          privileged: true,
        },
      },
    },
  ],
});

type Routes = Parameters<typeof fakeControlPlane>[0];

function controlPlane(overrides: Routes = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: viewer },
    "GET /people": (request) => {
      const url = new URL(request.url);
      if (url.searchParams.get("key") === OMAR) return { status: 200, body: [omar] };
      return { status: 200, body: [omar, alice] };
    },
    "GET /identities": {
      status: 200,
      body: {
        identities: [owned(APP, "billing-api", "high"), owned(SP, "reports-sp", "none")],
        total: 2,
      },
    },
    [`GET /objects/${APP}`]: { status: 200, body: grantTo(APP) },
    [`GET /objects/${SP}`]: { status: 200, body: grantTo(SP) },
    "GET /sources": { status: 200, body: [] },
    "GET /integrations": { status: 200, body: [] },
    "GET /health": {
      status: 200,
      body: { database: {}, scheduler: {}, api_tokens: {}, sources: [] },
    },
    "GET /identities/facets": {
      status: 200,
      body: {
        total: 2,
        record_type: {},
        source_id: {},
        presence: {},
        unverified: 0,
        severity: {},
        check: {},
        owner_state: {},
        use: {},
      },
    },
    ...overrides,
  });
}

describe("people", () => {
  it("lists the people the sources name as owners, with what they own", async () => {
    renderApp("/identities/people", { controlPlane: controlPlane() });
    const row = (await screen.findByRole("rowheader", { name: /Omar Haddad/ })).closest(
      "tr",
    ) as HTMLElement;
    expect(within(row).getByText("Account disabled")).toBeVisible();
    expect(within(row).getByText("1 high")).toBeVisible();
    expect(within(row).getByRole("link", { name: /Omar Haddad/ })).toHaveAttribute(
      "href",
      `/identities/people/${encodeURIComponent(OMAR)}`,
    );
  });

  it("shows what a person owns and what it reaches, merged across identities", async () => {
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, { controlPlane: controlPlane() });
    expect(await screen.findByRole("heading", { name: "Omar Haddad" })).toBeVisible();
    await waitFor(() =>
      expect(screen.getByText(/This person's account is disabled/).closest("p")).toHaveTextContent(
        "2 identities have no other owner",
      ),
    );
    const graph = await screen.findByRole("region", { name: "Access graph" });
    expect(
      within(graph).getByRole("button", { name: /^App registration: billing-api/ }),
    ).toBeVisible();
    const reach = await within(graph).findByRole("button", {
      name: /^Permission or role: Directory.ReadWrite.All/,
    });
    expect(reach).toHaveTextContent("via 2 identities");
    expect(reach).toHaveTextContent("Privileged");
    // A wire from the person to each identity, then from each identity to the permission they
    // share.
    await waitFor(() => expect(graph.querySelectorAll("svg.wires path")).toHaveLength(8));
  });

  it("links each identity a reached permission is granted through", async () => {
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, { controlPlane: controlPlane() });
    const graph = await screen.findByRole("region", { name: "Access graph" });
    await userEvent.click(
      await within(graph).findByRole("button", { name: /^Permission or role: Directory/ }),
    );
    const drawer = screen.getByRole("complementary", { name: /Details of Directory/ });
    expect(within(drawer).getByRole("link", { name: "billing-api" })).toHaveAttribute(
      "href",
      `/identities/${APP}`,
    );
    expect(within(drawer).getByRole("link", { name: "reports-sp" })).toHaveAttribute(
      "href",
      `/identities/${SP}`,
    );
  });

  it("says what they own could not be loaded instead of drawing an empty graph", async () => {
    const failing = { status: 503, body: { title: "Unavailable", status: 503, detail: "down" } };
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
      controlPlane: controlPlane({ "GET /identities": failing }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("could not load what they own");
    expect(screen.queryByRole("region", { name: "Access graph" })).toBeNull();
  });

  it("shows the reach as loading, then as not loaded when an identity's read fails", async () => {
    let release: (() => void) | undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const failing = { status: 503, body: { title: "Unavailable", status: 503, detail: "down" } };
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
      controlPlane: controlPlane({
        [`GET /objects/${SP}`]: async () => {
          await held;
          return failing;
        },
      }),
    });
    const graph = await screen.findByRole("region", { name: "Access graph" });
    expect(await within(graph).findByRole("button", { name: /^Access: Loading…/ })).toBeVisible();

    release?.();
    expect(
      await within(graph).findByRole("button", { name: /^Access: Could not be loaded/ }),
    ).toBeVisible();
    // A failed read must not look like missing access, so no partial reach is drawn.
    expect(within(graph).queryByRole("button", { name: /^Permission or role:/ })).toBeNull();
  });

  it("filters the identity list by owner and names them in the sentence", async () => {
    const cp = controlPlane();
    renderApp(`/identities?owner=${encodeURIComponent(OMAR)}`, { controlPlane: cp });
    expect(await screen.findByText(/owned by Omar Haddad/)).toBeVisible();
    const list = cp.requests
      .map((r) => new URL(r.url))
      .find((u) => u.pathname.endsWith("/identities"));
    expect(list?.searchParams.get("owner")).toBe(OMAR);
  });
});

describe("a person's identities whose checks cannot be known", () => {
  it("does not say nothing was flagged without saying some checks were not run", async () => {
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, { controlPlane: controlPlane() });
    const graph = await screen.findByRole("region", { name: "Access graph" });
    const node = within(graph).getByRole("button", { name: /^App registration: reports-sp/ });
    await waitFor(() => expect(node).toHaveTextContent("Nothing flagged, some checks not run"));
  });
});

const SOURCE = "11111111-1111-4111-8111-111111111111";
const unit = (id: string, produces: string[]) => ({
  id,
  instance: "tenant",
  required: true,
  permissions: [],
  produces,
});

/** What a person's page reads to know which areas its numbers come from. */
function coverage(unread: string[]) {
  const areas = ["service_principals", "agent_identities", "directory_roles"].map((area) => ({
    area,
    read: !unread.includes(area),
    reasons: [],
  }));
  return {
    "GET /sources": {
      status: 200,
      body: [{ id: SOURCE, name: "contoso tenant", integration: "entra", config: {} }],
    },
    "GET /integrations": {
      status: 200,
      body: [
        {
          id: "entra",
          display_name: "Microsoft Entra ID",
          units: [
            unit("service_principals", ["identity"]),
            unit("agent_identities", ["identity"]),
            unit("directory_roles", ["relationship"]),
          ],
        },
      ],
    },
    "GET /health": {
      status: 200,
      body: {
        database: {},
        scheduler: {},
        api_tokens: {},
        sources: [
          {
            id: SOURCE,
            name: "contoso tenant",
            integration: "entra",
            latest_run: { id: "r", state: "partial", finished_at: "2026-11-03T08:00:00Z" },
            held_units: [],
            areas,
          },
        ],
      },
    },
  };
}

const principal = (severity: string) => ({
  ...owned(SP, "reports-sp", severity),
  kind: "entra.service_principal",
  usage: { known: true },
  owners: [{ key: OMAR, ref_kind: "human", account_state: "enabled" }],
});
const noGrants = { status: 200, body: { ...grantTo(SP), outgoing: [] } };

function personPage(unread: string[], owns: Partial<typeof omar.owns> = {}) {
  const person = { ...omar, owns: { ...omar.owns, ...owns } };
  renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
    controlPlane: controlPlane({
      ...coverage(unread),
      "GET /people": { status: 200, body: [person] },
      "GET /identities": { status: 200, body: { identities: [principal("none")], total: 1 } },
      [`GET /objects/${SP}`]: noGrants,
    }),
  });
}

const cardOf = async (label: string) =>
  (await screen.findByText(label)).closest(".ocard") as HTMLElement;

describe("a person's numbers when not every area was read", () => {
  it("says at least, and unknown instead of zero", async () => {
    personPage(["agent_identities", "directory_roles"], { high: 0, medium: 0, privileged: 2 });
    await waitFor(async () =>
      expect(await cardOf("Identities owned")).toHaveTextContent("At least 2"),
    );
    expect(await cardOf("With privileged access")).toHaveTextContent("At least 2");
    expect(await cardOf("With high or medium findings")).toHaveTextContent("Unknown");
    expect(screen.getByText(/This person's account is disabled/).closest("p")).toHaveTextContent(
      "At least 2 identities have no other owner",
    );
  });

  it("does not say that nothing is reached", async () => {
    personPage(["directory_roles"]);
    expect(await screen.findByRole("button", { name: /^Access: Unknown/ })).toBeVisible();
    expect(screen.getByText(/There may be more access than shown/)).toHaveTextContent(
      "Not read completely: Directory roles in contoso tenant.",
    );
  });

  it("shows the numbers alone once every area was read", async () => {
    personPage([], { high: 0, medium: 0, privileged: 0 });
    expect(await screen.findByRole("button", { name: /^Access: None recorded/ })).toBeVisible();
    await waitFor(async () =>
      expect(await cardOf("With high or medium findings")).toHaveTextContent("0"),
    );
    expect(await cardOf("Identities owned")).not.toHaveTextContent("At least");
    expect(screen.queryByText(/There may be more access than shown/)).toBeNull();
  });
});

describe("the people list when not every area was read", () => {
  it("says its numbers may not match every source", async () => {
    renderApp("/identities/people", {
      controlPlane: controlPlane(coverage(["agent_identities"])),
    });
    const note = await screen.findByText(/These counts may not match every source/);
    expect(note.closest(".coverage-gaps")).toHaveTextContent(
      "contoso tenant: not read completely: Agent identities",
    );
  });
});

describe("a person's page when it cannot tell", () => {
  it("shows the counts as short, not as loading, when what they own fails to load", async () => {
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
      controlPlane: controlPlane({
        ...coverage([]),
        "GET /identities": { status: 503, body: { title: "Unavailable", status: 503 } },
      }),
    });
    await waitFor(async () =>
      expect(await cardOf("Identities owned")).toHaveTextContent("At least 2"),
    );
  });

  it("counts what it did not list as unknown", async () => {
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
      controlPlane: controlPlane({
        ...coverage([]),
        "GET /identities": {
          status: 200,
          body: { identities: [principal("none")], total: 101 },
        },
        [`GET /objects/${SP}`]: noGrants,
      }),
    });
    await waitFor(async () =>
      expect(await cardOf("With privileged access")).toHaveTextContent("At least 1"),
    );
  });

  it("does not say nothing is reached when a list of identities was not read", async () => {
    personPage(["agent_identities"]);
    expect(await screen.findByRole("button", { name: /^Access: Unknown/ })).toBeVisible();
  });

  it("says the coverage could not be loaded, not that areas were not read", async () => {
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
      controlPlane: controlPlane({
        ...coverage([]),
        "GET /health": { status: 503, body: { title: "Unavailable", status: 503 } },
        "GET /identities": { status: 200, body: { identities: [principal("none")], total: 1 } },
        [`GET /objects/${SP}`]: noGrants,
      }),
    });
    const box = await screen.findByRole("button", { name: /^Access: Unknown/ });
    await userEvent.click(box);
    expect(screen.getByRole("complementary", { name: /Details of Unknown/ })).toHaveTextContent(
      "Ilune could not load which areas were read.",
    );
  });
});

const tenantSource = (id: string) => ({
  id,
  name: id,
  integration: "entra",
  config: { tenant_id: "t1" },
});

describe("a person's numbers beside sources that list none of theirs yet", () => {
  it("are short when another source of the tenant was not read", async () => {
    const other = "22222222-2222-4222-8222-222222222222";
    const base = coverage([]);
    const health = base["GET /health"].body;
    const unread = { id: other, integration: "entra", areas: [] };
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
      controlPlane: controlPlane({
        ...base,
        "GET /sources": { status: 200, body: [tenantSource(SOURCE), tenantSource(other)] },
        "GET /health": {
          status: 200,
          body: {
            ...health,
            sources: [
              ...health.sources,
              { ...unread, areas: [{ area: "agent_identities", read: false, reasons: [] }] },
            ],
          },
        },
        "GET /identities": { status: 200, body: { identities: [principal("none")], total: 1 } },
        [`GET /objects/${SP}`]: noGrants,
      }),
    });
    await waitFor(async () =>
      expect(await cardOf("Identities owned")).toHaveTextContent("At least 2"),
    );
  });

  it("does not say nothing is reached through identities the graph leaves out", async () => {
    const many = Array.from({ length: 11 }, (_, n) => ({
      ...principal("none"),
      object_id: `${SP}-${n}`,
    }));
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
      controlPlane: controlPlane({
        ...coverage([]),
        "GET /identities": { status: 200, body: { identities: many, total: 11 } },
        ...Object.fromEntries(many.map((one) => [`GET /objects/${one.object_id}`, noGrants])),
      }),
    });
    expect(await screen.findByRole("button", { name: /^Access: Unknown/ })).toBeVisible();
  });
});

describe("a person whose identities are all flagged already", () => {
  it("counts them exactly, whatever did not run", async () => {
    const unstated = { key: OMAR, ref_kind: "human" };
    const issues = { severity: "high", count: 1, new: 0, checks: ["credential_expired"] };
    const flagged = { ...principal("high"), owners: [unstated], issues };
    renderApp(`/identities/people/${encodeURIComponent(OMAR)}`, {
      controlPlane: controlPlane({
        ...coverage([]),
        "GET /identities": { status: 200, body: { identities: [flagged], total: 1 } },
        [`GET /objects/${SP}`]: noGrants,
      }),
    });
    await waitFor(async () => expect(await cardOf("Identities owned")).not.toHaveTextContent("…"));
    expect(await cardOf("With high or medium findings")).toHaveTextContent(/^1With/);
  });
});

describe("a person whose account state Ilune did not read", () => {
  const { account_state: _, ...stateless } = omar;
  const ada = { ...stateless, key: "entra-object:t/ada", display_name: "Ada Obi" };
  const reason =
    "Ilune did not read whether the account is enabled. To see this, grant User.Read.All.";
  const plane = () => controlPlane({ "GET /people": { status: 200, body: [ada] } });

  it("says so in the list, with the permission to grant", async () => {
    renderApp("/identities/people", { controlPlane: plane() });
    const row = (await screen.findByRole("rowheader", { name: /Ada Obi/ })).closest("tr");
    expect(within(row as HTMLElement).getByText("Unknown")).toBeVisible();
    expect(screen.getByText(`Unknown: ${reason}`)).toBeVisible();
  });

  it("says so on the person's page and graph", async () => {
    renderApp(`/identities/people/${encodeURIComponent(ada.key)}`, { controlPlane: plane() });
    expect(await screen.findByText(reason)).toBeVisible();
    const box = await screen.findByRole("button", { name: /Ada Obi/ });
    expect(box).toHaveTextContent("Account state unknown");
  });
});
