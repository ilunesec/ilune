import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const operator = { kind: "user", name: "Priya Nair", role: "operator" };
const TENANT = "11111111-1111-4111-8111-111111111111";
const APP = "aaaaaaaa-0000-4000-8000-000000000001";
const SECRET = "aaaaaaaa-0000-4000-8000-000000000002";
const ACCOUNT = "aaaaaaaa-0000-4000-8000-000000000003";

const base = {
  source_id: TENANT,
  presence: "present",
  unverified: false,
  last_seen_at: "2026-11-03T08:00:00Z",
  first_seen_at: "2026-10-12T08:00:00Z",
  owners: [],
  credentials: { count: 0 },
  grants: { count: 0, privileged: 0 },
  usage: { known: false },
  use: "not_measured",
  issues: { severity: "none", count: 0, new: 0, checks: [] },
  category: "workload",
  origin: "internal",
  agent: false,
};

const appSummary = {
  ...base,
  object_id: APP,
  record_type: "identity",
  key: "entra-app:billing",
  kind: "entra.application",
  display_name: "billing-api",
  owner_state: "has",
  credentials: { count: 1, nearest_expiry: "2020-01-01T00:00:00Z" },
  grants: { count: 1, privileged: 1 },
  issues: { severity: "high", count: 1, new: 1, checks: ["credential_expired"] },
};

const finding = {
  id: "f1",
  check: "credential_expired",
  severity: "high",
  object_id: APP,
  object_key: "entra-cred:1",
  source_id: TENANT,
  unit: "applications/t",
  records: [{ record_type: "credential", key: "entra-cred:1" }],
  detail: {},
  first_seen: "2026-10-20T00:00:00Z",
  last_seen: "2026-11-03T00:00:00Z",
};

const record = (fields: object) => ({
  object_id: APP,
  source_id: TENANT,
  unit: "applications/t",
  presence: "present",
  unverified: false,
  version: 1,
  last_seen_at: "2026-11-03T08:00:00Z",
  ...fields,
});

const reply = (body: object) => ({ status: 200, body });

type Handler = (request: Request) => { status: number; body?: unknown };

function controlPlane(routes: Record<string, object>, me: object = operator) {
  return fakeControlPlane({
    "GET /me": reply(me),
    "GET /sources": reply([
      {
        id: TENANT,
        name: "contoso tenant",
        integration: "entra",
        config: {},
        enabled: true,
        created_at: "2026-10-01T00:00:00Z",
      },
    ]),
    "GET /integrations": reply([]),
    "GET /health": reply({ database: {}, scheduler: {}, api_tokens: {}, sources: [] }),
    "GET /identities/facets": reply({
      total: 0,
      record_type: {},
      source_id: {},
      presence: {},
      unverified: 0,
      severity: {},
      check: {},
      owner_state: {},
      use: {},
    }),
    ...Object.fromEntries(
      Object.entries(routes).map(([key, body]) => [
        key,
        typeof body === "function" ? (body as Handler) : reply(body),
      ]),
    ),
  });
}

const requested = (plane: ReturnType<typeof controlPlane>) =>
  plane.requests.map((request) => new URL(request.url).pathname);

const appRoutes = {
  [`GET /identities/${APP}`]: {
    object_id: APP,
    key: "entra-app:billing",
    summaries: [appSummary],
    credentials: [
      {
        record: record({
          type: "credential",
          key: "entra-cred:1",
          kind: "secret",
          content: {
            kind: "secret",
            expiry: "2020-01-01T00:00:00Z",
            created_at: "2019-01-01T00:00:00Z",
          },
        }),
        usage: { known: false },
      },
    ],
    findings: [finding],
  },
  [`GET /objects/${APP}`]: {
    object_id: APP,
    key: "entra-app:billing",
    records: [
      record({
        type: "identity",
        key: "entra-app:billing",
        kind: "entra.application",
        content: {
          source_state: "enabled",
          origin: "internal",
          created_at: "2024-05-01T00:00:00Z",
        },
      }),
    ],
    outgoing: [
      record({
        type: "relationship",
        key: "g1",
        kind: "has_permission",
        content: {
          from: { key: "entra-app:billing" },
          to: { key: "graph", display_name: "Microsoft Graph" },
          attributes: {
            grant: { key: "role", display_name: "Directory.ReadWrite.All" },
            privileged: true,
          },
        },
      }),
    ],
    incoming: [],
  },
  [`GET /objects/${APP}/owners`]: [
    {
      key: "entra-user:alice",
      display_name: "Alice Moreau",
      contact: "alice@example.test",
      method: "source",
      account_state: "enabled",
    },
  ],
  "GET /events": {
    events: [
      {
        id: 1,
        source_id: TENANT,
        run_id: "r",
        type: "identity",
        key: "entra-app:billing",
        event: "appeared",
        changed_fields: [],
        occurred_at: "2026-10-12T08:00:00Z",
      },
    ],
  },
};

// A service principal can hold grants. An app registration cannot.
const principal = { ...appSummary, kind: "entra.service_principal" };
const principalRoutes = {
  ...appRoutes,
  [`GET /identities/${APP}`]: { ...appRoutes[`GET /identities/${APP}`], summaries: [principal] },
};

const neverExpiring = (key: string, kind: string) => ({
  record: record({ type: "credential", key, kind, content: { kind, expiry: "none" } }),
  usage: { known: false },
});

async function neverIn(kind: string) {
  const cell = await screen.findByRole("cell", { name: kind });
  return within(cell.closest("tr") as HTMLElement).getByText("Never");
}

describe("an identity's credentials with no end date", () => {
  it("styles only a secret's missing end date as a warning", async () => {
    const routes = {
      ...appRoutes,
      [`GET /identities/${APP}`]: {
        ...appRoutes[`GET /identities/${APP}`],
        credentials: [
          neverExpiring("entra-cred:s", "secret"),
          neverExpiring("entra-cred:k", "key"),
          neverExpiring("entra-cred:c", "certificate"),
        ],
      },
    };
    renderApp(`/identities/${APP}?tab=credentials`, { controlPlane: controlPlane(routes) });
    expect(await neverIn("Client secret")).toHaveClass("owner-warn");
    expect(await neverIn("Key")).not.toHaveClass("owner-warn");
    expect(await neverIn("Certificate")).not.toHaveClass("owner-warn");
  });
});

/** Every area read, so that no box of the graph says there may be more access. */
const everyAreaRead = () =>
  controlPlane({
    ...appRoutes,
    "GET /integrations": [entraWithGrants],
    "GET /health": tenantHealth(true),
  });

describe("an identity's page", () => {
  it("shows what it is, what needs attention and who owns it", async () => {
    renderApp(`/identities/${APP}`, { controlPlane: controlPlane(appRoutes) });
    expect(await screen.findByRole("heading", { name: "billing-api" })).toBeVisible();
    expect(screen.getByText("High: 1 finding")).toBeVisible();
    const attention = screen.getByRole("region", { name: "Needs attention" });
    expect(within(attention).getByText("Credential expired")).toBeVisible();
    expect(await screen.findByText("Alice Moreau")).toBeVisible();
    expect(screen.getByText("Listed by the source")).toBeVisible();
    expect(await screen.findByText("Your organization")).toBeVisible();
    expect(screen.getByRole("tab", { name: "Credentials (1)" })).toBeVisible();
  });

  it("reads health and integrations, which say whether its numbers are complete", async () => {
    const plane = controlPlane(appRoutes);
    renderApp(`/identities/${APP}`, { controlPlane: plane });
    expect(await screen.findByText(/in contoso tenant/)).toBeVisible();
    await waitFor(() => expect(requested(plane)).toContain("/api/v1/health"));
    expect(requested(plane)).toContain("/api/v1/integrations");
    expect(requested(plane)).toContain("/api/v1/sources");
  });

  it("explains each finding and what to do, and lists credentials, access and history", async () => {
    // A service principal, because an app registration holds no grants.
    renderApp(`/identities/${APP}`, { controlPlane: controlPlane(principalRoutes) });
    await userEvent.click(await screen.findByRole("tab", { name: "Findings (1)" }));
    expect(screen.getByText(/past its expiry date/)).toBeVisible();
    expect(screen.getByText(/Remove the expired credential/)).toBeVisible();

    await userEvent.click(screen.getByRole("tab", { name: "Credentials (1)" }));
    const credential = screen.getByRole("row", { name: /Client secret/ });
    expect(credential).toHaveTextContent("1 Jan 2020, expired");
    expect(credential).toHaveTextContent("Last use unknown");
    expect(credential).toHaveTextContent("1 Jan 2019");

    // The fake control plane says nothing of what was read, so the count may be short.
    await userEvent.click(screen.getByRole("tab", { name: "Access (at least 1)" }));
    expect(await screen.findByRole("row", { name: /Directory.ReadWrite.All/ })).toHaveTextContent(
      "Privileged",
    );

    await userEvent.click(screen.getByRole("tab", { name: "History" }));
    expect(await screen.findByText("First detected")).toBeVisible();
  });

  it("draws the access graph: owners and credentials in, permissions out, details on select", async () => {
    renderApp(`/identities/${APP}?tab=graph`, { controlPlane: everyAreaRead() });
    const graph = await screen.findByRole("region", { name: "Access graph" });
    const owner = await within(graph).findByRole("button", {
      name: "Owner: Alice Moreau. Show details",
    });
    expect(owner).toBeVisible();
    const secret = within(graph).getByRole("button", {
      name: /^Client secret: Expires 1 Jan 2020/,
    });
    expect(secret).toHaveTextContent("Expired");
    expect(secret).toHaveClass("bad");
    const grant = within(graph).getByRole("button", {
      name: /^Permission or role: Directory.ReadWrite.All/,
    });
    expect(grant).toHaveTextContent("Privileged");
    // A wire and an arrowhead for each of the three nodes around the record.
    expect(graph.querySelectorAll("svg.wires path")).toHaveLength(6);

    await userEvent.click(grant);
    const drawer = within(graph).getByRole("complementary", {
      name: "Details of Directory.ReadWrite.All",
    });
    expect(drawer).toHaveTextContent("Microsoft Graph");
    await userEvent.keyboard("{Escape}");
    expect(within(graph).queryByRole("complementary")).toBeNull();

    await userEvent.click(within(graph).getByRole("checkbox", { name: "Findings only" }));
    expect(graph).toHaveClass("issues-only");
    const fullScreen = within(graph).getByRole("button", { name: "Full screen" });
    await userEvent.click(fullScreen);
    expect(graph).toHaveClass("full");
    expect(graph).toHaveFocus();
    const controls = [...graph.querySelectorAll<HTMLElement>("button, input, a[href]")];
    await userEvent.tab({ shift: true });
    expect(controls.at(-1)).toHaveFocus();
    await userEvent.tab();
    expect(controls[0]).toHaveFocus();
    await userEvent.tab({ shift: true });
    expect(controls.at(-1)).toHaveFocus();
    await userEvent.keyboard("{Escape}");
    expect(graph).not.toHaveClass("full");
    expect(fullScreen).toHaveFocus();
  });

  it("opens the tab named in the URL", async () => {
    renderApp(`/identities/${APP}?tab=issues`, { controlPlane: controlPlane(appRoutes) });
    expect(await screen.findByRole("tab", { name: "Findings (1)" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getByText(/past its expiry date/)).toBeVisible();
  });

  it("says so when Ilune holds nothing with that ID", async () => {
    const cp = fakeControlPlane({
      "GET /me": { status: 200, body: operator },
      [`GET /identities/${APP}`]: { status: 404, body: { title: "Not found", status: 404 } },
      [`GET /objects/${APP}`]: { status: 404, body: { title: "Not found", status: 404 } },
    });
    renderApp(`/identities/${APP}`, { controlPlane: cp });
    expect(await screen.findByRole("heading", { name: "Not found" })).toBeVisible();
  });
});

const entrySummary = {
  ...base,
  object_id: SECRET,
  record_type: "secret_entry",
  key: "azure-kv-secret:kv/db-password",
  kind: "azure.key_vault_secret",
  display_name: "db-password",
  category: "secret_entry",
  origin: "unknown",
  owner_state: "not_recorded",
  entry: {
    store: { key: "azure-resource:/vaults/kv", display_name: "kv-payments" },
    expiry: "none",
    state: "active",
    class: "secret",
  },
  issues: { severity: "medium", count: 1, new: 0, checks: ["secret_no_expiry"] },
};
const entryRoutes = {
  [`GET /identities/${SECRET}`]: {
    object_id: SECRET,
    key: entrySummary.key,
    summaries: [entrySummary],
    credentials: [],
    findings: [],
    effective_access: [
      {
        grant: record({
          type: "relationship",
          key: "ra1",
          kind: "has_permission",
          content: {
            from: { key: "entra-object:t/sp" },
            to: { key: "azure-resource:/vaults/kv", display_name: "kv-payments" },
            attributes: {
              grant: { key: "azure-role:x", display_name: "Key Vault Secrets User" },
            },
          },
        }),
        grantee: {
          key: "entra-object:t/sp",
          object_id: APP,
          display_name: "billing-api",
          kind: "entra.service_principal",
        },
      },
      {
        grant: record({
          type: "relationship",
          key: "ap1",
          kind: "has_permission",
          content: {
            from: { key: "entra-object:t/abababab-5555-4555-8555-555555555555" },
            to: { key: "azure-resource:/vaults/kv", display_name: "kv-payments" },
            attributes: { grant_kind: "policy", secret_permissions: ["get", "list"] },
          },
        }),
        grantee: { key: "entra-object:t/abababab-5555-4555-8555-555555555555" },
      },
    ],
  },
  [`GET /objects/${SECRET}`]: {
    object_id: SECRET,
    key: entrySummary.key,
    records: [],
    outgoing: [],
    incoming: [],
  },
  [`GET /objects/${SECRET}/owners`]: [],
  "GET /events": { events: [] },
};

describe("a stored entry's page", () => {
  it("has no credentials tab, says owners are not recorded, and shows who has access", async () => {
    renderApp(`/identities/${SECRET}`, { controlPlane: controlPlane(entryRoutes) });
    expect(await screen.findByRole("heading", { name: "db-password" })).toBeVisible();
    expect(screen.queryByRole("tab", { name: /Credentials/ })).toBeNull();
    expect(screen.getByText("No expiry date")).toBeVisible();
    expect(await screen.findByText(/does not record who owns this/)).toBeVisible();
    await userEvent.click(screen.getByRole("tab", { name: "Access (2)" }));
    const unknown = screen.getByRole("row", { name: /Entra object abababab…/ });
    expect(unknown).toHaveTextContent("Not an identity Ilune holds");
    expect(unknown).toHaveTextContent("Access policy: secrets get, list");
    const row = screen.getByRole("row", { name: /billing-api/ });
    expect(row).toHaveTextContent("Key Vault Secrets User");
    expect(within(row).getByRole("link", { name: "billing-api" })).toHaveAttribute(
      "href",
      `/identities/${APP}`,
    );
    expect(screen.getByText(/How Ilune decides/)).toBeVisible();
  });
});

describe("a stored entry's last use", () => {
  it.each([
    [
      "says that Azure reports none",
      { kind: "azure.key_vault_secret", usage: { known: false } },
      "last use unknown: Ilune does not read it from Azure",
    ],
    [
      "claims nothing about another source",
      { kind: "aws.secrets_manager_secret", usage: { known: false } },
      /last use unknown$/,
    ],
    [
      "shows one that was read",
      { kind: "aws.secrets_manager_secret", usage: { known: true, last_used_at: "2020-01-01" } },
      /last used: [\d,]+ days ago$/,
    ],
  ])("%s", async (_, changes, text) => {
    const summary = { ...entrySummary, ...changes };
    const routes = {
      ...entryRoutes,
      [`GET /identities/${SECRET}`]: {
        ...entryRoutes[`GET /identities/${SECRET}`],
        summaries: [summary],
      },
    };
    renderApp(`/identities/${SECRET}`, { controlPlane: controlPlane(routes) });
    expect(await screen.findByText(/First detected|present in the last scan/)).toHaveTextContent(
      text,
    );
  });
});

describe("an expiry that is unknown", () => {
  const summary = { ...entrySummary, entry: { ...entrySummary.entry, expiry: "unknown" } };
  const entry = {
    ...entryRoutes,
    [`GET /identities/${SECRET}`]: {
      ...entryRoutes[`GET /identities/${SECRET}`],
      summaries: [summary],
    },
  };

  it("is shown as unknown on a stored entry's page and in its graph", async () => {
    renderApp(`/identities/${SECRET}`, { controlPlane: controlPlane(entry) });
    const validity = within(await screen.findByRole("region", { name: "Validity" }));
    expect(validity.getByText("Unknown")).toBeVisible();
    expect(validity.getByText("Expiry unknown.")).toBeInTheDocument();
    expect(
      screen.getByText("Expiry", { selector: ".ocard *" }).closest(".ocard"),
    ).toHaveTextContent("Unknown");
    await userEvent.click(screen.getByRole("tab", { name: "Graph" }));
    expect(await screen.findByText("Unknown")).toBeVisible();
  });

  it("is shown as unknown for a credential, in the table and the graph", async () => {
    const key = "entra-cred:1";
    const content = { kind: "secret", expiry: "unknown" };
    const routes = {
      ...appRoutes,
      [`GET /identities/${APP}`]: {
        ...appRoutes[`GET /identities/${APP}`],
        credentials: [
          {
            record: record({ type: "credential", key, kind: "secret", content }),
            usage: { known: false },
          },
        ],
      },
    };
    renderApp(`/identities/${APP}?tab=credentials`, { controlPlane: controlPlane(routes) });
    const row = await screen.findByRole("row", { name: /Client secret/ });
    expect(within(row).getByText("Unknown")).toBeVisible();
    await userEvent.click(screen.getByRole("tab", { name: "Graph" }));
    expect(await screen.findByText("Expiry unknown")).toBeVisible();
  });
});

describe("a stored entry's access from an earlier read", () => {
  it("marks access known only from an earlier read, and says what may be missing", async () => {
    const detail = entryRoutes[`GET /identities/${SECRET}`];
    const [kept, current] = detail.effective_access;
    renderApp(`/identities/${SECRET}?tab=access`, {
      controlPlane: controlPlane({
        ...entryRoutes,
        [`GET /identities/${SECRET}`]: {
          ...detail,
          inherited_access_unread: true,
          earlier_access_scopes: ["azure-resource:/providers/microsoft.management/groups/mg"],
          effective_access: [
            { ...kept, earlier_read: true },
            { ...current, earlier_read: false },
          ],
        },
      }),
    });
    expect(await screen.findByText(/could not read the role assignments above/)).toBeVisible();
    expect(screen.getByText(/Rows marked as from an earlier read/)).toBeVisible();
    const row = screen.getByRole("row", { name: /billing-api/ });
    expect(row).toHaveTextContent("From an earlier read");
    const other = screen.getByRole("row", { name: /Entra object abababab…/ });
    expect(other).not.toHaveTextContent("From an earlier read");
  });

  it("says inherited access may be missing on a first scan with nothing kept", async () => {
    const detail = entryRoutes[`GET /identities/${SECRET}`];
    renderApp(`/identities/${SECRET}?tab=access`, {
      controlPlane: controlPlane({
        ...entryRoutes,
        [`GET /identities/${SECRET}`]: {
          ...detail,
          inherited_access_unread: true,
          earlier_access_scopes: [],
          effective_access: detail.effective_access.map((a) => ({ ...a, earlier_read: false })),
        },
      }),
    });
    expect(await screen.findByText(/could not read the role assignments above/)).toBeVisible();
    expect(screen.queryByText(/Rows marked as from an earlier read/)).toBeNull();
    expect(screen.queryByText("From an earlier read")).toBeNull();
  });

  it("finds no grant only among what it could read when inherited access was not read", async () => {
    const detail = entryRoutes[`GET /identities/${SECRET}`];
    renderApp(`/identities/${SECRET}?tab=access`, {
      controlPlane: controlPlane({
        ...entryRoutes,
        [`GET /identities/${SECRET}`]: {
          ...detail,
          inherited_access_unread: true,
          earlier_access_scopes: [],
          effective_access: [],
        },
      }),
    });
    expect(await screen.findByText(/no grant that lets anyone in among the access/)).toBeVisible();
  });

  it("says nothing of an earlier read when the latest scan read the inherited access", async () => {
    const detail = entryRoutes[`GET /identities/${SECRET}`];
    renderApp(`/identities/${SECRET}?tab=access`, {
      controlPlane: controlPlane({
        ...entryRoutes,
        [`GET /identities/${SECRET}`]: {
          ...detail,
          inherited_access_unread: false,
          earlier_access_scopes: [],
        },
      }),
    });
    expect(await screen.findByRole("row", { name: /billing-api/ })).toBeVisible();
    expect(screen.queryByText(/could not read the role assignments above/)).toBeNull();
  });
});

describe("a stored entry whose effective access Ilune did not work out", () => {
  const { effective_access: _dropped, ...unworked } = entryRoutes[`GET /identities/${SECRET}`];
  const gcpGrant = record({
    object_id: SECRET,
    type: "relationship",
    key: "gcp-secret-grant:db-password/roles/secretmanager.secretAccessor/sa",
    kind: "has_permission",
    content: {
      from: { key: "gcp-sa:sa@example.test", display_name: "sa@example.test" },
      to: { key: entrySummary.key, display_name: "db-password" },
      attributes: {
        grant: { key: "gcp-role:x", display_name: "roles/secretmanager.secretAccessor" },
      },
    },
  });
  // The same grant as a second source records it.
  const sameGrant = { ...gcpGrant, source_id: "c0ffee00-0000-4000-8000-000000000002" };
  const routes = (incoming: object[]) =>
    controlPlane({
      ...entryRoutes,
      [`GET /identities/${SECRET}`]: unworked,
      [`GET /objects/${SECRET}`]: { ...entryRoutes[`GET /objects/${SECRET}`], incoming },
    });

  it("says access is not computed and lists the grants held on the entry", async () => {
    renderApp(`/identities/${SECRET}`, { controlPlane: routes([gcpGrant, sameGrant]) });
    expect(await screen.findByText("Not computed")).toBeVisible();
    // No count: an unknown number of ways in is never shown as none.
    await userEvent.click(screen.getByRole("tab", { name: "Access" }));
    expect(screen.getByText(/its integration does not record them yet/)).toBeVisible();
    // Two sources' records of one grant read as one way in.
    const row = await screen.findByRole("row", { name: /sa@example.test/ });
    expect(row).toHaveTextContent("roles/secretmanager.secretAccessor");
    expect(row).toHaveTextContent("This entry");
    expect(screen.queryByText(/no grant that lets anyone in/)).toBeNull();
    expect(screen.queryByText(/How Ilune decides/)).toBeNull();
  });

  it("says it holds no grant on the entry, never that no one has access", async () => {
    renderApp(`/identities/${SECRET}?tab=access`, { controlPlane: routes([]) });
    expect(await screen.findByText(/holds no grant made on the entry itself/)).toBeVisible();
    expect(screen.queryByText(/no grant that lets anyone in/)).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("draws the access in the graph as not computed, not as none found", async () => {
    renderApp(`/identities/${SECRET}?tab=graph`, { controlPlane: routes([gcpGrant]) });
    const graph = await screen.findByRole("region", { name: "Access graph" });
    expect(
      await within(graph).findByRole("button", { name: /^Has access: Not computed/ }),
    ).toBeVisible();
    expect(within(graph).queryByRole("button", { name: /None found/ })).toBeNull();
  });
});

describe("a stored entry's validity and details", () => {
  // Only a secret with no end date is a finding, so only its "Never" is styled as a warning.
  it.each([
    ["secret", true],
    ["key", false],
    ["certificate", false],
  ])("styles a %s's missing end date as a warning: %s", async (entryClass, warns) => {
    const summary = { ...entrySummary, entry: { ...entrySummary.entry, class: entryClass } };
    const routes = {
      ...entryRoutes,
      [`GET /identities/${SECRET}`]: {
        ...entryRoutes[`GET /identities/${SECRET}`],
        summaries: [summary],
      },
    };
    renderApp(`/identities/${SECRET}`, { controlPlane: controlPlane(routes) });
    const card = (await screen.findByText("No expiry date")).closest(".ocard") as HTMLElement;
    const value = within(card).getByText("Never");
    const end = within(screen.getByRole("region", { name: "Validity" })).getByText("Never");
    expect(value.classList.contains("me")).toBe(warns);
    expect(end.classList.contains("owner-warn")).toBe(warns);
  });

  it("fills the validity bar by the time elapsed, not by whole days", async () => {
    const hour = 3_600_000;
    const created = new Date(Date.now() - hour).toISOString();
    const expiry = new Date(Date.now() + 10 * 24 * hour).toISOString();
    const summary = { ...entrySummary, entry: { ...entrySummary.entry, expiry } };
    const entryRecord = record({
      object_id: SECRET,
      type: "secret_entry",
      key: entrySummary.key,
      content: { created_at: created },
    });
    const dated = {
      ...entryRoutes,
      [`GET /identities/${SECRET}`]: {
        ...entryRoutes[`GET /identities/${SECRET}`],
        summaries: [summary],
      },
      [`GET /objects/${SECRET}`]: {
        ...entryRoutes[`GET /objects/${SECRET}`],
        records: [entryRecord],
      },
    };
    const { container } = renderApp(`/identities/${SECRET}`, { controlPlane: controlPlane(dated) });
    const used = await waitFor(() => {
      const bar = container.querySelector<HTMLElement>(".vbar .used");
      expect(bar).not.toBeNull();
      return bar;
    });
    // An hour of a ten-day life is under 1%; counting it as a whole day would show 10%.
    expect(Number.parseFloat(used?.style.width ?? "")).toBeLessThan(1);
  });
});

const accountSummary = {
  ...base,
  object_id: ACCOUNT,
  record_type: "identity",
  key: "azure-resource:/storageaccounts/stpay",
  kind: "azure.storage_account",
  display_name: "stpay",
  owner_state: "not_recorded",
  credentials: { count: 1 },
};
const accountRoutes = {
  [`GET /identities/${ACCOUNT}`]: {
    object_id: ACCOUNT,
    key: accountSummary.key,
    summaries: [accountSummary],
    credentials: [
      {
        record: record({
          type: "credential",
          key: "azure-storage-key:stpay/key1",
          kind: "key",
          content: {
            kind: "key",
            expiry: "none",
            created_at: "2025-03-02T00:00:00Z",
            identifiers: { key_name: "key1" },
          },
        }),
        usage: { known: false },
      },
    ],
    findings: [],
  },
  [`GET /objects/${ACCOUNT}`]: {
    object_id: ACCOUNT,
    key: accountSummary.key,
    records: [
      record({
        type: "identity",
        key: accountSummary.key,
        kind: "azure.storage_account",
        content: { attributes: { allow_shared_key_access: true } },
      }),
    ],
    outgoing: [],
    incoming: [],
  },
  [`GET /objects/${ACCOUNT}/owners`]: [],
  "GET /events": { events: [] },
};

describe("a storage account's page", () => {
  it("lists the ways in rather than what it signs in with", async () => {
    renderApp(`/identities/${ACCOUNT}`, { controlPlane: controlPlane(accountRoutes) });
    const ways = await screen.findByRole("region", { name: "Ways in" });
    expect(within(ways).getByText("key1")).toBeVisible();
    expect(within(ways).getByText(/either key gives full access/)).toBeVisible();
    expect(within(ways).getByText("No lifetime limit set")).toBeVisible();
    expect(screen.queryByRole("tab", { name: /Credentials/ })).toBeNull();
  });
});

describe("a storage account's page when not everything was read", () => {
  it("is not short over grant areas of its tenant that cannot grant on it", async () => {
    const azure = sourceOf(SUBSCRIPTIONS, "contoso subscriptions", "azure", "t1");
    const directory = sourceOf(TENANT, "contoso tenant", "entra", "t1");
    const roles = {
      ...entraWithGrants,
      id: "azure",
      units: [areaUnit("role_assignments", ["relationship"])],
    };
    renderApp(`/identities/${ACCOUNT}?tab=access`, {
      controlPlane: controlPlane({
        ...accountRoutes,
        "GET /sources": [azure, directory],
        "GET /integrations": [roles, entraWithGrants],
        "GET /health": {
          database: {},
          scheduler: {},
          api_tokens: {},
          sources: [
            healthOf(SUBSCRIPTIONS, "azure", "role_assignments", true),
            healthOf(TENANT, "entra", "app_permissions", false),
          ],
        },
        [`GET /identities/${ACCOUNT}`]: {
          ...accountRoutes[`GET /identities/${ACCOUNT}`],
          summaries: [{ ...accountSummary, source_id: SUBSCRIPTIONS }],
        },
      }),
    });
    expect(await screen.findByText("Ilune found no grant that lets anyone in.")).toBeVisible();
    expect(screen.queryByText(/may be incomplete/)).toBeNull();
  });

  it("shows unknown, not none, on the graph when a grant area was not read", async () => {
    renderApp(`/identities/${ACCOUNT}?tab=graph`, {
      controlPlane: controlPlane({
        "GET /integrations": [entraWithGrants],
        "GET /health": tenantHealth(false),
        ...accountRoutes,
      }),
    });
    expect(await screen.findByRole("button", { name: /^Roles: Unknown/ })).toBeVisible();
  });

  it("does not say that nothing lets anyone in while the coverage loads", async () => {
    let release: (() => void) | undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    renderApp(`/identities/${ACCOUNT}?tab=access`, {
      controlPlane: controlPlane({
        "GET /integrations": [entraWithGrants],
        ...accountRoutes,
        "GET /health": async () => {
          await held;
          return { status: 200, body: tenantHealth(true) };
        },
      }),
    });
    expect(await screen.findByRole("tab", { name: /Access/ })).toBeVisible();
    await waitFor(() => expect(screen.getByRole("tabpanel")).toHaveTextContent("Loading…"));
    expect(screen.queryByText(/no grant that lets anyone in/)).toBeNull();
    release?.();
    expect(await screen.findByText("Ilune found no grant that lets anyone in.")).toBeVisible();
  });

  it("says its access list may be short when a grant area was not read", async () => {
    renderApp(`/identities/${ACCOUNT}?tab=access`, {
      controlPlane: controlPlane({
        "GET /integrations": [entraWithGrants],
        "GET /health": tenantHealth(false),
        ...accountRoutes,
      }),
    });
    expect(await screen.findByText(/This list may be incomplete/)).toBeVisible();
    expect(screen.getByText(/among the access it could read/)).toBeVisible();
  });

  it("does not show zero roles when its relationships could not be loaded", async () => {
    renderApp(`/identities/${ACCOUNT}?tab=access`, {
      controlPlane: controlPlane({
        "GET /integrations": [entraWithGrants],
        "GET /health": tenantHealth(true),
        ...accountRoutes,
        [`GET /objects/${ACCOUNT}`]: () => ({
          status: 503,
          body: { title: "Unavailable", status: 503 },
        }),
      }),
    });
    // The count first reads Unknown while it loads, so wait for the failure.
    await screen.findByRole("alert");
    await userEvent.click(screen.getByRole("tab", { name: "Overview" }));
    const ways = await screen.findByRole("region", { name: "Ways in" });
    await waitFor(() =>
      expect(within(ways).getByRole("button", { name: "Unknown on this resource" })).toBeVisible(),
    );
  });
});

describe("assigning owners", () => {
  const omar = {
    key: "entra-user:t/omar",
    display_name: "Omar Haddad",
    contact: "omar@example.test",
    account_state: "enabled",
    owns: { identities: 0, sole: 0, high: 0, medium: 0, privileged: 0 },
  };
  const alice = { ...omar, key: "entra-user:alice", display_name: "Alice Moreau" };
  const explanation =
    "Ilune lists the people with an active account that your sources name as an owner or " +
    "sponsor. To assign someone else, first name them as an owner in a source that records " +
    "owners, such as Microsoft Entra ID. Ilune lists them after its next scan. The owner you " +
    "assign is kept in Ilune, beside any owners the source records, and the source is not changed.";

  it("assigns an owner Ilune has seen, leaving out those already owners", async () => {
    let posted: unknown;
    const cp = controlPlane({
      ...appRoutes,
      "GET /people": [
        alice,
        omar,
        {
          ...omar,
          key: "entra-user:t/gone",
          display_name: "Gone Person",
          account_state: "disabled",
        },
      ],
      [`POST /objects/${APP}/owners`]: async (request: Request) => {
        posted = await request.clone().json();
        return { status: 200, body: [] };
      },
    });
    renderApp(`/identities/${APP}`, { controlPlane: cp });
    await userEvent.click(await screen.findByRole("button", { name: "Add an owner" }));
    const choices = await screen.findByRole("group", { name: "Assign an owner" });
    expect(await within(choices).findByText("Omar Haddad")).toBeVisible();
    const search = within(choices).getByRole("searchbox", { name: "Search people to assign" });
    expect(search).toHaveAccessibleDescription(explanation);
    expect(search).toHaveAttribute(
      "placeholder",
      "Search people your sources name as owners or sponsors",
    );
    expect(within(choices).queryByText("Alice Moreau")).toBeNull();
    expect(within(choices).queryByText("Gone Person")).toBeNull();
    await userEvent.click(within(choices).getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(posted).toEqual({ key: "entra-user:t/omar" }));
  });

  it("says how to add a missing owner once when there is nobody to choose", async () => {
    renderApp(`/identities/${APP}`, {
      controlPlane: controlPlane({ ...appRoutes, "GET /people": [] }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Add an owner" }));
    const choices = await screen.findByRole("group", { name: "Assign an owner" });
    const search = within(choices).getByRole("searchbox", { name: "Search people to assign" });
    await within(choices).findByText(/^Ilune has no one/);
    expect(within(choices).getAllByText(/next scan/)).toHaveLength(1);
    expect(within(choices).getByText("Ilune has no one you can assign.")).toBeVisible();
    expect(search).toHaveAccessibleDescription(explanation);

    await userEvent.type(search, "zed");
    await within(choices).findByText(/^No(body| one)/);
    expect(within(choices).getAllByText(/next scan/)).toHaveLength(1);
    expect(within(choices).getByText("No one you can assign matches your search.")).toBeVisible();
  });

  it("removes an owner assigned in Ilune, not one from the source", async () => {
    let removed: string | null = null;
    const owners = [
      { key: "entra-user:alice", display_name: "Alice Moreau", contact: "", method: "source" },
      {
        key: "entra-user:t/omar",
        display_name: "Omar Haddad",
        contact: "",
        method: "manual",
        assigned_by: "Priya Nair",
      },
    ];
    const cp = controlPlane({
      ...appRoutes,
      [`GET /objects/${APP}/owners`]: owners,
      [`DELETE /objects/${APP}/owners`]: (request: Request) => {
        removed = new URL(request.url).searchParams.get("key");
        return { status: 200, body: [owners[0]] };
      },
    });
    renderApp(`/identities/${APP}`, { controlPlane: cp });
    expect(await screen.findByText(/Assigned in Ilune by Priya Nair/)).toBeVisible();
    const remove = screen.getAllByRole("button", { name: "Remove" });
    expect(remove).toHaveLength(1);
    await userEvent.click(remove[0] as HTMLElement);
    await waitFor(() => expect(removed).toBe("entra-user:t/omar"));
  });

  it("offers no owner changes to a Viewer", async () => {
    const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };
    renderApp(`/identities/${APP}`, { controlPlane: controlPlane(appRoutes, viewer) });
    expect(await screen.findByText("Alice Moreau")).toBeVisible();
    expect(screen.queryByRole("button", { name: /owner/ })).toBeNull();
  });
});

describe("an identity no longer in its source", () => {
  it("offers no owner to assign to an operator", async () => {
    const detail = appRoutes[`GET /identities/${APP}`];
    renderApp(`/identities/${APP}`, {
      controlPlane: controlPlane({
        ...appRoutes,
        [`GET /identities/${APP}`]: {
          ...detail,
          summaries: [{ ...appSummary, presence: "absent" }],
        },
      }),
    });
    expect(await screen.findByText(/No longer in the source/)).toBeVisible();
    expect(await screen.findByText("Alice Moreau")).toBeVisible();
    expect(screen.queryByRole("button", { name: /an owner/ })).toBeNull();
  });
});

describe("when reads fail or run long", () => {
  const failing = {
    status: 503,
    body: { title: "Unavailable", status: 503, detail: "database down" },
  };

  it("says the relationships could not be loaded instead of showing no access", async () => {
    const routes = { ...appRoutes, [`GET /objects/${APP}`]: () => failing };
    renderApp(`/identities/${APP}?tab=access`, { controlPlane: controlPlane(routes) });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "could not load this record's relationships",
    );
    expect(screen.queryByText("No access recorded.")).toBeNull();
  });

  it("says the history could not be loaded, and loads older changes on request", async () => {
    renderApp(`/identities/${APP}?tab=history`, {
      controlPlane: controlPlane({ ...appRoutes, "GET /events": () => failing }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("could not load the history");

    const event = (id: number, what: string) => ({
      ...appRoutes["GET /events"].events[0],
      id,
      event: what,
    });
    const paged = controlPlane({
      ...appRoutes,
      "GET /events": (request: Request) =>
        new URL(request.url).searchParams.get("before_id") === "5"
          ? { status: 200, body: { events: [event(4, "appeared")] } }
          : { status: 200, body: { events: [event(6, "changed")], next_before_id: 5 } },
    });
    renderApp(`/identities/${APP}?tab=history`, { controlPlane: paged });
    await userEvent.click(await screen.findByRole("button", { name: "Show older changes" }));
    expect(await screen.findByText("First detected")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Show older changes" })).toBeNull();
  });

  it("keeps the loaded history when older changes fail, and retries them", async () => {
    let olderFails = true;
    const routes = controlPlane({
      ...appRoutes,
      "GET /events": (request: Request) => {
        if (new URL(request.url).searchParams.get("before_id") !== "5") {
          return {
            status: 200,
            body: { events: [{ ...appRoutes["GET /events"].events[0], id: 6 }], next_before_id: 5 },
          };
        }
        if (olderFails) return failing;
        const older = { ...appRoutes["GET /events"].events[0], id: 4, event: "changed" };
        return { status: 200, body: { events: [older] } };
      },
    });
    renderApp(`/identities/${APP}?tab=history`, { controlPlane: routes });
    await userEvent.click(await screen.findByRole("button", { name: "Show older changes" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("could not load older changes");
    expect(screen.getByText("First detected")).toBeVisible();

    olderFails = false;
    await userEvent.click(screen.getByRole("button", { name: "Show older changes" }));
    expect(await screen.findByText("Changed")).toBeVisible();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("names an owner that is not a person without linking to a person page", async () => {
    const owners = [
      {
        key: "entra-object:t/sp",
        display_name: "deploy-sp",
        contact: "",
        method: "source",
        ref_kind: "identity",
      },
    ];
    renderApp(`/identities/${APP}`, {
      controlPlane: controlPlane({ ...appRoutes, [`GET /objects/${APP}/owners`]: owners }),
    });
    expect(await screen.findByText("deploy-sp")).toBeVisible();
    expect(screen.queryByRole("link", { name: "deploy-sp" })).toBeNull();
  });

  it("shows a failed people search in the picker", async () => {
    renderApp(`/identities/${APP}`, {
      controlPlane: controlPlane({ ...appRoutes, "GET /people": () => failing }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Add an owner" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("could not load people");
  });
});

const areaUnit = (id: string, produces: string[]) => ({
  id,
  instance: "tenant",
  required: true,
  permissions: [],
  produces,
});
const entraWithGrants = {
  id: "entra",
  display_name: "Microsoft Entra ID",
  version: "1",
  settings: [],
  units: [
    areaUnit("applications", ["identity", "credential"]),
    areaUnit("app_permissions", ["relationship"]),
  ],
};
const tenantHealth = (permissionsRead: boolean) => ({
  database: {},
  scheduler: {},
  api_tokens: {},
  sources: [
    {
      id: TENANT,
      name: "contoso tenant",
      integration: "entra",
      latest_run: { id: "r", state: "partial", finished_at: "2026-11-03T08:00:00Z" },
      units_not_complete: [],
      held_units: [],
      expired_credentials: 0,
      expiring_credentials: 0,
      areas: [
        { area: "applications", read: true, reasons: [] },
        { area: "app_permissions", read: permissionsRead, reasons: [] },
      ],
    },
  ],
});
const withGrants = (outgoing: unknown[], permissionsRead = false) =>
  controlPlane({
    ...principalRoutes,
    "GET /integrations": [entraWithGrants],
    "GET /health": tenantHealth(permissionsRead),
    [`GET /objects/${APP}`]: { ...appRoutes[`GET /objects/${APP}`], outgoing },
  });

describe("an identity's access when its source was not read completely", () => {
  it("says the list may be incomplete above the grants it holds", async () => {
    const plane = withGrants(appRoutes[`GET /objects/${APP}`].outgoing);
    renderApp(`/identities/${APP}?tab=access`, { controlPlane: plane });
    expect(await screen.findByText(/This list may be incomplete/)).toHaveTextContent(
      "Not read completely: App permissions in contoso tenant.",
    );
    expect(screen.getByRole("row", { name: /Directory.ReadWrite.All/ })).toBeVisible();
  });

  it("does not let an empty list read as no access", async () => {
    renderApp(`/identities/${APP}?tab=access`, { controlPlane: withGrants([]) });
    expect(await screen.findByText(/This list may be incomplete/)).toBeVisible();
    expect(screen.getByText("No access recorded among the areas Ilune read.")).toBeVisible();
    expect(screen.queryByText("No access recorded.")).toBeNull();
  });

  it("says nothing more once every area that holds grants was read", async () => {
    renderApp(`/identities/${APP}?tab=access`, { controlPlane: withGrants([], true) });
    expect(await screen.findByText("No access recorded.")).toBeVisible();
    expect(screen.queryByText(/This list may be incomplete/)).toBeNull();
  });
});

const healthDown = () => ({ status: 503, body: { title: "Unavailable", status: 503 } });

describe("an identity's access when its source's coverage cannot be loaded", () => {
  it("says it cannot tell whether the list is complete", async () => {
    renderApp(`/identities/${APP}?tab=access`, {
      controlPlane: controlPlane({
        ...principalRoutes,
        "GET /integrations": [entraWithGrants],
        "GET /health": healthDown,
        [`GET /objects/${APP}`]: { ...appRoutes[`GET /objects/${APP}`], outgoing: [] },
      }),
    });
    expect(await screen.findByText(/cannot say whether this list is complete/)).toBeVisible();
    expect(screen.getByText("No access recorded among the grants Ilune holds.")).toBeVisible();
  });
});

const SUBSCRIPTIONS = "22222222-2222-4222-8222-222222222222";
const ELSEWHERE = "33333333-3333-4333-8333-333333333333";

const sourceOf = (id: string, name: string, integration: string, tenant: string) => ({
  id,
  name,
  integration,
  config: { tenant_id: tenant },
  enabled: true,
  created_at: "2026-10-01T00:00:00Z",
});

const healthOf = (id: string, integration: string, area: string, read: boolean) => ({
  id,
  name: id,
  integration,
  latest_run: { id: "r", state: "complete", finished_at: "2026-11-03T08:00:00Z" },
  units_not_complete: [],
  held_units: [],
  expired_credentials: 0,
  expiring_credentials: 0,
  areas: [{ area, read, reasons: [] }],
});

describe("an identity whose grants another source of its tenant records", () => {
  it("says which of that source's areas were not read, but not another tenant's", async () => {
    const azure = {
      ...entraWithGrants,
      id: "azure",
      display_name: "Microsoft Azure",
      units: [areaUnit("role_assignments", ["relationship"])],
    };
    const entraRead = {
      ...entraWithGrants,
      units: [areaUnit("app_permissions", ["relationship"])],
    };
    renderApp(`/identities/${APP}?tab=access`, {
      controlPlane: controlPlane({
        ...principalRoutes,
        "GET /sources": [
          sourceOf(TENANT, "contoso tenant", "entra", "t-contoso"),
          sourceOf(SUBSCRIPTIONS, "contoso subscriptions", "azure", "T-CONTOSO"),
          sourceOf(ELSEWHERE, "fabrikam subscriptions", "azure", "t-fabrikam"),
        ],
        "GET /integrations": [entraRead, azure],
        "GET /health": {
          database: {},
          scheduler: {},
          api_tokens: {},
          sources: [
            healthOf(TENANT, "entra", "app_permissions", true),
            healthOf(SUBSCRIPTIONS, "azure", "role_assignments", false),
            healthOf(ELSEWHERE, "azure", "role_assignments", false),
          ],
        },
        [`GET /objects/${APP}`]: { ...appRoutes[`GET /objects/${APP}`], outgoing: [] },
      }),
    });
    expect(await screen.findByText(/This list may be incomplete/)).toHaveTextContent(
      "Not read completely: Role assignments in contoso subscriptions.",
    );
    expect(screen.queryByText(/fabrikam/)).toBeNull();
  });
});

describe("an identity whose source the source list no longer holds", () => {
  it("says it cannot tell whether the list is complete", async () => {
    renderApp(`/identities/${APP}?tab=access`, {
      controlPlane: controlPlane({
        ...principalRoutes,
        "GET /sources": [],
        "GET /integrations": [entraWithGrants],
        "GET /health": tenantHealth(true),
        [`GET /objects/${APP}`]: { ...appRoutes[`GET /objects/${APP}`], outgoing: [] },
      }),
    });
    expect(await screen.findByText(/cannot say whether this list is complete/)).toBeVisible();
    expect(screen.getByText("No access recorded among the grants Ilune holds.")).toBeVisible();
  });
});

const usageUnit = (id: string, permissions: string[]) => ({
  ...areaUnit(id, ["usage"]),
  permissions,
});
const entraWithUse = {
  ...entraWithGrants,
  units: [
    { ...areaUnit("applications", ["identity"]), permissions: ["Application.Read.All"] },
    usageUnit("sign_in_activity", ["AuditLog.Read.All", "Application.Read.All"]),
    usageUnit("credential_activity", ["AuditLog.Read.All"]),
  ],
};
const signInHealth = (areas: object[]) => ({
  database: {},
  scheduler: {},
  api_tokens: {},
  sources: [{ ...healthOf(TENANT, "entra", "applications", true), areas }],
});
const appsRead = { area: "applications", read: true, reasons: [] };
const signIns = (read: boolean, ...reasons: string[]) => ({
  area: "sign_in_activity",
  read,
  reasons,
});

/** The page of a service principal whose last use Ilune does not know. */
function principalPage(routes: Record<string, object>, kind = "entra.service_principal") {
  const summary = { ...appSummary, kind };
  renderApp(`/identities/${APP}`, {
    controlPlane: controlPlane({
      ...appRoutes,
      "GET /integrations": [entraWithUse],
      [`GET /identities/${APP}`]: { ...appRoutes[`GET /identities/${APP}`], summaries: [summary] },
      ...routes,
    }),
  });
}

async function lastUsed() {
  const label = await screen.findByText("Last used");
  return label.closest(".ocard") as HTMLElement;
}

describe("why an identity's last use is unknown", () => {
  it.each([
    [
      "names the missing permission",
      [appsRead, signIns(false, "permission_missing")],
      "To see this, grant AuditLog.Read.All. The tenant also needs Microsoft Entra ID P1 or P2.",
    ],
    [
      "names the missing licence",
      [appsRead, signIns(false, "licence_required")],
      "To see this, the tenant needs Microsoft Entra ID P1 or P2.",
    ],
    [
      "says why else the area was not read",
      [appsRead, signIns(false, "throttled")],
      "Sign-in activity was not read. The source kept limiting requests",
    ],
    [
      "does not claim which of two permissions is missing",
      [
        { area: "applications", read: false, reasons: ["throttled"] },
        signIns(false, "permission_missing"),
      ],
      "Ilune needs AuditLog.Read.All and Application.Read.All. Grant the ones that are missing.",
    ],
    ["says no scan read it yet", [appsRead], "No scan has read sign-in activity yet."],
    [
      "says the report has no entry when everything was read",
      [appsRead, signIns(true)],
      "The sign-in report has no entry for it.",
    ],
  ])("%s", async (_, areas, reason) => {
    principalPage({ "GET /health": signInHealth(areas) });
    const card = await lastUsed();
    expect(within(card).getByText("Unknown")).toBeVisible();
    await waitFor(() => expect(card).toHaveTextContent(reason));
  });

  it("says it cannot tell when the coverage cannot be loaded", async () => {
    principalPage({ "GET /health": healthDown });
    const card = await lastUsed();
    await waitFor(() =>
      expect(card).toHaveTextContent("Ilune could not load which areas were read."),
    );
  });

  it("says Ilune reads no use from an integration without a usage area", async () => {
    principalPage({
      "GET /integrations": [entraWithGrants],
      "GET /health": signInHealth([appsRead]),
    });
    const card = await lastUsed();
    await waitFor(() =>
      expect(card).toHaveTextContent("Ilune does not read last use from Microsoft Entra ID."),
    );
  });

  it("does not ask for a permission that only shows the use of tokens", async () => {
    const tokens = {
      id: "token_usage",
      required: false,
      permissions: ["Read tokens"],
      produces: ["usage"],
    };
    principalPage({
      "GET /integrations": [{ ...entraWithGrants, units: [...entraWithGrants.units, tokens] }],
      "GET /health": signInHealth([
        appsRead,
        { area: "token_usage", read: false, reasons: ["permission_missing"] },
      ]),
    });
    const card = await lastUsed();
    await waitFor(() =>
      expect(card).toHaveTextContent("Ilune does not read last use from Microsoft Entra ID."),
    );
    expect(card).not.toHaveTextContent("Read tokens");
  });

  it("says Ilune reads no use for a kind that does not sign in", async () => {
    principalPage({}, "entra.application");
    expect(await lastUsed()).toHaveTextContent(
      "Ilune does not read last use for app registrations.",
    );
  });

  it("gives no reason for a use that was measured and not found", async () => {
    const summary = { ...appSummary, usage: { known: true } };
    principalPage({
      [`GET /identities/${APP}`]: { ...appRoutes[`GET /identities/${APP}`], summaries: [summary] },
    });
    const card = await lastUsed();
    expect(card).toHaveTextContent("No use in window");
    expect(card).not.toHaveTextContent("Unknown");
  });
});

const card = async (label: string) =>
  (await screen.findByText(label)).closest(".ocard") as HTMLElement;

const holding = (count: number, permissionsRead: boolean) => {
  const outgoing = count === 0 ? [] : appRoutes[`GET /objects/${APP}`].outgoing;
  const summary = { ...principal, grants: { count, privileged: count } };
  renderApp(`/identities/${APP}`, {
    controlPlane: controlPlane({
      ...appRoutes,
      "GET /integrations": [entraWithGrants],
      "GET /health": tenantHealth(permissionsRead),
      [`GET /identities/${APP}`]: {
        ...appRoutes[`GET /identities/${APP}`],
        summaries: [summary],
      },
      [`GET /objects/${APP}`]: { ...appRoutes[`GET /objects/${APP}`], outgoing },
    }),
  });
};

describe("numbers of an identity whose areas were not all read", () => {
  it("shows none for an app registration, which holds no grants", async () => {
    renderApp(`/identities/${APP}?tab=access`, {
      controlPlane: controlPlane({
        ...appRoutes,
        "GET /integrations": [entraWithGrants],
        "GET /health": tenantHealth(false),
        [`GET /objects/${APP}`]: { ...appRoutes[`GET /objects/${APP}`], outgoing: [] },
      }),
    });
    expect(await screen.findByText("No access recorded.")).toBeVisible();
    expect(screen.queryByText(/may be incomplete/)).toBeNull();
  });

  it("says at least how many grants it holds, and which areas were not read", async () => {
    holding(1, false);
    const grants = await card("Permissions and roles");
    await waitFor(() => expect(grants).toHaveTextContent("At least 1At least 1 privileged"));
    expect(grants).toHaveTextContent("Not read completely: App permissions in contoso tenant.");
    expect(screen.getByRole("tab", { name: "Access (at least 1)" })).toBeVisible();
  });

  it("never shows zero for grants it did not read", async () => {
    holding(0, false);
    const grants = await card("Permissions and roles");
    await waitFor(() => expect(within(grants).getByText("Unknown")).toBeVisible());
    expect(within(grants).queryByText("0")).toBeNull();
    expect(screen.getByRole("tab", { name: "Access" })).toBeVisible();
  });

  it("shows the number alone once every area was read", async () => {
    holding(1, true);
    const grants = await card("Permissions and roles");
    await waitFor(() => expect(grants).toHaveTextContent("11 privileged"));
    expect(grants).not.toHaveTextContent("At least");
    expect(screen.getByRole("tab", { name: "Access (1)" })).toBeVisible();
  });

  it.each([
    [1, "At least 1 credential"],
    [0, "Unknown"],
  ])("says so for %i credentials of an unverified record", async (count, text) => {
    const summary = { ...appSummary, unverified: true, credentials: { count } };
    principalPage({
      [`GET /identities/${APP}`]: { ...appRoutes[`GET /identities/${APP}`], summaries: [summary] },
    });
    expect(await card("Credentials")).toHaveTextContent(text);
  });
});

const entry = async (effective_access: unknown[]) => {
  const detail = entryRoutes[`GET /identities/${SECRET}`];
  renderApp(`/identities/${SECRET}`, {
    controlPlane: controlPlane({
      ...entryRoutes,
      [`GET /identities/${SECRET}`]: {
        ...detail,
        inherited_access_unread: true,
        effective_access,
      },
    }),
  });
  return card("Has access");
};

describe("the access to an entry whose inherited access was not read", () => {
  it("says at least how many have access", async () => {
    const access = entryRoutes[`GET /identities/${SECRET}`].effective_access;
    expect(await entry(access)).toHaveTextContent(`At least ${access.length}`);
  });

  it("never shows zero", async () => {
    expect(within(await entry([])).getByText("Unknown")).toBeVisible();
  });
});

describe("the graph's empty boxes when access was not all read", () => {
  it("does not say an identity has no access", async () => {
    renderApp(`/identities/${APP}?tab=graph`, { controlPlane: withGrants([]) });
    expect(await screen.findByRole("button", { name: /^Access: Unknown/ })).toBeVisible();
  });

  it("does not say nobody has access to an entry whose inherited access was not read", async () => {
    const detail = entryRoutes[`GET /identities/${SECRET}`];
    renderApp(`/identities/${SECRET}?tab=graph`, {
      controlPlane: controlPlane({
        ...entryRoutes,
        [`GET /identities/${SECRET}`]: {
          ...detail,
          inherited_access_unread: true,
          effective_access: [],
        },
      }),
    });
    expect(await screen.findByRole("button", { name: /^Has access: Unknown/ })).toBeVisible();
  });
});

describe("the graph of an unverified storage account", () => {
  it("does not count its shared keys as all of them", async () => {
    const detail = accountRoutes[`GET /identities/${ACCOUNT}`];
    renderApp(`/identities/${ACCOUNT}?tab=graph`, {
      controlPlane: controlPlane({
        ...accountRoutes,
        [`GET /identities/${ACCOUNT}`]: {
          ...detail,
          summaries: [{ ...accountSummary, unverified: true }],
        },
      }),
    });
    expect(await screen.findByText("At least 1 key")).toBeVisible();
  });
});

const overviewCard = async (label: string) =>
  (await screen.findByText(label)).closest(".ocard") as HTMLElement;

/** The service principal's page with grants of which none is privileged, or with no credential. */
function principalShowing(tab: string, summary: object, permissionsRead = false) {
  renderApp(`/identities/${APP}?tab=${tab}`, {
    controlPlane: controlPlane({
      ...principalRoutes,
      "GET /integrations": [entraWithGrants],
      "GET /health": tenantHealth(permissionsRead),
      [`GET /identities/${APP}`]: {
        ...principalRoutes[`GET /identities/${APP}`],
        summaries: [{ ...principal, ...summary }],
        credentials: [],
      },
    }),
  });
}

describe("what was not read is not shown as absent", () => {
  it("says the privileged count is unknown when the grants read hold none", async () => {
    principalShowing("overview", { grants: { count: 3, privileged: 0 } });
    const box = await overviewCard("Permissions and roles");
    await waitFor(() => expect(box).toHaveTextContent("At least 3Privileged: unknown"));
  });

  it("says nothing about privilege once every grant area was read", async () => {
    principalShowing("overview", { grants: { count: 3, privileged: 0 } }, true);
    const box = await overviewCard("Permissions and roles");
    await waitFor(() => expect(within(box).getByText("3")).toBeVisible());
    expect(box).not.toHaveTextContent("rivileged: unknown");
  });

  it.each([
    [false, true],
    [true, false],
  ])("marks a graph with grants when areas were read: %s", async (read, marked) => {
    principalShowing("graph", {}, read);
    expect(await screen.findByRole("button", { name: /Directory.ReadWrite.All/ })).toBeVisible();
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: /^More access: Unknown/ }) !== null).toBe(marked),
    );
  });

  it("does not say an unverified identity has no credential", async () => {
    principalShowing("graph", { unverified: true, credentials: { count: 0 } });
    expect(await screen.findByRole("button", { name: /^Credentials: Unknown/ })).toBeVisible();
    await userEvent.click(screen.getByRole("tab", { name: "Credentials" }));
    expect(screen.getByText(/so there may be credentials/)).toBeVisible();
    expect(screen.queryByText("No credentials recorded.")).toBeNull();
  });

  it("does not suggest that a managed identity may hold one", async () => {
    principalShowing("credentials", {
      unverified: true,
      credentials: { count: 0 },
      kind: "entra.managed_identity",
    });
    expect(await screen.findByText("No credentials recorded.")).toBeVisible();
  });
});

describe("the overview of an unverified storage account with no key recorded", () => {
  it("does not say that no shared key is recorded", async () => {
    const detail = accountRoutes[`GET /identities/${ACCOUNT}`];
    renderApp(`/identities/${ACCOUNT}`, {
      controlPlane: controlPlane({
        ...accountRoutes,
        [`GET /identities/${ACCOUNT}`]: {
          ...detail,
          summaries: [{ ...accountSummary, unverified: true }],
          credentials: [],
        },
      }),
    });
    const ways = (await screen.findByRole("heading", { name: "Ways in" })).closest("section");
    expect(ways).toHaveTextContent("Shared keysUnknown");
    expect(ways).not.toHaveTextContent("None recorded");
  });
});

describe("the tabs while the record's relationships did not load", () => {
  it("shows no zero for credentials", async () => {
    renderApp(`/identities/${APP}`, {
      controlPlane: controlPlane({
        ...appRoutes,
        [`GET /identities/${APP}`]: { ...appRoutes[`GET /identities/${APP}`], credentials: [] },
        [`GET /objects/${APP}`]: () => ({ status: 503, body: { title: "Unavailable" } }),
      }),
    });
    expect(await screen.findByRole("tab", { name: "Credentials" })).toBeVisible();
    expect(screen.queryByRole("tab", { name: "Credentials (0)" })).toBeNull();
  });
});

describe("how many have access to an entry whose inherited access was not read", () => {
  it.each([
    ["counts only what the latest scan read", [true, false], "At least 1"],
    ["is unknown when all of it is from an earlier read", [true, true], "Unknown"],
  ])("%s", async (_, earlier, shown) => {
    const detail = entryRoutes[`GET /identities/${SECRET}`];
    renderApp(`/identities/${SECRET}`, {
      controlPlane: controlPlane({
        ...entryRoutes,
        [`GET /identities/${SECRET}`]: {
          ...detail,
          inherited_access_unread: true,
          effective_access: detail.effective_access.map((access, n) => ({
            ...access,
            earlier_read: earlier[n],
          })),
        },
      }),
    });
    expect(await overviewCard("Has access")).toHaveTextContent(`${shown}Has access`);
  });

  it("marks the graph as possibly short beside the grantees it lists", async () => {
    const detail = entryRoutes[`GET /identities/${SECRET}`];
    renderApp(`/identities/${SECRET}?tab=graph`, {
      controlPlane: controlPlane({
        ...entryRoutes,
        [`GET /identities/${SECRET}`]: {
          ...detail,
          inherited_access_unread: true,
          effective_access: detail.effective_access.map((access, n) => ({
            ...access,
            earlier_read: n === 0,
          })),
        },
      }),
    });
    expect(await screen.findByRole("button", { name: /^More access: Unknown/ })).toBeVisible();
    expect(screen.getByRole("button", { name: /billing-api/ })).toHaveTextContent(
      "Key Vault Secrets User, from an earlier read",
    );
    expect(screen.getAllByText(/from an earlier read/)).toHaveLength(1);
  });
});
