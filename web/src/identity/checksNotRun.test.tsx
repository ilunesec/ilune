import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const TENANT = "11111111-1111-4111-8111-111111111111";
const ID = "aaaaaaaa-0000-4000-8000-000000000001";
const NOT_RUN = "Nothing flagged, some checks not run";
const USE = "Whether it was used in the last 90 days";
const PRIVILEGED = "Whether it is privileged and unused";
const THIRD_PARTY = "Whether it is a third-party app with privileged access";
const EVERY = "Whether anything changed since the last complete scan";

const identity = {
  object_id: ID,
  source_id: TENANT,
  record_type: "identity",
  key: "entra-object:billing",
  kind: "entra.service_principal",
  display_name: "billing-api",
  category: "workload",
  origin: "internal",
  agent: false,
  presence: "present",
  unverified: false,
  last_seen_at: "2026-11-03T08:00:00Z",
  owners: [] as object[],
  owner_state: "not_recorded",
  credentials: { count: 0 },
  grants: { count: 0, privileged: 0 },
  usage: { known: false } as object,
  use: "not_measured",
  issues: { severity: "none", count: 0, new: 0, checks: [] as string[] },
};

const unit = (id: string, produces: string[], permissions: string[]) => ({
  id,
  instance: "tenant",
  required: true,
  produces,
  permissions,
});

const entra = {
  id: "entra",
  display_name: "Microsoft Entra ID",
  version: "1",
  settings: [],
  units: [
    unit("service_principals", ["identity"], ["Application.Read.All"]),
    unit("sign_in_activity", ["usage"], ["AuditLog.Read.All", "Application.Read.All"]),
    unit(
      "directory_roles",
      ["relationship"],
      ["RoleManagement.Read.Directory", "Application.Read.All"],
    ),
  ],
};

const area = (id: string, read: boolean, ...reasons: string[]) => ({ area: id, read, reasons });
const principals = area("service_principals", true);
const signIns = area("sign_in_activity", true);
const roles = area("directory_roles", true);

const reply = (body: unknown) => ({ status: 200, body });

interface Page {
  summary?: Partial<typeof identity>;
  areas?: object[];
  findings?: object[];
  unit?: string;
  health?: { status: number; body?: unknown };
  /** More sources than the identity's own, and the settings of its own. */
  sources?: object[];
  config?: object;
  tab?: string;
  /** As the owners endpoint lists them. */
  owners?: object[];
}

/** The identity's source, after any others. */
function sourceList({ sources, config }: Page) {
  return [
    ...(sources ?? []),
    {
      id: TENANT,
      name: "contoso tenant",
      integration: "entra",
      config: config ?? {},
      enabled: true,
      created_at: "2026-10-01T00:00:00Z",
    },
  ];
}

function page(options: Page) {
  const summary = { ...identity, ...options.summary };
  const source = {
    id: TENANT,
    name: "contoso tenant",
    integration: "entra",
    latest_run: { id: "r", state: "partial", finished_at: "2026-11-03T08:00:00Z" },
    units_not_complete: [],
    held_units: [],
    expired_credentials: 0,
    expiring_credentials: 0,
    areas: options.areas ?? [principals, signIns, roles],
  };
  renderApp(`/identities/${ID}${options.tab === undefined ? "" : `?tab=${options.tab}`}`, {
    controlPlane: fakeControlPlane({
      "GET /me": reply({ kind: "user", name: "Priya Nair", role: "operator" }),
      "GET /sources": reply(sourceList(options)),
      "GET /integrations": reply([entra]),
      "GET /health":
        options.health ?? reply({ database: {}, scheduler: {}, api_tokens: {}, sources: [source] }),
      [`GET /identities/${ID}`]: reply({
        object_id: ID,
        key: summary.key,
        summaries: [summary],
        credentials: [],
        findings: options.findings ?? [],
      }),
      [`GET /objects/${ID}`]: reply({
        object_id: ID,
        key: summary.key,
        records: [
          {
            source_id: TENANT,
            type: "identity",
            kind: summary.kind,
            key: summary.key,
            unit: options.unit ?? "service_principals/tenant",
            content: {},
          },
        ],
        outgoing: [],
        incoming: [],
      }),
      [`GET /objects/${ID}/owners`]: reply(options.owners ?? []),
      "GET /events": reply({ events: [] }),
    }),
  });
}

/** The lines under "Checks not run", as label and reason. */
async function lines(): Promise<string[]> {
  const heading = await screen.findByRole("heading", { name: "Checks not run" });
  const section = heading.closest("section") as HTMLElement;
  return within(section)
    .getAllByRole("listitem")
    .map((item) => item.textContent ?? "");
}

const usedToday = { usage: { known: true, last_used_at: new Date().toISOString() }, use: "recent" };
const stale = {
  usage: { known: true },
  use: "stale",
  issues: { severity: "medium", count: 1, new: 0, checks: ["stale"] },
};

describe("an identity with nothing flagged and every check run", () => {
  it("says nothing was flagged", async () => {
    page({ summary: usedToday, tab: "issues" });
    expect(await screen.findByText("Nothing flagged in the last scan.")).toBeVisible();
    expect(screen.getByText("Nothing flagged")).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Checks not run" })).toBeNull();
  });

  it("does not list a use check for a kind whose use Ilune never reads", async () => {
    page({ summary: { kind: "entra.application" }, tab: "issues" });
    expect(await screen.findByText("Nothing flagged in the last scan.")).toBeVisible();
  });
});

describe("why the use check did not run", () => {
  it.each([
    [
      "a permission to grant",
      [principals, area("sign_in_activity", false, "permission_missing"), roles],
      "To run this check, grant AuditLog.Read.All. The tenant also needs Microsoft Entra ID P1",
    ],
    [
      "both permissions of an area",
      [area("sign_in_activity", false, "permission_missing")],
      "To run this check, Ilune needs AuditLog.Read.All and Application.Read.All. Grant the ones that are missing.",
    ],
    [
      "a license",
      [principals, area("sign_in_activity", false, "licence_required"), roles],
      "To run this check, the tenant needs Microsoft Entra ID P1 or P2.",
    ],
    [
      "an error that may pass",
      [principals, area("sign_in_activity", false, "throttled"), roles],
      "Sign-in activity was not read. The source kept limiting requests after Ilune's " +
        "retries ran out. The next scan tries again.",
    ],
    [
      "a source that did not answer",
      [principals, area("sign_in_activity", false, "unreachable"), roles],
      "Check that the source is running",
    ],
    ["no scan yet", [principals, roles], "No scan has read sign-in activity yet."],
    ["nothing to fix", [principals, signIns, roles], "The sign-in report has no entry for it."],
  ])("says %s", async (_, areas, reason) => {
    page({ areas, tab: "issues" });
    expect(await screen.findByText("Nothing flagged by the checks that ran.")).toBeVisible();
    await waitFor(async () => expect((await lines())[0]).toContain(reason));
    expect((await lines())[0]).toContain(USE);
    expect(screen.getByText(NOT_RUN)).toBeVisible();
  });
});

// The server judges a use only from an area that was once read completely.
describe("a last use from an area that was not read completely", () => {
  const partly = [principals, area("sign_in_activity", false, "throttled"), roles];
  const longAgo = { usage: { known: true, last_used_at: "2026-01-01T00:00:00Z" } };

  it("leaves both use checks open when the use is old", async () => {
    page({
      summary: { ...longAgo, grants: { count: 1, privileged: 1 } },
      areas: partly,
      tab: "issues",
    });
    await waitFor(async () =>
      expect(await lines()).toEqual([
        expect.stringContaining(`${USE}Sign-in activity was not read.`),
        expect.stringContaining(`${PRIVILEGED}Sign-in activity was not read.`),
      ]),
    );
    expect(screen.getByText(NOT_RUN)).toBeVisible();
  });

  it.each([
    ["the use is recent", usedToday],
    ["a stale finding exists", stale],
  ])("leaves no use check open when %s", async (_, summary) => {
    page({ summary, areas: partly, tab: "issues" });
    expect(await screen.findByRole("tab", { name: /Findings/ })).toBeVisible();
    await waitFor(() => expect(screen.queryByText("Loading…")).toBeNull());
    expect(screen.queryByText(USE)).toBeNull();
    expect(screen.queryByText(PRIVILEGED)).toBeNull();
  });
});

const rolesUnread = [principals, signIns, area("directory_roles", false, "permission_missing")];

describe("the privileged checks when a grant area was not read", () => {
  it("lists privileged and unused, with the permission to grant", async () => {
    page({ summary: stale, areas: rolesUnread, tab: "issues" });
    await waitFor(async () =>
      expect(await lines()).toEqual([
        `${PRIVILEGED}To run this check, grant RoleManagement.Read.Directory.`,
      ]),
    );
  });

  it("lists the third-party app check even for an identity used recently", async () => {
    page({ summary: { ...usedToday, origin: "third_party" }, areas: rolesUnread, tab: "issues" });
    await waitFor(async () =>
      expect(await lines()).toEqual([expect.stringContaining(THIRD_PARTY)]),
    );
  });

  it("is settled for an identity used recently", async () => {
    page({ summary: usedToday, areas: rolesUnread, tab: "issues" });
    expect(await screen.findByText("Nothing flagged in the last scan.")).toBeVisible();
    await waitFor(() => expect(screen.getByText("Nothing flagged")).toBeVisible());
  });

  it("also lists it for a privileged identity whose use is unknown", async () => {
    page({
      summary: { grants: { count: 1, privileged: 1 } },
      areas: [principals, roles],
      tab: "issues",
    });
    await waitFor(async () =>
      expect(await lines()).toEqual([
        expect.stringContaining(USE),
        `${PRIVILEGED}No scan has read sign-in activity yet.`,
      ]),
    );
  });
});

describe("a record the last scan did not verify", () => {
  it("has one line for every check, with why its area was not read", async () => {
    page({
      summary: { unverified: true },
      areas: [area("service_principals", false, "throttled"), signIns, roles],
      tab: "issues",
    });
    await waitFor(async () =>
      expect(await lines()).toEqual([
        expect.stringContaining(`${EVERY}Service principals was not read. The source kept`),
      ]),
    );
    expect(screen.getByText(NOT_RUN)).toBeVisible();
  });
});

describe("checks not run beside findings", () => {
  it("lists them under the findings, and keeps the severity heading", async () => {
    page({
      summary: {
        issues: { severity: "high", count: 1, new: 0, checks: ["credential_expired"] },
      },
      findings: [
        {
          id: "f1",
          check: "credential_expired",
          severity: "high",
          object_key: "entra-cred:1",
          records: [{ record_type: "credential", key: "entra-cred:1" }],
          first_seen: "2026-10-20T00:00:00Z",
          last_seen: "2026-11-03T00:00:00Z",
        },
      ],
      areas: [principals, roles],
      tab: "issues",
    });
    await waitFor(async () => expect(await lines()).toHaveLength(1));
    expect(screen.getByText("High: 1 finding")).toBeVisible();
    expect(screen.queryByText("Nothing flagged by the checks that ran.")).toBeNull();
  });
});

describe("when the coverage cannot be loaded", () => {
  it("does not say every check ran", async () => {
    page({ summary: usedToday, health: { status: 503 }, tab: "issues" });
    await waitFor(async () =>
      expect(await lines()).toEqual([
        expect.stringContaining("Ilune could not load which areas were read."),
      ]),
    );
    expect(screen.getByText(NOT_RUN)).toBeVisible();
  });
});

describe("the graph of an identity with checks not run", () => {
  it("says some checks were not run instead of no findings", async () => {
    page({ areas: [principals, roles], tab: "graph" });
    const self = await screen.findByRole("button", { name: /billing-api/ });
    self.click();
    expect(await screen.findByText(NOT_RUN, { selector: "dd" })).toBeVisible();
  });
});

const owner = (account_state?: string, ref_kind = "human") => ({
  key: `entra-object:${ref_kind}-${account_state ?? "unstated"}`,
  ref_kind,
  ...(account_state === undefined ? {} : { account_state }),
});
const OWNER = "Whether an owner's account is disabled";

describe("the owner check when Ilune did not read an owner's account state", () => {
  it.each(["entra.service_principal", "entra.application"])(
    "is listed for a %s with the permission to grant",
    async (kind) => {
      page({ summary: { ...usedToday, kind, owners: [owner()] }, tab: "issues" });
      await waitFor(async () =>
        expect(await lines()).toEqual([
          `${OWNER}Ilune did not read whether the owner's account is enabled. ` +
            "To run this check, grant User.Read.All.",
        ]),
      );
      expect(screen.getByText(NOT_RUN)).toBeVisible();
    },
  );

  it("is listed when the other owner is disabled", async () => {
    page({ summary: { ...usedToday, owners: [owner("disabled"), owner()] }, tab: "issues" });
    await waitFor(async () => expect(await lines()).toEqual([expect.stringContaining(OWNER)]));
  });

  it.each([
    ["another owner is enabled", { owners: [owner("enabled"), owner()] }],
    ["the owner is a group", { owners: [owner(undefined, "group")] }],
    ["the state was read", { owners: [owner("disabled")] }],
    [
      "it is already flagged",
      {
        owners: [owner()],
        issues: { severity: "high", count: 1, new: 0, checks: ["owner_disabled"] },
      },
    ],
  ])("is not listed when %s", async (_, changes) => {
    page({ summary: { ...usedToday, ...changes }, tab: "issues" });
    expect(await screen.findByRole("tab", { name: /Findings/ })).toBeVisible();
    await waitFor(() => expect(screen.queryByText("Loading…")).toBeNull());
    expect(screen.queryByText(OWNER)).toBeNull();
  });
});

// The server counts a privileged grant for a finding only once its area was read completely, so
// a count from a partly read area settles nothing.
describe("a privileged grant that no finding counts yet", () => {
  const privileged = { grants: { count: 1, privileged: 1 } };

  it("leaves the third-party app check open", async () => {
    page({
      summary: { ...usedToday, ...privileged, origin: "third_party" },
      areas: rolesUnread,
      tab: "issues",
    });
    await waitFor(async () =>
      expect(await lines()).toEqual([expect.stringContaining(THIRD_PARTY)]),
    );
  });

  it("leaves privileged and unused open for a stale identity", async () => {
    page({ summary: { ...stale, ...privileged }, areas: rolesUnread, tab: "issues" });
    await waitFor(async () => expect(await lines()).toEqual([expect.stringContaining(PRIVILEGED)]));
  });
});

describe("a stored entry when the coverage cannot be loaded", () => {
  it("has no check that needs it", async () => {
    page({
      summary: { record_type: "secret_entry", kind: "azure.key_vault_secret" },
      health: { status: 503 },
      tab: "issues",
    });
    expect(await screen.findByText("Nothing flagged in the last scan.")).toBeVisible();
    expect(screen.queryByText(NOT_RUN)).toBeNull();
  });
});

describe("an app registration beside a source Ilune cannot read the coverage of", () => {
  it("has no unknown check, because it holds no grants", async () => {
    page({
      summary: { kind: "entra.application" },
      sources: [{ id: "other", integration: "azure", config: { tenant_id: "t1" } }],
      config: { tenant_id: "t1" },
      tab: "issues",
    });
    expect(await screen.findByText("Nothing flagged in the last scan.")).toBeVisible();
    expect(screen.queryByText(NOT_RUN)).toBeNull();
  });
});

const listed = (changes: object) => ({
  key: "entra-object:ada",
  display_name: "Ada Obi",
  contact: "",
  ref_kind: "human",
  method: "source",
  ...changes,
});
const STATE_UNREAD =
  "Ilune did not read whether the account is enabled. To see this, grant User.Read.All.";

describe("an owner whose account state Ilune did not read", () => {
  it.each([
    ["a source", listed({})],
    ["an Operator", listed({ ref_kind: undefined, method: "manual" })],
  ])("says so in the owner row and on the graph, listed by %s", async (_, entry) => {
    page({ owners: [entry] });
    expect(await screen.findByText(`Account state unknown. ${STATE_UNREAD}`)).toBeVisible();
    await userEvent.click(screen.getByRole("tab", { name: "Graph" }));
    const box = await screen.findByRole("button", { name: /Ada Obi/ });
    expect(box).toHaveTextContent("Account state unknown");
    await userEvent.click(box);
    expect(screen.getByText(`Unknown. ${STATE_UNREAD}`)).toBeVisible();
  });

  it.each([
    ["the state was read", listed({ account_state: "enabled" })],
    ["the owner is a group", listed({ ref_kind: "group" })],
    ["the owner is not from Entra ID", listed({ key: "github-user:ada" })],
  ])("says nothing of it when %s", async (_, entry) => {
    page({ owners: [entry] });
    expect(await screen.findByText("Ada Obi", { exact: false })).toBeVisible();
    await waitFor(() => expect(screen.queryByText("Loading owners…")).toBeNull());
    expect(screen.queryByText(/Account state unknown/)).toBeNull();
  });
});
