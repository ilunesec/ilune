import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const ID = "11111111-1111-4111-8111-111111111111";

const unit = (id: string, permissions: string[]) => ({
  id,
  instance: "tenant",
  required: false,
  permissions,
  produces: ["identity"],
});

const entra = {
  id: "entra",
  display_name: "Microsoft Entra ID",
  version: "1.0.0",
  settings: [],
  units: [
    unit("applications", ["Application.Read.All"]),
    unit("sign_in_activity", ["AuditLog.Read.All", "Application.Read.All"]),
    unit("agent_blueprints", ["AgentIdentityBlueprint.Read.All", "AgentIdentity.Read.All"]),
  ],
};

const azure = {
  id: "azure",
  display_name: "Microsoft Azure",
  version: "1.0.0",
  settings: [],
  units: [
    unit("subscriptions", ["Reader"]),
    unit("secrets", ["Key Vault Reader (RBAC vaults)"]),
    unit("keys", ["Key Vault Reader (RBAC vaults)"]),
  ],
};

/** An area of each key vault, with the two ways to be allowed to read it. */
const vaultUnit = (id: string, policy: string) => ({
  ...unit(id, [
    "Key Vault Reader (RBAC vaults)",
    `${policy} in an access policy (access policy vaults)`,
  ]),
  instance: "vault",
});

const read = (area: string) => ({ area, read: true, run_id: "r1", reasons: [] });
const unread = (area: string, reason = "permission_missing") => ({
  area,
  read: false,
  reasons: [reason],
});
const skipped = (name: string, reason: string) => ({
  unit: name,
  status: "skipped",
  reason,
  reconciliation: "unit_not_complete",
  absent: 0,
});

function render(integration: string, areas: object[], units: object[] = [], list = [azure, entra]) {
  const source = {
    id: ID,
    name: "contoso",
    integration,
    config: {},
    enabled: true,
    created_at: "2026-11-01T08:00:00Z",
    schedule: { enabled: false, interval_hours: 24 },
  };
  const health = {
    id: ID,
    name: "contoso",
    integration,
    latest_run: { id: "r1", state: "partial", finished_at: "2026-11-14T06:00:00Z" },
    units_not_complete: units,
    held_units: [],
    expired_credentials: 0,
    expiring_credentials: 0,
    areas,
  };
  renderApp(`/sources/${ID}`, {
    controlPlane: fakeControlPlane({
      "GET /me": { status: 200, body: { kind: "user", name: "Tom Becker", role: "viewer" } },
      "GET /sources": { status: 200, body: [source] },
      [`GET /sources/${ID}`]: { status: 200, body: source },
      "GET /scanners": { status: 200, body: [] },
      "GET /integrations": { status: 200, body: list },
      "GET /health": {
        status: 200,
        body: { database: {}, scheduler: {}, api_tokens: {}, sources: [health] },
      },
      "GET /identities/facets": { status: 200, body: { total: 0 } },
      "GET /runs": { status: 200, body: { runs: [] } },
    }),
  });
}

const areas = async () => {
  const heading = await screen.findByRole("heading", { name: "Areas" });
  return within(heading.closest("section") as HTMLElement);
};

describe("a source's unread areas", () => {
  it("names the permission that no read area needs too", async () => {
    render("entra", [read("applications"), unread("sign_in_activity")]);
    const block = await areas();
    expect(await block.findByText(/To see this, grant AuditLog\.Read\.All\./)).toHaveTextContent(
      "The tenant also needs Microsoft Entra ID P1 or P2. Then scan again.",
    );
    expect(block.queryByText(/grant Application\.Read\.All/)).toBeNull();
  });

  it("does not say which is missing while several are left", async () => {
    render("entra", [read("applications"), unread("agent_blueprints")]);
    expect(await (await areas()).findByText(/Grant the ones that are missing\./)).toHaveTextContent(
      "Ilune needs AgentIdentityBlueprint.Read.All and AgentIdentity.Read.All.",
    );
  });

  // A key vault takes a role or an access policy, so its permissions are alternatives. Reading
  // one area does not show which of them is granted.
  it.each([
    ["secrets", "secrets/list"],
    ["keys", "keys/list and keys/get"],
  ])("offers either permission for unread %s, by the key vault", async (area, policy) => {
    const units = [vaultUnit("certificates", "certificates/list"), vaultUnit(area, policy)];
    render("azure", [read("certificates"), unread(area)], [], [{ ...azure, units }]);
    expect(await (await areas()).findByText(/depending on the key vault/)).toHaveTextContent(
      `To see this, Ilune needs Key Vault Reader (RBAC vaults) or ${policy} in an access policy ` +
        "(access policy vaults), depending on the key vault. Then scan again.",
    );
  });

  it("points to the documentation when it cannot name one", async () => {
    render("entra", [unread("applications")], [], []);
    expect(
      await (await areas()).findByText(/the source's documentation lists for this area/),
    ).toBeVisible();
  });

  it("names each key vault that was not read, and what to check", async () => {
    render(
      "azure",
      [read("subscriptions"), unread("secrets"), unread("keys")],
      [
        skipped("secrets/kv-payments", "permission_missing"),
        skipped("keys/kv-payments", "permission_missing"),
        skipped("keys/kv-build", "unreachable"),
      ],
    );
    const block = await areas();
    expect(
      await block.findByText("Key vaults that were not read: kv-payments, kv-build."),
    ).toBeVisible();
    expect(block.getByText(/firewalls allow the scanner/)).toBeVisible();
  });

  it("gives no advice about access for a vault that was only throttled", async () => {
    render("azure", [unread("secrets", "throttled")], [skipped("secrets/kv-a", "throttled")]);
    const block = await areas();
    expect(await block.findByText("Key vaults that were not read: kv-a.")).toBeVisible();
    expect(block.queryByText(/firewalls allow/)).toBeNull();
  });
});
