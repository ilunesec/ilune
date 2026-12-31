import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const SOURCE = "11111111-1111-4111-8111-111111111111";
const CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e";
const TENANT = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

const integration = (id: string, name: string) => ({
  id,
  display_name: name,
  version: "1.0.0",
  settings: [{ name: "tenant_id", help: "the tenant ID", required: true }],
  units: [],
});

/** What a release lists. */
const INTEGRATIONS = [
  integration("azure", "Microsoft Azure"),
  integration("entra", "Microsoft Entra ID"),
];

const entraSource = { id: SOURCE, name: "contoso", integration: "entra", config: {} };

type Overrides = Record<string, Parameters<typeof fakeControlPlane>[0][string]>;

function plane(overrides: Overrides = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: { kind: "user", name: "Priya Nair", role: "operator" } },
    "GET /integrations": { status: 200, body: INTEGRATIONS },
    "GET /sources": { status: 200, body: [] },
    "GET /scanners": { status: 200, body: [] },
    "POST /sources": { status: 201, body: { ...entraSource, integration: "azure" } },
    [`GET /sources/${SOURCE}`]: { status: 200, body: { ...entraSource, integration: "azure" } },
    [`GET /sources/${SOURCE}/scanner-entry`]: {
      status: 200,
      body: { credential_type: "client_certificate", credential_types: [], entry: "contoso:\n" },
    },
    ...overrides,
  });
}

const PATH = "/sources/new/azure";
const WITH_A_SOURCE = { "GET /sources": { status: 200, body: [entraSource] } };
const choice = (name: RegExp) => screen.findByRole("radio", { name });
const subscriptions = () => screen.getByLabelText("Subscription IDs (optional)");
const next = () => screen.getByRole("button", { name: "Next: connect a scanner" });

/** Pasted, because typing two IDs one key at a time takes most of a test's time. */
async function enter(field: HTMLElement, value: string) {
  await userEvent.click(field);
  await userEvent.paste(value);
}

async function fillIn() {
  await enter(await screen.findByLabelText("Source name"), "contoso-azure");
  await enter(screen.getByLabelText("Application (client) ID"), CLIENT);
  await enter(screen.getByLabelText("Directory (tenant) ID"), TENANT);
}

describe("the Azure setup page", () => {
  it("registers a new application when nothing is set up yet", async () => {
    renderApp(PATH, { controlPlane: plane() });
    expect(await choice(/Register a new application/)).toBeChecked();
    const roles = screen.getByRole("region", { name: "Required roles" });
    expect(roles).toHaveTextContent("Application Administrator: register the application");
    expect(roles).toHaveTextContent("Owner or User Access Administrator");
    expect(screen.getByText("New registration")).toBeVisible();
    expect(screen.getByText(/-keyout ilune-contoso-azure\.pem/)).toBeVisible();
    expect(screen.queryByText("API permissions")).toBeNull();
  });

  it("preselects the existing application once a source is set up", async () => {
    renderApp(PATH, { controlPlane: plane(WITH_A_SOURCE) });
    expect(await choice(/Use an existing application/)).toBeChecked();
    expect(screen.getByRole("region", { name: "Required roles" })).not.toHaveTextContent(
      "Application Administrator: register",
    );
    expect(screen.getByText(/No changes are needed/)).toBeVisible();
    expect(screen.queryByText("New registration")).toBeNull();
    expect(screen.queryByText(/The scanner needs it next/)).toBeNull();
    // A new credential is an option in a closed section.
    const section = screen.getByText("Create a new certificate instead").closest("details");
    expect(section).not.toHaveAttribute("open");
    expect(screen.getByText(/-keyout/)).not.toBeVisible();
  });

  it("lets the person register a new application anyway", async () => {
    renderApp(PATH, { controlPlane: plane(WITH_A_SOURCE) });
    await userEvent.click(await choice(/Register a new application/));
    expect(screen.getByText("New registration")).toBeVisible();
  });

  it("gives the steps for the two roles and for access policies", async () => {
    renderApp(PATH, { controlPlane: plane(WITH_A_SOURCE) });
    const table = await screen.findByRole("table");
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((row) => row.textContent)).toEqual([
      expect.stringMatching(/^Reader.*Required$/),
      expect.stringMatching(/^Key Vault Reader.*Optional$/),
    ]);
    expect(screen.getByText("Access control (IAM)")).toBeVisible();
    expect(screen.getByText(/is not listed until you search/)).toBeVisible();
    const policies = screen.getByText("Key vaults that use access policies").closest("details");
    expect(policies).not.toHaveAttribute("open");
    expect(policies).toHaveTextContent("Do not select Get for secrets.");
  });
});

describe("the Azure form", () => {
  it("creates the source with the subscriptions, then asks for a scanner", async () => {
    const control = plane();
    renderApp(PATH, { controlPlane: control });
    await fillIn();
    await enter(subscriptions(), `${CLIENT}, ${TENANT}`);
    await userEvent.click(next());
    // The steps come last: until they load, the page has another heading with the same text.
    await screen.findByRole("group", { name: "Where will the scanner run?" });
    expect(screen.getByRole("heading", { name: "Connect a scanner" })).toBeVisible();
    const post = control.requests.find((request) => request.method === "POST");
    expect(await post?.json()).toEqual({
      name: "contoso-azure",
      integration: "azure",
      config: { tenant_id: TENANT, subscriptions: `${CLIENT}, ${TENANT}` },
      environment: "production",
    });
  });

  it("takes more subscriptions than a name could hold", async () => {
    const many = Array.from({ length: 8 }, () => CLIENT).join(", ");
    renderApp(PATH, { controlPlane: plane() });
    await fillIn();
    await enter(subscriptions(), many);
    expect(subscriptions()).toHaveValue(many);
  });

  it("leaves empty subscriptions out, which means every one", async () => {
    const control = plane();
    renderApp(PATH, { controlPlane: control });
    await fillIn();
    await userEvent.click(next());
    await screen.findByRole("heading", { name: "Connect a scanner" });
    const post = control.requests.find((request) => request.method === "POST");
    expect(await post?.json()).toHaveProperty("config", { tenant_id: TENANT });
  });

  it("refuses a subscription that is not an ID, on its field", async () => {
    const control = plane();
    renderApp(PATH, { controlPlane: control });
    await fillIn();
    await enter(subscriptions(), "sub-one");
    await userEvent.click(next());
    expect(subscriptions()).toHaveAccessibleDescription(/Enter valid subscription IDs/);
    expect(subscriptions()).toHaveFocus();
    expect(control.requests.some((request) => request.method === "POST")).toBe(false);
  });

  it("shows the control plane's refusal of the subscriptions on their field", async () => {
    const detail = "subscriptions lists one that Ilune cannot use";
    renderApp(PATH, {
      controlPlane: plane({
        "POST /sources": {
          status: 400,
          body: {
            title: "Bad request",
            status: 400,
            detail,
            errors: [{ field: "subscriptions", detail }],
          },
        },
      }),
    });
    await fillIn();
    await userEvent.click(next());
    expect(await screen.findByText(detail)).toBeVisible();
    expect(subscriptions()).toHaveAttribute("aria-invalid", "true");
  });

  it("waits for the sources before it preselects", async () => {
    renderApp(PATH, {
      controlPlane: plane({ "GET /sources": () => new Promise<never>(() => undefined) }),
    });
    expect(await screen.findByText("Loading the sources…")).toBeVisible();
    expect(screen.queryByRole("radio")).toBeNull();
  });
});
