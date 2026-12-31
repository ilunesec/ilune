import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const operator = { kind: "user", name: "Priya Nair", role: "operator" };
const SOURCE = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e";
const TENANT = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

const unit = (id: string, required: boolean, permissions: string[]) => ({
  id,
  instance: "tenant",
  required,
  permissions,
  produces: ["identity"],
});

const entra = {
  id: "entra",
  display_name: "Microsoft Entra ID",
  version: "1.0.0",
  settings: [{ name: "tenant_id", help: "the tenant ID", required: true }],
  units: [
    unit("sign_in_activity", false, ["AuditLog.Read.All", "Application.Read.All"]),
    unit("applications", true, ["Application.Read.All"]),
    unit("service_principals", true, ["Application.Read.All"]),
    unit("agent_blueprints", false, ["AgentIdentityBlueprint.Read.All"]),
  ],
};

/** What a release lists besides Entra ID. */
const azure = { ...entra, id: "azure", display_name: "Microsoft Azure", units: [] };

type Overrides = Record<string, Parameters<typeof fakeControlPlane>[0][string]>;

function plane(overrides: Overrides = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: operator },
    "GET /integrations": { status: 200, body: [azure, entra] },
    "GET /scanners": { status: 200, body: [] },
    "POST /sources": { status: 201, body: { id: SOURCE, name: "contoso", integration: "entra" } },
    [`GET /sources/${SOURCE}`]: {
      status: 200,
      body: { id: SOURCE, name: "contoso", integration: "entra", config: {}, enabled: true },
    },
    [`GET /sources/${SOURCE}/scanner-entry`]: {
      status: 200,
      body: { credential_type: "client_certificate", credential_types: [], entry: "contoso:\n" },
    },
    ...overrides,
  });
}

/** A refusal of POST /sources, as the control plane writes it. */
const refused = (errors: object[]) => ({
  "POST /sources": {
    status: 400,
    body: { title: "Bad request", status: 400, detail: "refused", errors },
  },
});

const PATH = "/sources/new/entra";
const nameField = () => screen.getByLabelText("Source name");
const clientField = () => screen.getByLabelText("Application (client) ID");
const tenantField = () => screen.getByLabelText("Directory (tenant) ID");
const next = () => screen.getByRole("button", { name: "Next: connect a scanner" });

/** Pasted, because typing two IDs one key at a time takes most of a test's time. */
async function enter(field: HTMLElement, value: string) {
  await userEvent.click(field);
  await userEvent.paste(value);
}

async function fillIn(name = "contoso", client = CLIENT, tenant = TENANT) {
  await enter(await screen.findByLabelText("Source name"), name);
  await enter(clientField(), client);
  await enter(tenantField(), tenant);
}

const posts = (control: ReturnType<typeof plane>) =>
  control.requests.filter((request) => request.method === "POST");

const rows = async () => {
  const table = await screen.findByRole("table");
  return within(table)
    .getAllByRole("row")
    .slice(1)
    .map((row) =>
      within(row)
        .getAllByRole("cell")
        .map((cell) => cell.textContent),
    );
};

describe("the Entra ID setup page", () => {
  it("says which clouds are not supported before the person starts", async () => {
    renderApp(PATH, { controlPlane: plane() });
    expect(await screen.findByText(/not Azure Government or Azure China/)).toBeVisible();
  });

  it("lists the roles that the person needs", async () => {
    renderApp(PATH, { controlPlane: plane() });
    const roles = await screen.findByRole("region", { name: "Required roles" });
    expect(roles).toHaveTextContent("Application Administrator: register the application");
    expect(roles).toHaveTextContent("Privileged Role Administrator: grant admin consent");
  });

  it("lists each permission once, required ones first, with all that it is used for", async () => {
    renderApp(PATH, { controlPlane: plane() });
    expect(await rows()).toEqual([
      ["Application.Read.All", "Sign-in activity, applications, service principals", "Required"],
      [
        "AuditLog.Read.All",
        "Sign-in activity. The tenant also needs Microsoft Entra ID P1 or P2.",
        "Optional",
      ],
      ["AgentIdentityBlueprint.Read.All", "Agent blueprints", "Optional"],
    ]);
    expect(screen.getByText(/Without an optional permission/)).toHaveTextContent(
      "You can grant optional permissions later",
    );
  });

  it("preselects a certificate and offers the other methods after it", async () => {
    renderApp(PATH, { controlPlane: plane() });
    const methods = await screen.findByRole("group", { name: "Authentication method" });
    const radios = within(methods).getAllByRole("radio");
    expect(radios.map((radio) => radio.getAttribute("value"))).toEqual([
      "client_certificate",
      "workload_identity",
      "client_secret",
    ]);
    expect(radios[0]).toBeChecked();
    expect(methods).toHaveTextContent("Not recommended for production.");
    expect(screen.getByText(/-keyout ilune-contoso-prod\.pem/)).toBeVisible();
    const keep = "Keep the .pem file with the private key. The scanner needs it next.";
    expect(screen.getByText(keep)).toBeVisible();
    expect(screen.getByText(/Enter the same name under Source name/)).toHaveTextContent(
      "the commands below use it",
    );
    await userEvent.type(nameField(), "fabrikam");
    expect(screen.getByText(/-keyout fabrikam\.pem/)).toBeVisible();
    // People copy the commands before they type the name, so the note names no file.
    expect(screen.getByText(keep)).toBeVisible();
    await userEvent.click(within(methods).getByRole("radio", { name: /federation/ }));
    expect(screen.getByRole("link", { name: "Add a federated credential" })).toHaveAttribute(
      "href",
      expect.stringContaining("learn.microsoft.com"),
    );
    expect(screen.queryByText(/-keyout/)).toBeNull();
    expect(screen.queryByText(/commands below/)).toBeNull();
  });

  it("keeps the certificate's subject within its 64 characters", async () => {
    const long = "a".repeat(70);
    renderApp(PATH, { controlPlane: plane() });
    await userEvent.type(await screen.findByLabelText("Source name"), long);
    const commands = screen.getByText(/-keyout/);
    expect(commands).toHaveTextContent(`/CN=${"a".repeat(64)}"`);
    expect(commands).toHaveTextContent(`-keyout ${long}.pem`);
  });

  it("never puts a name that the rule refuses into a command", async () => {
    renderApp(PATH, { controlPlane: plane() });
    await userEvent.type(await screen.findByLabelText("Source name"), "a; rm x");
    expect(screen.getByText(/-keyout ilune-contoso-prod\.pem/)).toBeVisible();
  });
});

describe("the Entra ID form", () => {
  it("creates one source however fast Next is clicked, and holds the fields", async () => {
    const control = plane({ "POST /sources": () => new Promise<never>(() => undefined) });
    renderApp(PATH, { controlPlane: control });
    await fillIn();
    await userEvent.dblClick(next());
    expect(await screen.findByRole("button", { name: "Creating…" })).toBeDisabled();
    expect(nameField()).toBeDisabled();
    expect(posts(control)).toHaveLength(1);
  });

  it("shows each empty field's problem below it, and sends nothing", async () => {
    const control = plane();
    renderApp(PATH, { controlPlane: control });
    await userEvent.click(await screen.findByRole("button", { name: "Next: connect a scanner" }));
    expect(nameField()).toHaveAccessibleDescription(/Enter a source name\./);
    expect(clientField()).toHaveAccessibleDescription(/Enter the application \(client\) ID\./);
    expect(tenantField()).toHaveAccessibleDescription(/Enter the directory \(tenant\) ID\./);
    expect(nameField()).toHaveFocus();
    expect(posts(control)).toHaveLength(0);
  });

  it("says what is wrong with a value, and drops that once the field is edited", async () => {
    renderApp(PATH, { controlPlane: plane() });
    await fillIn("-bad name", "1234", "contoso.onmicrosoft.com");
    await userEvent.click(next());
    expect(nameField()).toHaveAccessibleDescription(/Use only letters, numbers, hyphens/);
    expect(clientField()).toHaveAccessibleDescription(/Enter a valid application \(client\) ID/);
    expect(tenantField()).toHaveAccessibleDescription(/A domain name is not accepted\./);
    await userEvent.type(clientField(), "0");
    expect(clientField()).toHaveAttribute("aria-invalid", "false");
    expect(tenantField()).toHaveAttribute("aria-invalid", "true");
  });

  it("creates the source without a scanner, then asks for one", async () => {
    const control = plane();
    renderApp(PATH, { controlPlane: control });
    await fillIn();
    await userEvent.keyboard("{Enter}");
    // The steps come last: until they load, the page has another heading with the same text.
    await screen.findByRole("group", { name: "Where will the scanner run?" });
    expect(screen.getByRole("heading", { name: "Connect a scanner" })).toBeVisible();
    expect(await posts(control)[0]?.json()).toEqual({
      name: "contoso",
      integration: "entra",
      config: { tenant_id: TENANT },
      environment: "production",
    });
  });
});

describe("the Entra ID form when the source is refused", () => {
  it("shows a taken name and a tenant that is set up already on their fields", async () => {
    const other = { id: OTHER, name: "contoso-old" };
    renderApp(PATH, {
      controlPlane: plane(
        refused([
          { field: "tenant_id", detail: "covered", source: other },
          { field: "name", detail: "taken", source: { id: OTHER, name: "contoso" } },
        ]),
      ),
    });
    await fillIn();
    await userEvent.click(next());
    await waitFor(() =>
      expect(tenantField()).toHaveAccessibleDescription(
        /Microsoft Entra ID is already set up for this tenant, as contoso-old\./,
      ),
    );
    expect(nameField()).toHaveAccessibleDescription(
      /A source named contoso already exists\. Enter a different name\./,
    );
    expect(screen.getByRole("link", { name: "Change or fix the existing source" })).toHaveAttribute(
      "href",
      `/sources/${OTHER}`,
    );
    expect(
      screen.getByRole("link", { name: "Connect another scanner to it" }).getAttribute("href"),
    ).toMatch(/^\/sources\/[0-9a-f-]+\/connect\?another$/);
    expect(
      screen.getByRole("link", { name: "Use a different application or credential for it" }),
    ).toHaveAttribute("href", "https://ilune.dev/docs/connect/entra/#replace-the-credential");
    expect(screen.getByText(/Set up a different tenant/)).toBeVisible();
  });

  it("keeps the other field's refusal while one field is edited", async () => {
    renderApp(PATH, {
      controlPlane: plane(
        refused([
          { field: "tenant_id", detail: "covered", source: { id: OTHER, name: "contoso-old" } },
          { field: "name", detail: "taken", source: { id: OTHER, name: "contoso" } },
        ]),
      ),
    });
    await fillIn();
    await userEvent.click(next());
    await screen.findByRole("alert");
    await userEvent.type(nameField(), "-2");
    expect(nameField()).toHaveAttribute("aria-invalid", "false");
    expect(tenantField()).toHaveAccessibleDescription(/already set up for this tenant/);
    await userEvent.type(tenantField(), "0");
    expect(tenantField()).toHaveAttribute("aria-invalid", "false");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows the control plane's own words when it names no other source", async () => {
    renderApp(PATH, {
      controlPlane: plane(
        refused([{ field: "tenant_id", detail: "another source already covers this system" }]),
      ),
    });
    await fillIn();
    await userEvent.click(next());
    expect(await screen.findByText("another source already covers this system")).toBeVisible();
    expect(tenantField()).toHaveAttribute("aria-invalid", "true");
    expect(screen.queryByRole("link", { name: /existing source/ })).toBeNull();
  });

  it("says why the source was not created when no field can", async () => {
    renderApp(PATH, {
      controlPlane: plane({
        "POST /sources": { status: 500, body: { title: "Error", status: 500, detail: "down" } },
      }),
    });
    await fillIn();
    await userEvent.click(next());
    expect(await screen.findByRole("alert")).toHaveTextContent("Not created: down");
  });

  it("says when the integrations cannot be loaded", async () => {
    renderApp(PATH, {
      controlPlane: plane({
        "GET /integrations": { status: 500, body: { title: "Error", status: 500 } },
      }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("could not load the integrations");
  });
});
