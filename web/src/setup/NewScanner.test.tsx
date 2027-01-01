import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { scannerFile } from "@/setup/file";
import { fakeControlPlane, renderApp } from "@/test/render";

const SOURCE = "11111111-1111-4111-8111-111111111111";
const SCANNER = "44444444-4444-4444-8444-444444444444";
const CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e";
const TOKEN = "ilune_made-up-TOKEN-VALUE-MUST-NEVER-APPEAR";

const source = {
  id: SOURCE,
  name: "contoso prod",
  integration: "entra",
  environment: "production",
  config: {},
  enabled: true,
};

const scanner = {
  id: SCANNER,
  name: "contoso prod-scanner",
  environment: "production",
  late: false,
  sources: [{ id: SOURCE, name: source.name, integration: "entra", state: "configured" }],
  not_allowed: [],
  scan_requests: [],
};

const created = (token = TOKEN) => ({
  id: "t1",
  name: "scanner token",
  token,
  expires_at: "2027-03-31T00:00:00Z",
});

type Overrides = Record<string, Parameters<typeof fakeControlPlane>[0][string]>;

/** The control plane creates the scanner, and then lists it. */
function plane(overrides: Overrides = {}) {
  let exists = false;
  return fakeControlPlane({
    "GET /me": { status: 200, body: { kind: "user", name: "Priya Nair", role: "operator" } },
    "GET /scanners": () => ({ status: 200, body: exists ? [scanner] : [] }),
    "POST /scanners": () => {
      exists = true;
      return { status: 201, body: { scanner, token: created() } };
    },
    [`GET /sources/${SOURCE}`]: { status: 200, body: source },
    [`GET /sources/${SOURCE}/scanner-entry`]: (request) => {
      const query = new URL(request.url).searchParams;
      const type = query.get("credential_type");
      const secret = type === "client_secret" ? { secret_env: "ILUNE_CONTOSO_SECRET" } : {};
      return {
        status: 200,
        body: {
          credential_type: type,
          credential_types: [],
          entry: `contoso:\n  asked: "${query.toString()}"\n`,
          ...secret,
        },
      };
    },
    ...overrides,
  });
}

const PATH = `/sources/${SOURCE}/connect`;
const setUpWith = (method: string) => ({ pathname: PATH, state: { method, clientId: CLIENT } });

const fileText = async () =>
  (await screen.findByText(/^server:/, { selector: "pre" })).textContent ?? "";
const createToken = () => userEvent.click(screen.getByRole("button", { name: "Create token" }));

let saved: Blob[] = [];
let savedAs: string[] = [];

// jsdom has no object URLs, so fake the browser's to see what the page saves.
beforeEach(() => {
  saved = [];
  savedAs = [];
  Object.assign(URL, {
    createObjectURL: (file: Blob) => {
      saved.push(file);
      return "blob:ilune";
    },
    revokeObjectURL: () => undefined,
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    savedAs.push(this.download);
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  Reflect.deleteProperty(URL, "createObjectURL");
  Reflect.deleteProperty(URL, "revokeObjectURL");
});

async function download(): Promise<string> {
  await userEvent.click(screen.getByRole("button", { name: "Download" }));
  return (await saved.at(-1)?.text()) ?? "";
}

describe("a new scanner's token", () => {
  it("is not created before the click", async () => {
    const control = plane();
    renderApp(setUpWith("client_certificate"), { controlPlane: control });
    expect(await screen.findByLabelText("Scanner name")).toHaveValue("contoso prod-scanner");
    await fileText();
    expect(control.requests.some((request) => request.method === "POST")).toBe(false);
  });

  it("is created for this source only, then shown once, hidden until asked for", async () => {
    const control = plane();
    renderApp(setUpWith("client_certificate"), { controlPlane: control });
    await screen.findByLabelText("Scanner name");
    await createToken();
    expect(await screen.findByLabelText("Token, hidden")).not.toHaveTextContent(TOKEN);
    expect(screen.queryByText(TOKEN)).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Show" }));
    const row = screen.getByText(TOKEN).parentElement as HTMLElement;
    expect(within(row).getByRole("button", { name: "Hide" })).toBeVisible();
    expect(within(row).getByRole("button", { name: "Copy" })).toHaveClass("btn", "primary");
    const post = control.requests.find((request) => request.method === "POST");
    expect(await post?.json()).toEqual({
      name: "contoso prod-scanner",
      environment: "production",
      expected_interval_hours: 24,
      sources: [SOURCE],
      expires_in_days: 90,
    });
  });

  it("takes the focus, so that a screen reader says that it is shown only once", async () => {
    renderApp(setUpWith("client_certificate"), { controlPlane: plane() });
    await screen.findByLabelText("Scanner name");
    await createToken();
    const text = await screen.findByText(/^Copy this token/);
    expect(text).toHaveTextContent(/never shown again/);
    expect(text).toHaveFocus();
  });

  it("is in no address, storage or file", async () => {
    const control = plane();
    const { router } = renderApp(setUpWith("client_certificate"), { controlPlane: control });
    await screen.findByLabelText("Scanner name");
    await createToken();
    await userEvent.click(await screen.findByRole("button", { name: "Show" }));
    await waitFor(() => expect(router.state.location.search).toBe(`?scanner=${SCANNER}`));
    expect(JSON.stringify(router.state.location)).not.toContain(TOKEN);
    expect(JSON.stringify([{ ...localStorage }, { ...sessionStorage }])).not.toContain(TOKEN);
    expect(control.requests.map((request) => request.url).join()).not.toContain(TOKEN);
    expect(await fileText()).toContain('token: "${ILUNE_TOKEN}"');
    expect(await fileText()).not.toContain(TOKEN);
    expect(await download()).not.toContain(TOKEN);
  });

  it("is gone from the cache and the page after leaving it", async () => {
    const { router, client } = renderApp(setUpWith("client_certificate"), {
      controlPlane: plane(),
    });
    await screen.findByLabelText("Scanner name");
    await createToken();
    await userEvent.click(await screen.findByRole("button", { name: "Show" }));
    await router.navigate("/sources/new");
    await waitFor(() => expect(client.getMutationCache().getAll()).toHaveLength(0));
    expect(
      JSON.stringify(
        client
          .getQueryCache()
          .getAll()
          .map((one) => one.state.data),
      ),
    ).not.toContain(TOKEN);
    await router.navigate(`${PATH}?scanner=${SCANNER}`);
    expect(await screen.findByRole("button", { name: "Get a new token" })).toBeVisible();
    expect(screen.queryByText(TOKEN)).toBeNull();
  });
});

const listed = (more: object = {}) => ({
  "GET /scanners": { status: 200, body: [{ ...scanner, ...more }] },
});

describe("a scanner that the address names", () => {
  const address = { ...setUpWith("client_certificate"), search: `?scanner=${SCANNER}` };
  it("gets a new token that ends the earlier one", async () => {
    const control = plane({
      ...listed(),
      [`POST /scanners/${SCANNER}/token`]: { status: 201, body: created("ilune_second") },
    });
    renderApp(address, { controlPlane: control });
    await userEvent.click(await screen.findByRole("button", { name: "Get a new token" }));
    await userEvent.click(await screen.findByRole("button", { name: "Show" }));
    expect(screen.getByText("ilune_second")).toBeVisible();
    const post = control.requests.find((request) => request.method === "POST");
    expect(await post?.json()).toEqual({ expires_in_days: 90, revoke_earlier_tokens: true });
  });

  it("needs no new token once it has connected", async () => {
    renderApp(address, {
      controlPlane: plane(listed({ last_contact_at: "2026-12-31T08:00:00Z" })),
    });
    expect(await screen.findByText(/No new token is required/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Get a new token" })).toBeNull();
  });

  it("offers a new token for one that connected before but has gone quiet", async () => {
    renderApp(address, {
      controlPlane: plane(listed({ last_contact_at: "2026-12-01T08:00:00Z", late: true })),
    });
    expect(await screen.findByRole("button", { name: "Get a new token" })).toBeVisible();
    expect(screen.queryByText(/is connected to Ilune/)).toBeNull();
  });

  it("says why no new token was made", async () => {
    renderApp(address, {
      controlPlane: plane({
        ...listed(),
        [`POST /scanners/${SCANNER}/token`]: {
          status: 409,
          body: { title: "Conflict", status: 409, detail: "too many tokens" },
        },
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Get a new token" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("No new token: too many tokens");
  });
});

describe("while the token is being made", () => {
  it("holds the place, which the address that is then written would drop", async () => {
    renderApp(setUpWith("client_certificate"), {
      controlPlane: plane({ "POST /scanners": () => new Promise<never>(() => undefined) }),
    });
    await screen.findByLabelText("Scanner name");
    await createToken();
    expect(screen.getByRole("radio", { name: "On another server" })).toBeDisabled();
  });
});

describe("where a new scanner runs", () => {
  it("offers the three places with nothing below them, Docker first", async () => {
    renderApp(setUpWith("client_certificate"), { controlPlane: plane() });
    const places = await screen.findByRole("group", { name: "Where will the scanner run?" });
    expect(within(places).getAllByRole("radio")).toHaveLength(3);
    expect(places.textContent).toBe(
      "Where will the scanner run?In Docker, with IluneOn another serverIn a CI/CD pipeline",
    );
    expect(within(places).getByRole("radio", { name: "In Docker, with Ilune" })).toBeChecked();
  });

  it("never allows http for a scanner elsewhere, because it would send its token", () => {
    const file = scannerFile("server", "http://ilune.example.test", "contoso:\n");
    expect(file).toContain('url: "http://ilune.example.test"');
    expect(file).not.toContain("plain_http");
  });

  it("says nothing about another scanner when the workspace has none", async () => {
    renderApp(setUpWith("client_certificate"), { controlPlane: plane() });
    await screen.findByLabelText("Scanner name");
    await createToken();
    await screen.findByLabelText("Token, hidden");
    await fileText();
    // Nor about the scanner that this page has just created.
    expect(screen.queryByText(/Only one scanner can run/)).toBeNull();
    expect(screen.queryByText("If a scanner ran here before")).toBeNull();
  });

  it("warns that the Docker steps replace a scanner there, once one exists", async () => {
    const other = { ...scanner, id: "55555555-5555-4555-8555-555555555555", name: "older" };
    renderApp(setUpWith("client_certificate"), {
      controlPlane: plane({ "GET /scanners": { status: 200, body: [other] } }),
    });
    await userEvent.click(await screen.findByRole("radio", { name: "A new scanner" }));
    await fileText();
    expect(screen.getByText(/Only one scanner can run in Docker with Ilune/).textContent).toBe(
      "Only one scanner can run in Docker with Ilune. If one runs there already, these steps " +
        "replace it.",
    );
    const section = screen.getByText("If a scanner ran here before").closest("details");
    expect(section).not.toHaveAttribute("open");
    expect(
      within(section as HTMLElement)
        .getAllByRole("listitem", { hidden: true })
        .map((one) => one.textContent),
    ).toEqual([
      "deploy/scanner/ilune.yaml is different from that file. Replace it? [y/N] Enter y. " +
        "This replaces that scanner.",
      "Scanner token is saved. Press Enter to keep it, or paste a new one: Paste the new token " +
        "from the top of this page.",
    ]);
    await userEvent.click(screen.getByRole("radio", { name: "On another server" }));
    expect(screen.queryByText(/Only one scanner can run/)).toBeNull();
  });

  it("gives the Docker file, which works unchanged, and the script's questions", async () => {
    renderApp(setUpWith("client_certificate"), { controlPlane: plane() });
    const file = await fileText();
    expect(file).toContain('url: "http://ilune-server:8080"\n  plain_http: true');
    expect(file).toContain("certificate_file=%2Fetc%2Filune%2Fsecrets%2Fcontoso-prod.pem");
    expect(file).toContain(`client_id=${CLIENT}`);
    expect(file).toContain('sources:\n  contoso:\n    asked: "');
    expect(screen.getByText("./deploy/scanner/start.sh ~/ilune.yaml")).toBeVisible();
    const questions = screen.getByText("The script asks:").nextElementSibling as HTMLElement;
    expect(
      within(questions)
        .getAllByRole("listitem")
        .map((one) => one.textContent),
    ).toEqual([
      "Scanner token: Paste the token from the top of this page. It stays hidden.",
      "Where is the file for certificate_file (contoso-prod.pem)? Enter ~/contoso-prod.pem.",
    ]);
    expect(await download()).toBe(file);
    expect(savedAs).toEqual(["ilune.yaml"]);
    expect(saved.at(-1)?.type).toBe("text/yaml");
  });

  it("names the variable that the script asks a client secret for", async () => {
    renderApp(setUpWith("client_secret"), { controlPlane: plane() });
    expect(await screen.findByText("ILUNE_CONTOSO_SECRET:")).toBeVisible();
    expect(screen.queryByText(/certificate_file/)).toBeNull();
    expect(
      screen.getByRole("heading", { name: "Copy the file to the Ilune server" }),
    ).toBeVisible();
  });

  it("allows only a pipeline for workload identity federation, and says why", async () => {
    renderApp(setUpWith("workload_identity"), { controlPlane: plane() });
    expect(await screen.findByRole("radio", { name: "In a CI/CD pipeline" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "In Docker, with Ilune" })).toBeDisabled();
    expect(screen.getByRole("radio", { name: "On another server" })).toBeDisabled();
    expect(screen.getByText(/needs a platform that can vouch/)).toBeVisible();
    await userEvent.click(screen.getByLabelText(/^Address of Ilune/));
    await userEvent.paste("https://ilune.example.test");
    expect(await fileText()).toContain("token_env=ILUNE_ENTRA_TOKEN");
  });
});

describe("a new scanner when the setup form's answers are gone", () => {
  it("asks for them again, and writes no file before it has the client ID", async () => {
    renderApp(PATH, { controlPlane: plane() });
    const field = await screen.findByLabelText("Application (client) ID");
    expect(screen.getByRole("radio", { name: /Certificate/ })).toBeChecked();
    expect(screen.getByText(/Enter the application \(client\) ID to get/)).toBeVisible();
    await userEvent.click(field);
    await userEvent.paste(CLIENT);
    expect(await fileText()).toContain(`client_id=${CLIENT}`);
  });
});

describe("a new scanner for a source without an environment", () => {
  it("asks for one before it creates the token", async () => {
    renderApp(setUpWith("client_secret"), {
      controlPlane: plane({
        [`GET /sources/${SOURCE}`]: {
          status: 200,
          body: { ...source, environment: undefined },
        },
      }),
    });
    const button = await screen.findByRole("button", { name: "Create token" });
    expect(button).toBeDisabled();
    await userEvent.selectOptions(screen.getByLabelText("Environment"), "staging");
    expect(button).toBeEnabled();
  });
});
