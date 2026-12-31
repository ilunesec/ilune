import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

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
    expect(screen.getByText(TOKEN)).toBeVisible();
    const post = control.requests.find((request) => request.method === "POST");
    expect(await post?.json()).toEqual({
      name: "contoso prod-scanner",
      environment: "production",
      expected_interval_hours: 24,
      sources: [SOURCE],
      expires_in_days: 90,
    });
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
    const download = screen.getByRole("link", { name: "Download" });
    expect(decodeURIComponent(download.getAttribute("href") ?? "")).not.toContain(TOKEN);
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

describe("where a new scanner runs", () => {
  it("offers the three places with nothing below them, Docker first", async () => {
    renderApp(setUpWith("client_certificate"), { controlPlane: plane() });
    const places = await screen.findByRole("group", { name: "Where will the scanner run?" });
    expect(within(places).getAllByRole("radio")).toHaveLength(3);
    expect(places.textContent).toBe(
      "Where will the scanner run?In Docker, with IluneOn another serverIn a CI/CD pipeline",
    );
    expect(within(places).getByRole("radio", { name: "In Docker, with Ilune" })).toBeChecked();
    expect(screen.getByText(/Only one scanner can run in Docker with Ilune/)).toBeVisible();
    // Enter would keep the other scanner's token.
    expect(
      screen.getByText("Scanner token is saved. Press Enter to keep it, or paste a new one:")
        .parentElement,
    ).toHaveTextContent("paste the new token");
  });

  it("gives the Docker file, which works unchanged, and the script's questions", async () => {
    renderApp(setUpWith("client_certificate"), { controlPlane: plane() });
    const file = await fileText();
    expect(file).toContain('url: "http://ilune-server:8080"\n  plain_http: true');
    expect(file).toContain("certificate_file=%2Fetc%2Filune%2Fsecrets%2Fcontoso-prod.pem");
    expect(file).toContain(`client_id=${CLIENT}`);
    expect(file).toContain('sources:\n  contoso:\n    asked: "');
    expect(screen.getByText("./deploy/scanner/start.sh ~/ilune.yaml")).toBeVisible();
    expect(screen.getByText("Scanner token:")).toBeVisible();
    expect(
      screen.getByText("Where is the file for certificate_file (contoso-prod.pem)?"),
    ).toBeVisible();
    expect(screen.getByText("Scanner token:").closest("p")).toHaveTextContent("~/contoso-prod.pem");
    expect(screen.getByRole("link", { name: "Download" })).toHaveAttribute(
      "download",
      "ilune.yaml",
    );
  });

  it("names the variable that the script asks a client secret for", async () => {
    renderApp(setUpWith("client_secret"), { controlPlane: plane() });
    expect(await screen.findByText("ILUNE_CONTOSO_SECRET:")).toBeVisible();
    expect(screen.queryByText(/certificate_file/)).toBeNull();
    expect(
      screen.getByRole("heading", { name: "Copy the file to the Ilune server" }),
    ).toBeVisible();
  });

  it.each([
    ["On another server", "certificate_file=contoso-prod.pem", "Install the ilune command"],
    ["In a CI/CD pipeline", "certificate_file=%2Ftmp%2Fcontoso-prod.pem", "Scan from a pipeline"],
  ])("writes the file for %s", async (place, path, link) => {
    renderApp(setUpWith("client_certificate"), { controlPlane: plane() });
    await userEvent.click(await screen.findByRole("radio", { name: place }));
    await waitFor(async () => expect(await fileText()).toContain(path));
    expect(await fileText()).not.toContain("ilune-server");
    expect(screen.getByRole("link", { name: link })).toBeVisible();
    expect(screen.queryByText(/Only one scanner can run/)).toBeNull();
  });

  it("allows only a pipeline for workload identity federation, and says why", async () => {
    renderApp(setUpWith("workload_identity"), { controlPlane: plane() });
    expect(await screen.findByRole("radio", { name: "In a CI/CD pipeline" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "In Docker, with Ilune" })).toBeDisabled();
    expect(screen.getByRole("radio", { name: "On another server" })).toBeDisabled();
    expect(screen.getByText(/needs a platform that can vouch/)).toBeVisible();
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
