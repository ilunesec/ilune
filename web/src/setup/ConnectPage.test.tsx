import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const SOURCE = "11111111-1111-4111-8111-111111111111";
const SCANNER = "44444444-4444-4444-8444-444444444444";
const OLD = "22222222-2222-4222-8222-222222222222";
const CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e";

const scanner = {
  id: SCANNER,
  name: "ci-runner",
  environment: "production",
  expected_interval_hours: 24,
  late: false,
  sources: [{ id: OLD, name: "old", integration: "entra", state: "configured" }],
  not_allowed: [],
  scan_requests: [],
};

const ENTRY = `GET /sources/${SOURCE}/scanner-entry`;

const entryOf = (type: string) => ({
  status: 200,
  body: {
    credential_type: type,
    credential_types: ["azure_cli", "client_secret"],
    entry: `entry of ${type}`,
  },
});

/** A reply that the test sends when it wants to. */
function held<T>() {
  let send: ((value: T) => void) | undefined;
  const promise = new Promise<T>((done) => {
    send = done;
  });
  return { promise, resolve: (value: T) => send?.(value) };
}

type Overrides = Record<string, Parameters<typeof fakeControlPlane>[0][string]>;

function plane(overrides: Overrides = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: { kind: "user", name: "Priya Nair", role: "operator" } },
    "GET /scanners": { status: 200, body: [scanner] },
    [`GET /sources/${SOURCE}`]: {
      status: 200,
      body: {
        id: SOURCE,
        name: "contoso",
        integration: "entra",
        environment: "production",
        config: {},
        enabled: true,
      },
    },
    [ENTRY]: (request) => {
      const query = new URL(request.url).searchParams;
      const type = query.get("credential_type") ?? "azure_cli";
      return {
        status: 200,
        body: {
          credential_type: type,
          credential_types: ["azure_cli", "client_secret"],
          entry: `entry for ${new URL(request.url).search}\n`,
        },
      };
    },
    [`PUT /scanners/${SCANNER}`]: { status: 200, body: scanner },
    ...overrides,
  });
}

const PATH = `/sources/${SOURCE}/connect`;
const fromSetup = {
  pathname: PATH,
  state: { method: "client_secret", clientId: CLIENT },
};
const add = () => screen.findByRole("button", { name: "Add to the scanner's list" });

describe("Connect a scanner with one that exists", () => {
  it("offers it first, before a new one", async () => {
    renderApp(PATH, { controlPlane: plane() });
    expect(await screen.findByRole("radio", { name: "ci-runner" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "A new scanner" })).not.toBeChecked();
    await userEvent.click(screen.getByRole("radio", { name: "A new scanner" }));
    expect(screen.getByRole("button", { name: "Create token" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Add to the scanner's list" })).toBeNull();
  });

  it("adds the source to its list, keeping its other settings", async () => {
    const control = plane();
    renderApp(PATH, { controlPlane: control });
    await userEvent.click(await add());
    expect(await screen.findByText(/is on ci-runner's list/)).toBeVisible();
    const put = control.requests.find((request) => request.method === "PUT");
    expect(await put?.json()).toEqual({
      name: "ci-runner",
      environment: "production",
      expected_interval_hours: 24,
      sources: [OLD, SOURCE],
    });
  });

  it("asks for the environment of a scanner that has none, and changes nothing", async () => {
    renderApp(PATH, {
      controlPlane: plane({
        "GET /scanners": { status: 200, body: [{ ...scanner, environment: "" }] },
      }),
    });
    expect(await screen.findByRole("link", { name: "its page" })).toHaveAttribute(
      "href",
      `/scanners/${SCANNER}`,
    );
    expect(await add()).toBeDisabled();
  });
});

describe("the choice of scanner", () => {
  it("is held while a new one is created", async () => {
    renderApp(fromSetup, {
      controlPlane: plane({ "POST /scanners": () => new Promise<never>(() => undefined) }),
    });
    await userEvent.click(await screen.findByRole("radio", { name: "A new scanner" }));
    await userEvent.click(screen.getByRole("button", { name: "Create token" }));
    expect(screen.getByRole("radio", { name: "ci-runner" })).toBeDisabled();
    // Its place too, because the new scanner's ID is written to the same address.
    expect(screen.getByRole("radio", { name: "On another server" })).toBeDisabled();
  });

  it("goes back to the first one when the chosen scanner is gone", async () => {
    const other = { ...scanner, id: OLD, name: "nightly" };
    let listed = [scanner, other];
    const { client } = renderApp(PATH, {
      controlPlane: plane({ "GET /scanners": () => ({ status: 200, body: listed }) }),
    });
    await userEvent.click(await screen.findByRole("radio", { name: "nightly" }));
    listed = [scanner];
    await client.invalidateQueries({ queryKey: ["scanners"] });
    await waitFor(() => expect(screen.queryByRole("radio", { name: "nightly" })).toBeNull());
    expect(screen.getByRole("radio", { name: "ci-runner" })).toBeChecked();
    expect(await add()).toBeVisible();
  });
});

describe("the entry for a scanner that exists", () => {
  it("is of the chosen method, with the application's ID", async () => {
    renderApp(fromSetup, { controlPlane: plane() });
    expect(
      await screen.findByText(`entry for ?credential_type=client_secret&client_id=${CLIENT}`),
    ).toBeVisible();
    await userEvent.selectOptions(screen.getByLabelText(/^Credential type/), "azure_cli");
    expect(await screen.findByText("entry for ?credential_type=azure_cli")).toBeVisible();
  });

  it("is of the recommended type when the page is opened directly", async () => {
    renderApp(PATH, { controlPlane: plane() });
    expect(await screen.findByText("entry for")).toBeVisible();
  });

  it("keeps the type picker and the last entry when another type fails", async () => {
    renderApp(PATH, {
      controlPlane: plane({
        [ENTRY]: (request) =>
          new URL(request.url).searchParams.has("credential_type")
            ? { status: 400, body: { title: "Bad request", status: 400, detail: "no such type" } }
            : entryOf("azure_cli"),
      }),
    });
    await userEvent.selectOptions(
      await screen.findByLabelText(/^Credential type/),
      "client_secret",
    );
    expect(await screen.findByText(/could not write the entry for client_secret/)).toBeVisible();
    expect(screen.getByLabelText(/^Credential type/)).toBeVisible();
    expect(screen.getByText("entry of azure_cli")).toBeVisible();
  });

  it("has no Copy while the one shown is the previous type's", async () => {
    const { promise: slow, resolve: answer } = held<ReturnType<typeof entryOf>>();
    renderApp(PATH, {
      controlPlane: plane({
        [ENTRY]: (request) =>
          new URL(request.url).searchParams.has("credential_type") ? slow : entryOf("azure_cli"),
      }),
    });
    await userEvent.selectOptions(
      await screen.findByLabelText(/^Credential type/),
      "client_secret",
    );
    expect(await screen.findByText(/Writing the entry for client_secret/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
    answer(entryOf("client_secret"));
    expect(await screen.findByRole("button", { name: "Copy" })).toBeVisible();
  });
});

describe("Connect a scanner when something is wrong", () => {
  it("says why the list was not changed", async () => {
    renderApp(PATH, {
      controlPlane: plane({
        [`PUT /scanners/${SCANNER}`]: {
          status: 409,
          body: { title: "Conflict", status: 409, detail: "the name is taken" },
        },
      }),
    });
    await userEvent.click(await add());
    expect(await screen.findByRole("alert")).toHaveTextContent("Not added: the name is taken");
  });

  it.each([
    ["source", `GET /sources/${SOURCE}`],
    ["scanners", "GET /scanners"],
  ])("says when the %s cannot be loaded", async (what, request) => {
    renderApp(PATH, {
      controlPlane: plane({ [request]: { status: 404, body: { title: "No", status: 404 } } }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(`could not load the ${what}`);
  });
});
