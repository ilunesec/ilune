import type { QueryClient } from "@tanstack/react-query";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const ISSUER = "https://ilune.example.test/dex";
const SECRET = "SECRET-VALUE-MUST-NEVER-APPEAR";
const SCANNER = "44444444-4444-4444-8444-444444444444";

const admin = { kind: "user", name: "Grace Okafor", role: "administrator", issuer: ISSUER };
const operator = { kind: "user", name: "Priya Nair", role: "operator", issuer: ISSUER };

const DAY = 24 * 60 * 60 * 1000;
const inDays = (days: number) => new Date(Date.now() + days * DAY).toISOString();

const exportToken = {
  id: "77777777-7777-4777-8777-777777777777",
  name: "reporting-export",
  created_by: `user:${ISSUER}#priya`,
  role: "operator",
  scope: "role",
  created_at: inDays(-10),
  expires_at: inDays(80),
  last_used_at: inDays(-1),
};
const scannerToken = {
  id: "88888888-8888-4888-8888-888888888888",
  name: "scanner ci-entra-scan",
  created_by: `user:${ISSUER}#grace`,
  role: "operator",
  scope: "scanner",
  scanner_id: SCANNER,
  created_at: inDays(-80),
  expires_at: inDays(6),
};
const oldToken = {
  ...exportToken,
  id: "99999999-9999-4999-8999-999999999999",
  name: "old-export",
  revoked_at: inDays(-2),
};

const expiredToken = {
  ...exportToken,
  id: "55555555-5555-4555-8555-555555555555",
  name: "expired-export",
  expires_at: inDays(-3),
};

const users = [
  { issuer: ISSUER, subject: "grace", name: "Grace Okafor", role: "administrator", local: false },
  { issuer: ISSUER, subject: "priya", name: "Priya Nair", role: "operator", local: false },
];

type Handlers = Parameters<typeof fakeControlPlane>[0];

function controlPlane(me: object, overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: { ...me, subject: me === admin ? "grace" : "priya" } },
    "GET /tokens": { status: 200, body: [exportToken, scannerToken, oldToken, expiredToken] },
    "GET /users": { status: 200, body: users },
    ...overrides,
  });
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

function cachesHold(client: QueryClient, text: string): boolean {
  const queries = client
    .getQueryCache()
    .getAll()
    .map((query) => query.state.data);
  const mutations = client
    .getMutationCache()
    .getAll()
    .map((mutation) => mutation.state.data);
  return JSON.stringify([queries, mutations]).includes(text);
}

async function rowOf(name: string) {
  const cell = await screen.findByText(name, { selector: "td strong" });
  const row = cell.closest("tr");
  if (row === null) throw new Error(`${name} has no row`);
  return row;
}

const viewer = { kind: "user", name: "Priya Nair", role: "viewer", issuer: ISSUER };

describe("The Tokens tab for each role", () => {
  it.each([viewer, operator])("sends a $role who opens it to their settings", async (me) => {
    const plane = controlPlane(me);
    const { router } = renderApp("/access/tokens", { controlPlane: plane });
    expect(await screen.findByRole("heading", { name: "Your settings" })).toBeVisible();
    expect(router.state.location.pathname).toBe("/settings");
  });

  it("is not offered to an Operator, whose bare address opens the Overview", async () => {
    const plane = controlPlane(operator);
    renderApp("/access", { controlPlane: plane });
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeVisible();
    expect(screen.queryByRole("link", { name: "User management" })).toBeNull();
  });

  it("shows an Administrator every token with who created it, and creates none", async () => {
    renderApp("/access/tokens", { controlPlane: controlPlane(admin) });
    expect(await screen.findByRole("heading", { name: "Every token" })).toBeVisible();
    expect(within(await rowOf("reporting-export")).getByText("Priya Nair")).toBeVisible();
    expect(within(await rowOf("scanner ci-entra-scan")).getByText("You")).toBeVisible();
    expect(screen.queryByRole("form", { name: "Create an API token" })).toBeNull();
  });

  it("shows each token with the role it acts with, not its creator's", async () => {
    const viewerToken = { ...exportToken, name: "read-only-report", role: "viewer" };
    renderApp("/access/tokens", {
      controlPlane: controlPlane(admin, { "GET /tokens": { status: 200, body: [viewerToken] } }),
    });
    const row = await rowOf("read-only-report");
    expect(within(row).getByText("API token, Viewer access")).toBeVisible();
  });

  it("says who created a token is unknown when the people did not load", async () => {
    renderApp("/access/tokens", {
      controlPlane: controlPlane(admin, { "GET /users": problem(500, "The database is down.") }),
    });
    expect(await within(await rowOf("reporting-export")).findByText("Unknown")).toBeVisible();
  });
});

describe("Your tokens in Settings for each role", () => {
  it("shows an Administrator only their own, without asking for the people", async () => {
    const plane = controlPlane(admin);
    renderApp("/settings", { controlPlane: plane });
    expect(await rowOf("scanner ci-entra-scan")).toBeVisible();
    expect(screen.queryByText("reporting-export")).toBeNull();
    expect(screen.queryByRole("columnheader", { name: "Created by" })).toBeNull();
    expect(gets(plane, "/users")).toBe(0);
  });

  it("lets a Viewer see and revoke their token, but not create one", async () => {
    const plane = controlPlane(viewer, {
      [`DELETE /tokens/${exportToken.id}`]: { status: 204 },
    });
    renderApp("/settings", { controlPlane: plane });
    const row = await rowOf("reporting-export");
    expect(screen.queryByText("scanner ci-entra-scan")).toBeNull();
    expect(screen.queryByRole("form", { name: "Create an API token" })).toBeNull();
    await userEvent.click(within(row).getByRole("button", { name: "Revoke reporting-export" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(deletes(plane)).toBe(1));
  });

  it("tells a Viewer without tokens that they have none", async () => {
    renderApp("/settings", {
      controlPlane: controlPlane(viewer, { "GET /tokens": { status: 200, body: [] } }),
    });
    const section = await screen.findByRole("region", { name: "Your tokens" });
    expect(
      await within(section).findByText(
        "You have no tokens. Creating API tokens needs the Operator role.",
      ),
    ).toBeVisible();
    expect(section.querySelectorAll("p")).toHaveLength(1);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("offers an Operator the form to create one", async () => {
    renderApp("/settings", { controlPlane: controlPlane(operator) });
    expect(await screen.findByRole("form", { name: "Create an API token" })).toBeVisible();
    expect(screen.queryByText("Creating API tokens needs the Operator role.")).toBeNull();
  });

  it("offers no token to a caller signed in with an API token", async () => {
    renderApp("/settings", {
      controlPlane: controlPlane({ ...operator, kind: "api_token" }),
    });
    expect(await screen.findByRole("heading", { name: "Your tokens" })).toBeVisible();
    expect(screen.queryByRole("form", { name: "Create an API token" })).toBeNull();
  });
});

describe("The token list", () => {
  it("marks the token list out of date after a role change, which can revoke some", async () => {
    const plane = controlPlane(admin, { "PUT /users/role": { status: 204 } });
    const { router, client } = renderApp("/access/tokens", { controlPlane: plane });
    await rowOf("reporting-export");
    await router.navigate("/access/users");
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Role for Priya Nair" }),
      "Viewer",
    );
    await userEvent.click(screen.getByRole("button", { name: "Change role" }));
    // The app keeps answers until told otherwise, so the cached list must be marked out of date.
    await waitFor(() => expect(client.getQueryState(["tokens"])?.isInvalidated).toBe(true));
  });

  it("refreshes the people who name the creators along with the tokens", async () => {
    const plane = controlPlane(admin);
    renderApp("/access/tokens", { controlPlane: plane });
    await rowOf("reporting-export");
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(gets(plane, "/users")).toBe(2));
    expect(gets(plane, "/tokens")).toBe(2);
  });

  it("names each token's type, expiry and use", async () => {
    renderApp("/access/tokens", { controlPlane: controlPlane(admin) });
    const api = await rowOf("reporting-export");
    expect(within(api).getByText("API token, Operator access")).toBeVisible();
    expect(within(api).getByText("Yesterday")).toBeVisible();
    const scanner = await rowOf("scanner ci-entra-scan");
    expect(within(scanner).getByRole("link", { name: "Its scanner" })).toHaveAttribute(
      "href",
      `/scanners/${SCANNER}`,
    );
    expect(within(scanner).getByText("in 5 days")).toBeVisible();
    expect(within(scanner).getByText("Never used")).toBeVisible();
    expect(screen.queryByText("old-export")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Show 2 revoked or expired tokens" }));
    const expired = await rowOf("expired-export");
    expect(within(expired).getByText(/^Expired /)).toBeVisible();
    expect(within(expired).queryByRole("button")).toBeNull();
    const old = await rowOf("old-export");
    expect(within(old).getByText(/^Revoked /)).toBeVisible();
    expect(within(old).queryByRole("button")).toBeNull();
  });

  it("does not call the list empty when it did not load", async () => {
    renderApp("/settings", {
      controlPlane: controlPlane(operator, {
        "GET /tokens": problem(500, "The database is down."),
      }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not load the tokens: The database is down.",
    );
    expect(screen.queryByText("No usable tokens.")).toBeNull();
  });

  it("says when no token is usable", async () => {
    renderApp("/settings", {
      controlPlane: controlPlane(operator, { "GET /tokens": { status: 200, body: [] } }),
    });
    expect(await screen.findByText("No usable tokens.")).toBeVisible();
  });
});

function gets(plane: ReturnType<typeof fakeControlPlane>, path: string): number {
  return plane.requests.filter(
    (request) => request.method === "GET" && new URL(request.url).pathname === `/api/v1${path}`,
  ).length;
}

function deletes(plane: ReturnType<typeof fakeControlPlane>): number {
  return plane.requests.filter((request) => request.method === "DELETE").length;
}

describe("Revoking a token", () => {
  it("revokes after asking, and warns that a scanner may be retired", async () => {
    const plane = controlPlane(admin, { [`DELETE /tokens/${scannerToken.id}`]: { status: 204 } });
    renderApp("/access/tokens", { controlPlane: plane });
    const row = await rowOf("scanner ci-entra-scan");
    await userEvent.click(
      within(row).getByRole("button", { name: "Revoke scanner ci-entra-scan" }),
    );
    expect(screen.getByText(/the scanner is retired/)).toBeVisible();
    expect(plane.requests.some((request) => request.method === "DELETE")).toBe(false);
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(deletes(plane)).toBe(1));
    await waitFor(() => expect(screen.getByRole("heading", { name: "Every token" })).toHaveFocus());
  });

  it("keeps the keyboard in the revoke confirmation and back on Revoke after Cancel", async () => {
    renderApp("/settings", { controlPlane: controlPlane(operator) });
    const row = await rowOf("reporting-export");
    await userEvent.click(within(row).getByRole("button", { name: "Revoke reporting-export" }));
    expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Revoke reporting-export" })).toHaveFocus(),
    );
  });

  it("shows the token revoked even when the list cannot reload", async () => {
    let lists = 0;
    const plane = controlPlane(operator, {
      "GET /tokens": () => {
        lists += 1;
        return lists === 1
          ? { status: 200, body: [exportToken] }
          : problem(500, "The database is down.");
      },
      [`DELETE /tokens/${exportToken.id}`]: { status: 204 },
    });
    renderApp("/settings", { controlPlane: plane });
    const row = await rowOf("reporting-export");
    await userEvent.click(within(row).getByRole("button", { name: "Revoke reporting-export" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("No usable tokens.")).toBeVisible();
  });

  it("says it cannot tell whether a token was revoked after a 5xx", async () => {
    const plane = controlPlane(operator, {
      [`DELETE /tokens/${exportToken.id}`]: problem(502, "Bad gateway."),
    });
    renderApp("/settings", { controlPlane: plane });
    const row = await rowOf("reporting-export");
    await userEvent.click(within(row).getByRole("button", { name: "Revoke reporting-export" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not tell whether the token was revoked",
    );
  });

  it("says why a revoke was refused", async () => {
    const plane = controlPlane(operator, {
      [`DELETE /tokens/${exportToken.id}`]: problem(403, "No such token."),
    });
    renderApp("/settings", { controlPlane: plane });
    const row = await rowOf("reporting-export");
    await userEvent.click(within(row).getByRole("button", { name: "Revoke reporting-export" }));
    expect(screen.queryByText(/the scanner is retired/)).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not revoked: No such token.");
  });
});

describe("A revoke answered not found", () => {
  it("says a token not found may already be revoked, and reloads the list", async () => {
    let lists = 0;
    const plane = controlPlane(operator, {
      "GET /tokens": () => {
        lists += 1;
        return {
          status: 200,
          body: [lists === 1 ? exportToken : { ...exportToken, revoked_at: inDays(0) }],
        };
      },
      [`DELETE /tokens/${exportToken.id}`]: problem(404, "No such token."),
    });
    renderApp("/settings", { controlPlane: plane });
    const row = await rowOf("reporting-export");
    await userEvent.click(within(row).getByRole("button", { name: "Revoke reporting-export" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("No usable tokens.")).toBeVisible();
    expect(
      screen.getByText(/That token is already revoked, or is not one you can revoke/),
    ).toBeVisible();
    expect(screen.queryByText(/Not revoked/)).toBeNull();
    await waitFor(() => expect(screen.getByRole("heading", { name: "Your tokens" })).toHaveFocus());
    expect(lists).toBe(2);
  });

  it("drops the note when another revoke starts", async () => {
    const other = { ...exportToken, id: "33333333-3333-4333-8333-333333333333", name: "other" };
    const plane = controlPlane(operator, {
      "GET /tokens": { status: 200, body: [exportToken, other] },
      [`DELETE /tokens/${exportToken.id}`]: problem(404, "No such token."),
      [`DELETE /tokens/${other.id}`]: { status: 204 },
    });
    renderApp("/settings", { controlPlane: plane });
    const row = await rowOf("reporting-export");
    await userEvent.click(within(row).getByRole("button", { name: "Revoke reporting-export" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText(/That token is already revoked/)).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Revoke other" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(screen.queryByText(/That token is already revoked/)).toBeNull());
  });

  it("says a 404 means the token is already revoked or not the caller's", async () => {
    let answer: ((reply: { status: number; body: object }) => void) | undefined;
    let lists = 0;
    const plane = controlPlane(operator, {
      "GET /tokens": () => {
        lists += 1;
        return lists === 1
          ? { status: 200, body: [exportToken] }
          : new Promise((resolve) => {
              answer = resolve;
            });
      },
      [`DELETE /tokens/${exportToken.id}`]: problem(404, "No such token."),
    });
    renderApp("/settings", { controlPlane: plane });
    const row = await rowOf("reporting-export");
    await userEvent.click(within(row).getByRole("button", { name: "Revoke reporting-export" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(
      await screen.findByText(/That token is already revoked, or is not one you can revoke/),
    ).toBeVisible();
    expect(screen.queryByText(/Not revoked/)).toBeNull();
    answer?.({ status: 200, body: [exportToken] });
  });
});

const created = {
  ...exportToken,
  id: "66666666-6666-4666-8666-666666666666",
  name: "nightly-export",
  token: SECRET,
};

async function createToken(plane: ReturnType<typeof fakeControlPlane>) {
  const view = renderApp("/settings", { controlPlane: plane });
  const form = await screen.findByRole("form", { name: "Create an API token" });
  await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), " nightly-export ");
  await userEvent.click(within(form).getByRole("button", { name: "Create token" }));
  return view;
}

describe("Creating an API token", () => {
  it("sends the name and days to the chosen date, and shows the token once", async () => {
    const plane = controlPlane(operator, { "POST /tokens": { status: 201, body: created } });
    await createToken(plane);
    const once = await screen.findByRole("region", { name: "New API token" });
    expect(within(once).getByText(SECRET)).toBeVisible();
    const sent = plane.requests.find((request) => request.method === "POST");
    expect(await sent?.json()).toEqual({
      name: "nightly-export",
      expires_in_days: 90,
      role: "operator",
      scope: "role",
    });
  });
});

describe("Choosing a new token's role", () => {
  it("offers an Operator only the roles up to their own, and sends the one chosen", async () => {
    const plane = controlPlane(operator, { "POST /tokens": { status: 201, body: created } });
    renderApp("/settings", { controlPlane: plane });
    const form = await screen.findByRole("form", { name: "Create an API token" });
    const role = within(form).getByRole("combobox", { name: /Role/ });
    expect(role).toHaveValue("operator");
    expect(
      within(role)
        .getAllByRole("option")
        .map((option) => option.textContent),
    ).toEqual(["Viewer", "Operator"]);
    await userEvent.selectOptions(role, "viewer");
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "report");
    await userEvent.click(within(form).getByRole("button", { name: "Create token" }));
    await screen.findByText(SECRET);
    const sent = plane.requests.find((request) => request.method === "POST");
    expect(await sent?.json()).toMatchObject({ name: "report", role: "viewer" });
  });

  it("offers an Administrator every role, starting from their own again after Done", async () => {
    const plane = controlPlane(admin, { "POST /tokens": { status: 201, body: created } });
    renderApp("/settings", { controlPlane: plane });
    const form = await screen.findByRole("form", { name: "Create an API token" });
    const role = within(form).getByRole("combobox", { name: /Role/ });
    expect(role).toHaveValue("administrator");
    expect(within(role).getAllByRole("option")).toHaveLength(3);
    await userEvent.selectOptions(role, "operator");
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "requests");
    await userEvent.click(within(form).getByRole("button", { name: "Create token" }));
    const once = await screen.findByRole("region", { name: "New API token" });
    await userEvent.click(within(once).getByRole("button", { name: "Done" }));
    const again = screen.getByRole("form", { name: "Create an API token" });
    expect(within(again).getByRole("combobox", { name: /Role/ })).toHaveValue("administrator");
  });
});

describe("Creating an API token, once made", () => {
  it("forgets the token on Done and empties the form", async () => {
    const plane = controlPlane(operator, { "POST /tokens": { status: 201, body: created } });
    const { client, router } = await createToken(plane);
    const once = await screen.findByRole("region", { name: "New API token" });
    await userEvent.click(within(once).getByRole("button", { name: "Done" }));
    expect(screen.queryByText(SECRET)).toBeNull();
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    expect(router.state.location.search + router.state.location.hash).not.toContain(SECRET);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(SECRET);
    const form = screen.getByRole("form", { name: "Create an API token" });
    expect(within(form).getByRole("textbox", { name: "Name" })).toHaveValue("");
  });

  it("shows the new token before the list has reloaded", async () => {
    let lists = 0;
    const plane = controlPlane(operator, {
      "GET /tokens": () => {
        lists += 1;
        return lists === 1
          ? { status: 200, body: [exportToken] }
          : new Promise<never>(() => undefined);
      },
      "POST /tokens": { status: 201, body: created },
    });
    await createToken(plane);
    expect(await screen.findByText(SECRET)).toBeVisible();
  });

  it("forgets the token when the page is left without Done", async () => {
    const plane = controlPlane(operator, { "POST /tokens": { status: 201, body: created } });
    const { client, router } = await createToken(plane);
    expect(await screen.findByText(SECRET)).toBeVisible();
    await router.navigate("/nowhere");
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
  });

  it("waits for a name and a date within 90 days", async () => {
    renderApp("/settings", { controlPlane: controlPlane(operator) });
    const form = await screen.findByRole("form", { name: "Create an API token" });
    const create = within(form).getByRole("button", { name: "Create token" });
    expect(create).toBeDisabled();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "export");
    expect(create).toBeEnabled();
    const date = within(form).getByLabelText(/Expires on/);
    await userEvent.clear(date);
    await userEvent.type(date, inDays(91).slice(0, 10));
    expect(create).toBeDisabled();
    expect(within(form).getByText(/Choose an expiry date from tomorrow/)).toBeVisible();
  });

  it("says it cannot tell whether a token was made when the answer is not a refusal", async () => {
    const plane = controlPlane(operator, { "POST /tokens": problem(502, "Bad gateway.") });
    await createToken(plane);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not tell whether the token was created; check the list above before trying " +
        "again. (Bad gateway.)",
    );
  });

  it("says it cannot tell when no answer came back", async () => {
    const plane = controlPlane(operator, {
      "POST /tokens": () => Promise.reject(new TypeError("Failed to fetch")),
    });
    await createToken(plane);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "could not tell whether the token was created; check the list above before trying again. " +
        "(Failed to fetch)",
    );
  });

  it("says why a token was not created, keeping the name", async () => {
    const plane = controlPlane(operator, {
      "POST /tokens": problem(403, "Needs a signed-in person."),
    });
    await createToken(plane);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No token created: Needs a signed-in person.",
    );
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue(" nightly-export ");
  });
});

describe("Creating an API token across midnight", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("counts the days from the day the token is created", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-11-18T23:50:00Z"));
    const plane = controlPlane(operator, { "POST /tokens": { status: 201, body: created } });
    renderApp("/settings", { controlPlane: plane });
    const form = await screen.findByRole("form", { name: "Create an API token" });
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "export");
    vi.setSystemTime(new Date("2026-11-19T00:10:00Z"));
    await userEvent.click(within(form).getByRole("button", { name: "Create token" }));
    await screen.findByText(SECRET);
    const sent = plane.requests.find((request) => request.method === "POST");
    expect(await sent?.json()).toMatchObject({ expires_in_days: 89 });
  });

  it("says why a date that passed while the form was open is refused", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-11-18T23:50:00Z"));
    const plane = controlPlane(operator);
    renderApp("/settings", { controlPlane: plane });
    const form = await screen.findByRole("form", { name: "Create an API token" });
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "export");
    const date = within(form).getByLabelText(/Expires on/);
    await userEvent.clear(date);
    await userEvent.type(date, "2026-11-19");
    vi.setSystemTime(new Date("2026-11-19T00:10:00Z"));
    await userEvent.click(within(form).getByRole("button", { name: "Create token" }));
    expect(await within(form).findByText(/Choose an expiry date from tomorrow/)).toBeVisible();
    expect(plane.requests.some((request) => request.method === "POST")).toBe(false);
  });
});
