import type { QueryClient } from "@tanstack/react-query";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const ISSUER = "https://ilune.example.test/dex";
const SECRET = "SECRET-VALUE-MUST-NEVER-APPEAR";

const admin = {
  kind: "user",
  name: "Grace Okafor",
  role: "administrator",
  issuer: ISSUER,
  subject: "grace",
};

const grace = {
  issuer: ISSUER,
  subject: "grace",
  name: "Grace Okafor",
  role: "administrator",
  granted_by: "bootstrap",
  local: false,
  last_seen_at: new Date().toISOString(),
};
const tom = {
  issuer: ISSUER,
  subject: "tom",
  name: "Tom Becker",
  role: "operator",
  granted_by: "user:https://ilune.example.test/dex#grace",
  local: true,
};
const priya = {
  issuer: ISSUER,
  subject: "priya",
  name: "Priya Nair",
  role: "viewer",
  granted_by: "user:https://ilune.example.test/dex#tom",
  local: false,
};
const sam = {
  issuer: ISSUER,
  subject: "sam",
  name: "Sam Ortiz",
  local: true,
  disabled_at: "2026-10-28T09:00:00Z",
};
const lena = {
  issuer: ISSUER,
  subject: "lena",
  name: "Lena Fischer",
  local: false,
  first_seen_at: "2026-11-01T09:00:00Z",
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

function controlPlane(overrides: Handlers = {}, me: object = admin) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: me },
    "GET /users": { status: 200, body: [lena, grace, tom, priya, sam] },
    ...overrides,
  });
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

function sent(plane: ReturnType<typeof fakeControlPlane>, method: string, path: string) {
  return plane.requests.filter(
    (request) => request.method === method && new URL(request.url).pathname === `/api/v1${path}`,
  );
}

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

describe("User management for each role", () => {
  it("sends a Viewer who opens the Users tab to the Overview", async () => {
    const plane = controlPlane({}, { kind: "user", name: "Tom Becker", role: "viewer" });
    renderApp("/access/users", { controlPlane: plane });
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeVisible();
    expect(sent(plane, "GET", "/users")).toHaveLength(0);
  });

  it("sends an Operator who opens the Users tab to the Overview", async () => {
    const plane = controlPlane({}, { kind: "user", name: "Priya Nair", role: "operator" });
    const { router } = renderApp("/access/users", { controlPlane: plane });
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeVisible();
    expect(router.state.location.pathname).toBe("/");
    expect(sent(plane, "GET", "/users")).toHaveLength(0);
  });

  it("opens the Users tab for an Administrator at the bare address", async () => {
    const { router } = renderApp("/access", { controlPlane: controlPlane() });
    expect(await screen.findByRole("heading", { name: "People with a role" })).toBeVisible();
    expect(router.state.location.pathname).toBe("/access/users");
  });

  it("names the page User management in the heading and the navigation", async () => {
    renderApp("/access/users", { controlPlane: controlPlane() });
    expect(await screen.findByRole("heading", { level: 1, name: "User management" })).toBeVisible();
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(within(nav).getByRole("link", { name: "User management" })).toHaveAttribute(
      "aria-current",
      "page",
    );
  });
});

describe("The Users tab", () => {
  it("lists people waiting for a role first, apart from the rest", async () => {
    renderApp("/access/users", { controlPlane: controlPlane() });
    const pending = await screen.findByRole("region", { name: /Waiting for a role/ });
    expect(within(pending).getByText("Lena Fischer")).toBeVisible();
    expect(within(pending).getByText(/Single sign-on · first signed in/)).toBeVisible();
    const people = screen.getByRole("region", { name: "People with a role" });
    expect(within(people).queryByText("Lena Fischer")).toBeNull();
    expect(within(people).getByText("Sam Ortiz")).toBeVisible();
  });

  it("names who gave each role", async () => {
    renderApp("/access/users", { controlPlane: controlPlane() });
    expect(within(await rowOf("Grace Okafor")).getByText("Bootstrap claim")).toBeVisible();
    expect(within(await rowOf("Tom Becker")).getByText("You")).toBeVisible();
    expect(within(await rowOf("Priya Nair")).getByText("Tom Becker")).toBeVisible();
  });

  it("offers no action on one's own row", async () => {
    renderApp("/access/users", {
      controlPlane: controlPlane({
        "GET /users": { status: 200, body: [{ ...grace, local: true }, tom] },
      }),
    });
    const row = await rowOf("Grace Okafor");
    expect(within(row).getByText("(you)")).toBeVisible();
    expect(within(row).queryByRole("combobox")).toBeNull();
    expect(within(row).queryByRole("button")).toBeNull();
  });

  it("offers password and authenticator resets only for a local account", async () => {
    renderApp("/access/users", { controlPlane: controlPlane() });
    const local = await rowOf("Tom Becker");
    expect(within(local).getByRole("button", { name: "Reset password" })).toBeVisible();
    expect(within(local).getByRole("button", { name: "Reset authenticator" })).toBeVisible();
    expect(within(local).getByRole("button", { name: "Disable" })).toBeVisible();
    const sso = await rowOf("Priya Nair");
    expect(
      within(sso)
        .getAllByRole("button")
        .map((button) => button.textContent),
    ).toEqual(["Delete"]);
  });

  it("shows a disabled account without a role, enabled again by a password reset", async () => {
    renderApp("/access/users", { controlPlane: controlPlane() });
    const row = await rowOf("Sam Ortiz");
    expect(within(row).getByText("Disabled on 28 Oct 2026")).toBeVisible();
    expect(within(row).getByText("None while disabled")).toBeVisible();
    expect(
      within(row)
        .getAllByRole("button")
        .map((button) => button.textContent),
    ).toEqual(["Reset password to enable", "Delete"]);
  });

  it("does not call the list empty when it did not load", async () => {
    renderApp("/access/users", {
      controlPlane: controlPlane({ "GET /users": problem(500, "The database is down.") }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not load the users: The database is down.",
    );
    expect(screen.queryByText("No one in this list has a role.")).toBeNull();
  });

  it("says when the list stops at its limit", async () => {
    const many = Array.from({ length: 500 }, (_, n) => ({ ...priya, subject: `p${n}` }));
    renderApp("/access/users", {
      controlPlane: controlPlane({ "GET /users": { status: 200, body: many } }),
    });
    expect(await screen.findByText(/Ilune lists the first 500 people only/)).toBeVisible();
    // Five hundred rows take a few seconds to render in jsdom.
  }, 20_000);
});

describe("A person waiting for a role", () => {
  it("grants a waiting person the role chosen", async () => {
    const plane = controlPlane({ "PUT /users/role": { status: 204 } });
    renderApp("/access/users", { controlPlane: plane });
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Role for Lena Fischer" }),
      "Operator",
    );
    await userEvent.click(screen.getByRole("button", { name: "Grant" }));
    await waitFor(() => expect(sent(plane, "PUT", "/users/role")).toHaveLength(1));
    expect(await sent(plane, "PUT", "/users/role")[0]?.json()).toEqual({
      issuer: ISSUER,
      subject: "lena",
      role: "operator",
    });
  });

  it("removes a waiting person only after asking", async () => {
    const plane = controlPlane({ "DELETE /users": { status: 204 } });
    renderApp("/access/users", { controlPlane: plane });
    const pending = await screen.findByRole("region", { name: /Waiting for a role/ });
    await userEvent.click(within(pending).getByRole("button", { name: "Remove" }));
    expect(sent(plane, "DELETE", "/users")).toHaveLength(0);
    expect(within(pending).getByText(/If they sign in again, they wait here again/)).toBeVisible();
    await userEvent.click(within(pending).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(sent(plane, "DELETE", "/users")).toHaveLength(1));
    const url = new URL(sent(plane, "DELETE", "/users")[0]?.url ?? "");
    expect(url.searchParams.get("subject")).toBe("lena");
    expect(url.searchParams.get("issuer")).toBe(ISSUER);
  });
  it("warns that removing a waiting local account deletes it", async () => {
    const waiting = { ...lena, local: true };
    renderApp("/access/users", {
      controlPlane: controlPlane({ "GET /users": { status: 200, body: [waiting, grace] } }),
    });
    const pending = await screen.findByRole("region", { name: /Waiting for a role/ });
    await userEvent.click(within(pending).getByRole("button", { name: "Remove" }));
    expect(within(pending).getByText(/local account is deleted/)).toBeVisible();
  });

  it("drops a refused Grant when another role is chosen", async () => {
    const plane = controlPlane({ "PUT /users/role": problem(409, "Refused for now.") });
    renderApp("/access/users", { controlPlane: plane });
    const pending = await screen.findByRole("region", { name: /Waiting for a role/ });
    await userEvent.click(within(pending).getByRole("button", { name: "Grant" }));
    expect(await within(pending).findByRole("alert")).toHaveTextContent("Not granted");
    await userEvent.selectOptions(within(pending).getByRole("combobox"), "Operator");
    expect(within(pending).queryByRole("alert")).toBeNull();
    await userEvent.click(within(pending).getByRole("button", { name: "Grant" }));
    await waitFor(() => expect(sent(plane, "PUT", "/users/role")).toHaveLength(2));
    expect(await sent(plane, "PUT", "/users/role")[1]?.json()).toMatchObject({ role: "operator" });
  });

  it("clears a refused Grant when Remove is chosen instead", async () => {
    const plane = controlPlane({ "PUT /users/role": problem(409, "Refused for now.") });
    renderApp("/access/users", { controlPlane: plane });
    const pending = await screen.findByRole("region", { name: /Waiting for a role/ });
    await userEvent.click(within(pending).getByRole("button", { name: "Grant" }));
    expect(await within(pending).findByRole("alert")).toHaveTextContent("Not granted");
    await userEvent.click(within(pending).getByRole("button", { name: "Remove" }));
    expect(within(pending).queryByRole("alert")).toBeNull();
  });
});

describe("Changing a role", () => {
  it("asks before lowering a role, saying which tokens go", async () => {
    const plane = controlPlane({ "PUT /users/role": { status: 204 } });
    renderApp("/access/users", { controlPlane: plane });
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Role for Tom Becker" }),
      "Viewer",
    );
    expect(screen.getByText("Change Tom Becker from Operator to Viewer?")).toBeVisible();
    expect(screen.getByText(/every token they created that acts above Viewer/)).toBeVisible();
    expect(sent(plane, "PUT", "/users/role")).toHaveLength(0);
    await userEvent.click(screen.getByRole("button", { name: "Change role" }));
    await waitFor(() => expect(sent(plane, "PUT", "/users/role")).toHaveLength(1));
    expect(await sent(plane, "PUT", "/users/role")[0]?.json()).toMatchObject({ role: "viewer" });
    await waitFor(() => expect(screen.queryByRole("button", { name: "Change role" })).toBeNull());
  });

  it("holds the role still while a change is being sent", async () => {
    let answer: ((reply: { status: number }) => void) | undefined;
    const plane = controlPlane({
      "PUT /users/role": () =>
        new Promise((resolve) => {
          answer = resolve;
        }),
    });
    renderApp("/access/users", { controlPlane: plane });
    const select = await screen.findByRole("combobox", { name: "Role for Tom Becker" });
    await userEvent.selectOptions(select, "Viewer");
    await userEvent.click(screen.getByRole("button", { name: "Change role" }));
    expect(select).toBeDisabled();
    answer?.({ status: 204 });
    await waitFor(() => expect(screen.queryByRole("button", { name: "Change role" })).toBeNull());
  });

  it("puts the role back on Cancel, sending nothing", async () => {
    const plane = controlPlane();
    renderApp("/access/users", { controlPlane: plane });
    const select = await screen.findByRole("combobox", { name: "Role for Tom Becker" });
    await userEvent.selectOptions(select, "Administrator");
    expect(screen.getByText(/keep the role they were created with/)).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(select).toHaveValue("operator");
    expect(plane.requests.every((request) => request.method === "GET")).toBe(true);
  });

  it("starts a new role change without the last one's refusal", async () => {
    const plane = controlPlane({ "PUT /users/role": problem(409, "Refused for now.") });
    renderApp("/access/users", { controlPlane: plane });
    const select = await screen.findByRole("combobox", { name: "Role for Tom Becker" });
    await userEvent.selectOptions(select, "Viewer");
    await userEvent.click(screen.getByRole("button", { name: "Change role" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not changed: Refused for now.");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await userEvent.selectOptions(select, "Administrator");
    expect(screen.getByRole("button", { name: "Change role" })).toBeVisible();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("drops a refusal when another role is chosen without Cancel", async () => {
    const plane = controlPlane({ "PUT /users/role": problem(409, "Refused for now.") });
    renderApp("/access/users", { controlPlane: plane });
    const select = await screen.findByRole("combobox", { name: "Role for Tom Becker" });
    await userEvent.selectOptions(select, "Viewer");
    await userEvent.click(screen.getByRole("button", { name: "Change role" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not changed: Refused for now.");
    await userEvent.selectOptions(select, "Administrator");
    expect(screen.getByText("Change Tom Becker from Operator to Administrator?")).toBeVisible();
    expect(screen.queryByRole("alert")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Change role" }));
    await waitFor(() => expect(sent(plane, "PUT", "/users/role")).toHaveLength(2));
    expect(await sent(plane, "PUT", "/users/role")[1]?.json()).toMatchObject({
      role: "administrator",
    });
  });

  it("says why a change was refused", async () => {
    const plane = controlPlane({
      "PUT /users/role": problem(409, "The last administrator cannot be lowered."),
    });
    renderApp("/access/users", { controlPlane: plane });
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Role for Tom Becker" }),
      "Viewer",
    );
    await userEvent.click(screen.getByRole("button", { name: "Change role" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not changed: The last administrator cannot be lowered.",
    );
  });
});

describe("A role change and a reload", () => {
  it("drops a role change once the reloaded list no longer needs it", async () => {
    let lowered = false;
    const plane = controlPlane({
      "GET /users": () => ({
        status: 200,
        body: [grace, lowered ? { ...tom, role: "viewer" } : tom],
      }),
    });
    renderApp("/access/users", { controlPlane: plane });
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Role for Tom Becker" }),
      "Viewer",
    );
    expect(screen.getByRole("button", { name: "Change role" })).toBeVisible();
    lowered = true;
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Change role" })).toBeNull());
    expect(sent(plane, "PUT", "/users/role")).toHaveLength(0);
    expect(
      within(await rowOf("Tom Becker")).getByRole("button", { name: "Disable" }),
    ).toBeVisible();
  });
});

describe("Actions on an account", () => {
  it("disables a local account after asking", async () => {
    const plane = controlPlane({ "POST /users/disable": { status: 204 } });
    renderApp("/access/users", { controlPlane: plane });
    await userEvent.click(
      within(await rowOf("Tom Becker")).getByRole("button", { name: "Disable" }),
    );
    expect(screen.getByText(/They lose their role, every token they created is/)).toBeVisible();
    expect(sent(plane, "POST", "/users/disable")).toHaveLength(0);
    await userEvent.click(screen.getByRole("button", { name: "Disable" }));
    await waitFor(() => expect(sent(plane, "POST", "/users/disable")).toHaveLength(1));
    const url = new URL(sent(plane, "POST", "/users/disable")[0]?.url ?? "");
    // Only the person's issuer and subject reach the address, never their other fields.
    expect([...url.searchParams.keys()].toSorted()).toEqual(["issuer", "subject"]);
    expect(url.searchParams.get("subject")).toBe("tom");
  });

  it("resets an authenticator after asking, and says so", async () => {
    const plane = controlPlane({ "POST /users/mfa-reset": { status: 204 } });
    renderApp("/access/users", { controlPlane: plane });
    const row = await rowOf("Tom Becker");
    await userEvent.click(within(row).getByRole("button", { name: "Reset authenticator" }));
    await userEvent.click(screen.getByRole("button", { name: "Reset authenticator" }));
    expect(await screen.findByText("Authenticator reset.")).toBeVisible();
    expect(
      screen.getByText(/one-time code, Tom Becker sets up a new authenticator app/),
    ).toBeVisible();
    expect(sent(plane, "POST", "/users/mfa-reset")).toHaveLength(1);
  });

  it("says why a delete was refused, keeping the person", async () => {
    const plane = controlPlane({
      "DELETE /users": problem(409, "The last administrator cannot be deleted."),
    });
    renderApp("/access/users", { controlPlane: plane });
    await userEvent.click(
      within(await rowOf("Tom Becker")).getByRole("button", { name: "Delete" }),
    );
    const panel = screen.getByText(/Their local account is deleted/).closest(".confirm-panel");
    if (!(panel instanceof HTMLElement)) throw new Error("no confirmation");
    await userEvent.click(within(panel).getByRole("button", { name: "Delete" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not deleted: The last administrator cannot be deleted.",
    );
  });
});

async function resetTom(plane: ReturnType<typeof fakeControlPlane>) {
  const view = renderApp("/access/users", { controlPlane: plane });
  const row = await rowOf("Tom Becker");
  await userEvent.click(within(row).getByRole("button", { name: "Reset password" }));
  await userEvent.click(screen.getByRole("button", { name: "Reset password" }));
  return view;
}

describe("A refused action on an account", () => {
  it.each([
    ["Disable", "POST /users/disable", "Disable", "Not disabled"],
    ["Reset authenticator", "POST /users/mfa-reset", "Reset authenticator", "Not reset"],
    ["Reset password", "POST /users/password", "Reset password", "Not reset"],
  ])("says why %s was refused", async (action, route, confirm, refused) => {
    const plane = controlPlane({ [route]: problem(409, "Tom signs in elsewhere.") });
    renderApp("/access/users", { controlPlane: plane });
    await userEvent.click(within(await rowOf("Tom Becker")).getByRole("button", { name: action }));
    await userEvent.click(screen.getByRole("button", { name: confirm }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      `${refused}: Tom signs in elsewhere.`,
    );
  });

  it.each([
    ["Grant", "PUT /users/role", "Not granted"],
    ["Remove", "DELETE /users", "Not removed"],
  ])("says why %s for a waiting person was refused", async (action, route, refused) => {
    const plane = controlPlane({ [route]: problem(403, "Needs the Administrator role.") });
    renderApp("/access/users", { controlPlane: plane });
    const pending = await screen.findByRole("region", { name: /Waiting for a role/ });
    await userEvent.click(within(pending).getByRole("button", { name: action }));
    if (action === "Remove") {
      await userEvent.click(within(pending).getByRole("button", { name: "Remove" }));
    }
    expect(await within(pending).findByRole("alert")).toHaveTextContent(
      `${refused}: Needs the Administrator role.`,
    );
  });
});

describe("A new password, shown once", () => {
  it("shows the reset password once, and forgets it on Done", async () => {
    const plane = controlPlane({
      "POST /users/password": { status: 200, body: { password: SECRET } },
    });
    const { client, router } = await resetTom(plane);
    const once = await screen.findByRole("region", { name: "New password for Tom Becker" });
    expect(within(once).getByText(SECRET)).toBeVisible();
    await userEvent.click(within(once).getByRole("button", { name: "Done" }));
    expect(screen.queryByText(SECRET)).toBeNull();
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    expect(router.state.location.search + router.state.location.hash).not.toContain(SECRET);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(SECRET);
  });

  it("keeps the password shown when enabling moves the person to waiting for a role", async () => {
    let enabled = false;
    const plane = controlPlane({
      "GET /users": () => ({
        status: 200,
        body: [grace, enabled ? { ...sam, disabled_at: undefined } : sam],
      }),
      "POST /users/password": () => {
        enabled = true;
        return { status: 200, body: { password: SECRET } };
      },
    });
    renderApp("/access/users", { controlPlane: plane });
    const row = await rowOf("Sam Ortiz");
    await userEvent.click(within(row).getByRole("button", { name: "Reset password to enable" }));
    await userEvent.click(screen.getByRole("button", { name: "Reset and enable" }));
    const pending = await screen.findByRole("region", { name: /Waiting for a role/ });
    expect(within(pending).getByText("Sam Ortiz")).toBeVisible();
    expect(screen.getByRole("region", { name: "New password for Sam Ortiz" })).toHaveTextContent(
      SECRET,
    );
  });

  it("offers no other password reset while a new password waits to be copied", async () => {
    const plane = controlPlane({
      "POST /users/password": { status: 200, body: { password: SECRET } },
    });
    await resetTom(plane);
    expect(await screen.findByText(SECRET)).toBeVisible();
    expect(screen.queryByRole("button", { name: /Reset password/ })).toBeNull();
    // After a stolen device, the authenticator is reset before the password is handed over.
    expect(screen.getAllByRole("button", { name: "Reset authenticator" }).length).toBeGreaterThan(
      0,
    );
  });

  it("shows a reset password before the list has reloaded", async () => {
    const plane = controlPlane({
      "GET /users": (() => {
        let calls = 0;
        return () => {
          calls += 1;
          return calls === 1
            ? { status: 200, body: [grace, tom] }
            : new Promise<never>(() => undefined);
        };
      })(),
      "POST /users/password": { status: 200, body: { password: SECRET } },
    });
    renderApp("/access/users", { controlPlane: plane });
    const row = await rowOf("Tom Becker");
    await userEvent.click(within(row).getByRole("button", { name: "Reset password" }));
    await userEvent.click(screen.getByRole("button", { name: "Reset password" }));
    expect(await screen.findByText(SECRET)).toBeVisible();
  });

  it("forgets the password when the page is left without Done", async () => {
    const plane = controlPlane({
      "POST /users/password": { status: 200, body: { password: SECRET } },
    });
    const { client, router } = await resetTom(plane);
    expect(await screen.findByText(SECRET)).toBeVisible();
    await router.navigate("/nowhere");
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
  });
});

describe("Create a local account", () => {
  it("creates a local account and shows its password once", async () => {
    const plane = controlPlane({
      "POST /users": {
        status: 201,
        body: {
          issuer: ISSUER,
          subject: "kenji",
          email: "kenji@example.test",
          username: "Kenji Mori",
          role: "operator",
          password: SECRET,
        },
      },
    });
    const { client } = renderApp("/access/users", { controlPlane: plane });
    const form = await screen.findByRole("form", { name: "Create a local account" });
    const create = within(form).getByRole("button", { name: "Create account" });
    expect(create).toBeDisabled();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), " Kenji Mori ");
    await userEvent.type(
      within(form).getByRole("textbox", { name: "Email" }),
      "kenji@example.test",
    );
    await userEvent.selectOptions(within(form).getByRole("combobox", { name: "Role" }), "Operator");
    await userEvent.click(create);
    const once = await screen.findByRole("region", { name: "New password for Kenji Mori" });
    expect(within(once).getByText(SECRET)).toBeVisible();
    expect(await sent(plane, "POST", "/users")[0]?.json()).toEqual({
      username: "Kenji Mori",
      email: "kenji@example.test",
      role: "operator",
    });
    await userEvent.click(within(once).getByRole("button", { name: "Done" }));
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    const again = screen.getByRole("form", { name: "Create a local account" });
    expect(within(again).getByRole("textbox", { name: "Name" })).toHaveValue("");
  });

  it("says why an account was not created, keeping what was typed", async () => {
    const plane = controlPlane({ "POST /users": problem(409, "That email is taken.") });
    renderApp("/access/users", { controlPlane: plane });
    const form = await screen.findByRole("form", { name: "Create a local account" });
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "Kenji Mori");
    await userEvent.type(within(form).getByRole("textbox", { name: "Email" }), "k@example.test");
    await userEvent.click(within(form).getByRole("button", { name: "Create account" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not created: That email is taken.");
    expect(within(form).getByRole("textbox", { name: "Name" })).toHaveValue("Kenji Mori");
  });
});

describe("how each person signs in", () => {
  const people = [
    { ...tom, mfa_enrolled: true, mfa_enrolled_at: "2026-11-03T09:00:00Z" },
    { ...grace, sign_in_provider: { id: "ilune-entra-x", name: "Contoso staff" } },
    { ...priya, sign_in_provider: { id: "ilune-gone" } },
    {
      ...sam,
      mfa_enrolled: false,
      disabled_by: { actor: "user:https://ilune.example.test/dex#tom" },
    },
    { ...lena, subject: "ana", name: "Ana Lima", role: "viewer", local: true },
  ];
  const render = () =>
    renderApp("/access/users", {
      controlPlane: controlPlane({ "GET /users": { status: 200, body: people } }),
    });

  it("names the provider and its second factor for single sign-on", async () => {
    render();
    const sso = await rowOf("Grace Okafor");
    expect(within(sso).getByText("Single sign-on (Contoso staff)")).toBeVisible();
    expect(within(sso).getByText("Set by Contoso staff")).toBeVisible();
    const gone = await rowOf("Priya Nair");
    expect(within(gone).getByText("Single sign-on")).toBeVisible();
    expect(within(gone).getByText("Set by the provider")).toBeVisible();
  });

  it("says whether a local account set up an authenticator, or that it cannot tell", async () => {
    render();
    const set = await rowOf("Tom Becker");
    expect(within(set).getByText("Authenticator app")).toBeVisible();
    expect(within(set).getByText("Set up 3 Nov 2026")).toBeVisible();
    expect(within(set).getByRole("button", { name: "Reset authenticator" })).toBeVisible();
    const unknown = await rowOf("Ana Lima");
    expect(within(unknown).getByText("Unknown")).toBeVisible();
    expect(within(unknown).getByRole("button", { name: "Reset authenticator" })).toBeVisible();
  });

  it("says an account set up no authenticator, and who disabled it", async () => {
    render();
    const disabled = await rowOf("Sam Ortiz");
    expect(within(disabled).getByText("Not set up")).toBeVisible();
    expect(within(disabled).getByText("Disabled on 28 Oct 2026 by Tom Becker")).toBeVisible();
  });
});
