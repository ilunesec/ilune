import type { QueryClient } from "@tanstack/react-query";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const SECRET = "SECRET-VALUE-MUST-NEVER-APPEAR";
const NEW_PASSWORD = `${SECRET}-new`;

const tom = {
  kind: "user",
  name: "Tom Becker",
  role: "operator",
  issuer: "https://ilune.example.test/dex",
  subject: "tom",
  local: true,
};

const priya = {
  kind: "user",
  name: "Priya Nair",
  role: "viewer",
  issuer: "https://ilune.example.test/dex",
  subject: "priya",
  local: false,
  sign_in_provider: { id: "entra-contoso", name: "Contoso staff" },
};

type Handlers = Parameters<typeof fakeControlPlane>[0];
type Plane = ReturnType<typeof fakeControlPlane>;

function controlPlane(overrides: Handlers = {}, me: object = tom) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: me },
    "GET /tokens": { status: 200, body: [] },
    ...overrides,
  });
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

/** Adds a Retry-After header to every refusal the fake control plane gives. */
function withRetryAfter(plane: Plane, seconds: string): Plane {
  const fetcher = async (request: Request) => {
    const response = await plane.fetch(request);
    if (response.ok) return response;
    const headers = new Headers(response.headers);
    headers.set("Retry-After", seconds);
    return new Response(await response.text(), { status: response.status, headers });
  };
  return { requests: plane.requests, fetch: fetcher as typeof fetch };
}

function sent(plane: Plane, method: string, path: string) {
  return plane.requests.filter(
    (request) => request.method === method && new URL(request.url).pathname === `/api/v1${path}`,
  );
}

function cachesHold(client: QueryClient, text: string): boolean {
  const queries = client
    .getQueryCache()
    .getAll()
    .map((query) => query.state);
  const mutations = client
    .getMutationCache()
    .getAll()
    .map((mutation) => mutation.state);
  return JSON.stringify([queries, mutations]).includes(text);
}

function field(form: HTMLElement, label: string): HTMLInputElement {
  return within(form).getByLabelText(new RegExp(`^${label}`));
}

/** Clears before typing, because user-event's own record of a value misses a form reset. */
async function retype(input: HTMLInputElement, text: string) {
  await userEvent.clear(input);
  if (text !== "") await userEvent.type(input, text);
}

async function changePassword(current: string, next: string, repeat = next) {
  const form = await screen.findByRole("form", { name: "Change your password" });
  await retype(field(form, "Current password"), current);
  await retype(field(form, "New password"), next);
  await retype(field(form, "Repeat new password"), repeat);
  await userEvent.click(within(form).getByRole("button", { name: "Change password" }));
  return form;
}

function expectEmptied(form: HTMLElement) {
  for (const label of ["Current password", "New password", "Repeat new password"]) {
    expect(field(form, label)).toHaveValue("");
  }
}

async function openReset() {
  await userEvent.click(await screen.findByRole("button", { name: "Reset my authenticator" }));
  return screen.getByRole("form", { name: "Reset your authenticator" });
}

async function resetAuthenticator(current: string) {
  const form = await openReset();
  if (current !== "") await userEvent.type(field(form, "Current password"), current);
  await userEvent.click(within(form).getByRole("button", { name: "Reset authenticator" }));
  return form;
}

describe("Reaching Your settings", () => {
  it("links to it from the account menu, and the menu link opens the page", async () => {
    const { router } = renderApp("/", { controlPlane: controlPlane() });
    const link = await screen.findByRole("link", { name: "Your settings", hidden: true });
    const signOut = screen.getByRole("button", { name: "Sign out", hidden: true });
    expect(link.closest("[popover]")).toBe(signOut.closest("[popover]"));
    expect(link.compareDocumentPosition(signOut) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await userEvent.click(link);
    expect(await screen.findByRole("heading", { name: "Your settings" })).toBeVisible();
    expect(router.state.location.pathname).toBe("/settings");
  });

  it("names the person and their role, and signs them out", async () => {
    const { session } = renderApp("/settings", { controlPlane: controlPlane() });
    expect(
      await screen.findByText("Tom Becker · Operator · signs in with a local account", {
        selector: ".lede",
      }),
    ).toBeVisible();
    expect(document.title).toContain("Your settings");
    const head = screen.getByRole("heading", { name: "Your settings" }).closest(".page-head");
    if (!(head instanceof HTMLElement)) throw new Error("the page has no head");
    await userEvent.click(within(head).getByRole("button", { name: "Sign out" }));
    expect(session.signOut).toHaveBeenCalledOnce();
  });
});

describe("The display name", () => {
  it("saves a new name and shows it at once in the top bar", async () => {
    const plane = controlPlane({
      "PATCH /me": async (request) => ({
        status: 200,
        body: { ...tom, name: ((await request.json()) as { name: string }).name },
      }),
    });
    renderApp("/settings", { controlPlane: plane });
    const name = await screen.findByLabelText(/^Display name/);
    const save = screen.getByRole("button", { name: "Save name" });
    expect(save).toBeDisabled();
    await userEvent.clear(name);
    expect(save).toBeDisabled();
    await userEvent.type(name, "  Tom B.  ");
    await userEvent.click(save);
    expect(await screen.findByText("Saved.")).toBeVisible();
    const patches = sent(plane, "PATCH", "/me");
    expect(patches).toHaveLength(1);
    expect(await patches[0]?.json()).toEqual({ name: "Tom B." });
    expect(screen.getByRole("button", { name: "Tom B. · Operator, account menu" })).toBeVisible();
    expect(
      screen.getByText("Tom B. · Operator · signs in with a local account", { selector: ".lede" }),
    ).toBeVisible();
  });

  it("keeps the new name when an older read of who is signed in answers after it", async () => {
    const reads: Array<(reply: { status: number; body: object }) => void> = [];
    let first = true;
    const plane = fakeControlPlane({
      "GET /me": () => {
        if (first) {
          first = false;
          return { status: 200, body: tom };
        }
        return new Promise((resolve) => {
          reads.push(resolve);
        });
      },
      "PATCH /me": { status: 200, body: { ...tom, name: "Tom B." } },
    });
    const { client } = renderApp("/settings", { controlPlane: plane });
    const name = await screen.findByLabelText(/^Display name/);
    void client.invalidateQueries({ queryKey: ["me"] });
    await waitFor(() => expect(reads).toHaveLength(1));
    await userEvent.clear(name);
    await userEvent.type(name, "Tom B.");
    await userEvent.click(screen.getByRole("button", { name: "Save name" }));
    expect(await screen.findByText("Saved.")).toBeVisible();
    reads[0]?.({ status: 200, body: tom });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.getByRole("button", { name: "Tom B. · Operator, account menu" })).toBeVisible();
  });

  it("says why a name was refused", async () => {
    const plane = controlPlane({
      "PATCH /me": problem(400, "a name must be 1 to 100 bytes, without control characters"),
    });
    renderApp("/settings", { controlPlane: plane });
    await userEvent.type(await screen.findByLabelText(/^Display name/), "x");
    await userEvent.click(screen.getByRole("button", { name: "Save name" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not saved: a name must be 1 to 100 bytes, without control characters",
    );
    expect(screen.getByText(/^Tom Becker · Operator/, { selector: ".lede" })).toBeVisible();
  });
});

describe("Someone who signs in through single sign-on", () => {
  it("names their provider and offers no field to change", async () => {
    const plane = controlPlane({}, priya);
    renderApp("/settings", { controlPlane: plane });
    expect(
      await screen.findByText("Priya Nair · Viewer · signs in with Contoso staff", {
        selector: ".lede",
      }),
    ).toBeVisible();
    const profile = screen.getByRole("region", { name: "Profile" });
    expect(within(profile).getByText("Priya Nair")).toBeVisible();
    expect(within(profile).getByText(/comes from Contoso staff/)).toBeVisible();
    const password = screen.getByRole("region", { name: "Password and authenticator" });
    expect(
      within(password).getByText(
        "Your password and multi-factor sign-in are managed by Contoso staff, not Ilune.",
      ),
    ).toBeVisible();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(document.querySelector(".settings-grid input")).toBeNull();
    expect(screen.queryByRole("button", { name: /Save name|Change password|Reset my/ })).toBeNull();
  });

  it("names the provider by its ID when Ilune has not read its name", async () => {
    renderApp("/settings", {
      controlPlane: controlPlane({}, { ...priya, sign_in_provider: { id: "entra-contoso" } }),
    });
    expect(await screen.findByText(/managed by entra-contoso, not Ilune/)).toBeVisible();
  });

  it("names the provider by its ID when its name is blank", async () => {
    const blank = { ...priya, sign_in_provider: { id: "entra-contoso", name: " " } };
    renderApp("/settings", { controlPlane: controlPlane({}, blank) });
    expect(await screen.findByText(/^Your name comes from entra-contoso\./)).toBeVisible();
  });

  it("says single sign-on when the provider is not one Ilune runs", async () => {
    const { sign_in_provider: _, ...elsewhere } = priya;
    renderApp("/settings", { controlPlane: controlPlane({}, elsewhere) });
    expect(
      await screen.findByText("Priya Nair · Viewer · signs in with your single sign-on provider", {
        selector: ".lede",
      }),
    ).toBeVisible();
  });

  it("offers nothing to change when the control plane does not say how they sign in", async () => {
    const { local: _, ...unsaid } = tom;
    renderApp("/settings", { controlPlane: controlPlane({}, unsaid) });
    expect(await screen.findByText("Tom Becker · Operator", { selector: ".lede" })).toBeVisible();
    expect(screen.getByText(/did not say how you sign in/)).toBeVisible();
    expect(screen.queryByRole("region", { name: "Password and authenticator" })).toBeNull();
    expect(document.querySelector(".settings-grid input")).toBeNull();
  });
});

describe("Changing the password", () => {
  it("asks the browser for the right passwords to fill", async () => {
    renderApp("/settings", { controlPlane: controlPlane() });
    const form = await screen.findByRole("form", { name: "Change your password" });
    expect(field(form, "Current password")).toHaveAttribute("autocomplete", "current-password");
    expect(field(form, "New password")).toHaveAttribute("autocomplete", "new-password");
    expect(field(form, "Repeat new password")).toHaveAttribute("autocomplete", "new-password");
    for (const label of ["Current password", "New password", "Repeat new password"]) {
      expect(field(form, label)).toHaveAttribute("type", "password");
    }
  });

  it("sends the change, empties the form and says what happens to sessions", async () => {
    const plane = controlPlane({ "POST /me/password": { status: 204 } });
    const { client } = renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByText("Password changed.")).toBeVisible();
    expect(screen.getByText(/signed out everywhere. Sign in again/)).toBeVisible();
    const posts = sent(plane, "POST", "/me/password");
    expect(posts).toHaveLength(1);
    expect(await posts[0]?.json()).toEqual({
      current_password: SECRET,
      new_password: NEW_PASSWORD,
    });
    expectEmptied(form);
    expect(cachesHold(client, SECRET)).toBe(false);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(SECRET);
    expect(document.body.innerHTML).not.toContain(SECRET);
  });

  it.each([
    ["no current password", "", NEW_PASSWORD, NEW_PASSWORD, "Enter your current password."],
    ["a new password too short", SECRET, "fourteen-chars", "fourteen-chars", "at least 15"],
    [
      "14 characters that are 28 UTF-16 units",
      SECRET,
      "😀".repeat(14),
      "😀".repeat(14),
      "at least 15",
    ],
    ["a new password over 72 bytes", SECRET, "€".repeat(25), "€".repeat(25), "at most 72 bytes"],
    ["repeats that differ", SECRET, NEW_PASSWORD, `${NEW_PASSWORD}x`, "do not match"],
  ])("sends nothing for %s, and keeps what was typed", async (_, current, next, repeat, words) => {
    const plane = controlPlane();
    renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(current, next, repeat);
    expect(await screen.findByRole("alert")).toHaveTextContent(words);
    expect(sent(plane, "POST", "/me/password")).toHaveLength(0);
    expect(field(form, "New password")).toHaveValue(next);
  });

  it("accepts exactly 15 characters, counted as characters, not bytes", async () => {
    const plane = controlPlane({ "POST /me/password": { status: 204 } });
    renderApp("/settings", { controlPlane: plane });
    await changePassword(SECRET, "é".repeat(15));
    expect(await screen.findByText("Password changed.")).toBeVisible();
    expect(sent(plane, "POST", "/me/password")).toHaveLength(1);
  });
});

describe("Refusals of a password change", () => {
  it("says a wrong current password was refused, and empties the form", async () => {
    const plane = controlPlane({
      "POST /me/password": problem(400, "the current password is not right"),
    });
    renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not changed: the current password is not right",
    );
    expectEmptied(form);
  });

  it("says how long to wait after too many wrong passwords", async () => {
    const plane = withRetryAfter(
      controlPlane({ "POST /me/password": problem(429, "too many wrong passwords") }),
      "900",
    );
    renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Too many wrong passwords. Try again in 15 minutes.",
    );
    expectEmptied(form);
  });

  it("asks to try again in a moment while another attempt is being checked", async () => {
    const plane = withRetryAfter(
      controlPlane({ "POST /me/password": problem(429, "another check is running") }),
      "1",
    );
    renderApp("/settings", { controlPlane: plane });
    await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune is busy with another password check. Try again in a moment.",
    );
  });

  it("gives the control plane's words when the wait cannot be read", async () => {
    const plane = controlPlane({
      "POST /me/password": problem(429, "too many wrong passwords; try again later"),
    });
    renderApp("/settings", { controlPlane: plane });
    await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Too many wrong passwords; try again later",
    );
  });
});

describe("Answers that are not refusals", () => {
  it("says the password changed when only ending the sessions failed", async () => {
    const plane = controlPlane({
      "POST /me/password": problem(
        500,
        "the password changed, but ending the account's sessions failed; change it again to end them",
      ),
    });
    renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByText(/could not end your sign-in sessions/)).toBeVisible();
    expect(screen.getByText(/can sign in again without the new password/)).toBeVisible();
    expect(screen.getByText(/with the new password as the current one/)).toBeVisible();
    expect(screen.queryByText(/may or may not have changed/)).toBeNull();
    expectEmptied(form);
  });

  it("says open pages may still work when the change could not be recorded", async () => {
    const plane = controlPlane({
      "POST /me/password": problem(
        500,
        "the password changed, but recording the change failed, so open pages may still work; " +
          "change it again",
      ),
    });
    renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByText(/open pages may still work/)).toBeVisible();
    expect(screen.queryByText(/could not end your sign-in sessions/)).toBeNull();
    expect(screen.queryByText(/may or may not have changed/)).toBeNull();
    expectEmptied(form);
  });

  it("says before the change that it signs you out everywhere", async () => {
    renderApp("/settings", { controlPlane: controlPlane() });
    const form = await screen.findByRole("form", { name: "Change your password" });
    expect(within(form).getByText(/signs you out everywhere, this page included/)).toBeVisible();
  });

  it("says the change may have happened when the answer is not a refusal", async () => {
    const plane = controlPlane({ "POST /me/password": problem(500, "") });
    renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByRole("alert")).toHaveTextContent(/may or may not have changed/);
    expectEmptied(form);
  });

  it("drops an earlier success when the next attempt is refused before sending", async () => {
    const plane = controlPlane({ "POST /me/password": { status: 204 } });
    renderApp("/settings", { controlPlane: plane });
    await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByText("Password changed.")).toBeVisible();
    await changePassword(SECRET, "short", "short");
    expect(await screen.findByRole("alert")).toHaveTextContent("at least 15");
    expect(screen.queryByText("Password changed.")).toBeNull();
  });

  it("says the change may have happened when the control plane cannot be reached", async () => {
    const plane = controlPlane({
      "POST /me/password": () => Promise.reject(new TypeError("Failed to fetch")),
    });
    renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(SECRET, NEW_PASSWORD);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /may or may not have changed.*Failed to fetch/,
    );
    expectEmptied(form);
  });

  it("sends one change while one is under way", async () => {
    const answers: Array<(reply: { status: number }) => void> = [];
    const plane = controlPlane({
      "POST /me/password": () =>
        new Promise((resolve) => {
          answers.push(resolve);
        }),
    });
    renderApp("/settings", { controlPlane: plane });
    const form = await changePassword(SECRET, NEW_PASSWORD);
    const button = within(form).getByRole("button", { name: "Changing…" });
    expect(button).toBeDisabled();
    expect(field(form, "Current password")).toBeDisabled();
    answers[0]?.({ status: 204 });
    expect(await screen.findByText("Password changed.")).toBeVisible();
    expect(sent(plane, "POST", "/me/password")).toHaveLength(1);
  });
});

describe("Resetting the authenticator", () => {
  it("explains what happens, asks for the password and resets", async () => {
    const plane = controlPlane({ "POST /me/mfa-reset": { status: 204 } });
    const { client } = renderApp("/settings", { controlPlane: plane });
    const form = await openReset();
    expect(form).toHaveTextContent(/next sign-in shows a new QR code/);
    expect(form).toHaveTextContent(/You stay signed in here/);
    expect(field(form, "Current password")).toHaveAttribute("autocomplete", "current-password");
    await userEvent.type(field(form, "Current password"), SECRET);
    await userEvent.click(within(form).getByRole("button", { name: "Reset authenticator" }));
    expect(await screen.findByText("Authenticator reset.")).toBeVisible();
    const posts = sent(plane, "POST", "/me/mfa-reset");
    expect(posts).toHaveLength(1);
    expect(await posts[0]?.json()).toEqual({ current_password: SECRET });
    expect(cachesHold(client, SECRET)).toBe(false);
    expect(document.body.innerHTML).not.toContain(SECRET);
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.getByRole("button", { name: "Reset my authenticator" })).toBeVisible();
  });

  it("moves focus to each step and back to where it started", async () => {
    const plane = controlPlane({ "POST /me/mfa-reset": { status: 204 } });
    renderApp("/settings", { controlPlane: plane });
    let form = await openReset();
    expect(field(form, "Current password")).toHaveFocus();
    await userEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: "Reset my authenticator" })).toHaveFocus();
    form = await openReset();
    await userEvent.type(field(form, "Current password"), SECRET);
    await userEvent.click(within(form).getByRole("button", { name: "Reset authenticator" }));
    expect(await screen.findByRole("button", { name: "Close" })).toHaveFocus();
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.getByRole("button", { name: "Reset my authenticator" })).toHaveFocus();
  });

  it("sends nothing without the current password", async () => {
    const plane = controlPlane();
    renderApp("/settings", { controlPlane: plane });
    await resetAuthenticator("");
    expect(await screen.findByRole("alert")).toHaveTextContent("Enter your current password.");
    expect(sent(plane, "POST", "/me/mfa-reset")).toHaveLength(0);
  });

  it("closes on Cancel without sending", async () => {
    const plane = controlPlane();
    renderApp("/settings", { controlPlane: plane });
    const form = await openReset();
    await userEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("form", { name: "Reset your authenticator" })).toBeNull();
    expect(sent(plane, "POST", "/me/mfa-reset")).toHaveLength(0);
  });

  it("says a wrong password was refused, and empties the field", async () => {
    const plane = controlPlane({
      "POST /me/mfa-reset": problem(400, "the current password is not right"),
    });
    renderApp("/settings", { controlPlane: plane });
    const form = await resetAuthenticator(SECRET);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not reset: the current password is not right",
    );
    expect(field(form, "Current password")).toHaveValue("");
  });

  it("says how long to wait after too many wrong passwords", async () => {
    const plane = withRetryAfter(
      controlPlane({ "POST /me/mfa-reset": problem(429, "too many wrong passwords") }),
      "840",
    );
    renderApp("/settings", { controlPlane: plane });
    await resetAuthenticator(SECRET);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Too many wrong passwords. Try again in 14 minutes.",
    );
  });

  it("says the reset may have happened when the answer is not a refusal", async () => {
    const plane = controlPlane({ "POST /me/mfa-reset": problem(502, "") });
    renderApp("/settings", { controlPlane: plane });
    await resetAuthenticator(SECRET);
    expect(await screen.findByRole("alert")).toHaveTextContent(/may or may not have been reset/);
  });
});
