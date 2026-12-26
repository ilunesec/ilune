import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import type { Session } from "@/auth/session";

import { fakeControlPlane, fakeSession, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };

describe("signing in", () => {
  it("sends a visitor without a session to the provider, back to the same page", async () => {
    const session = fakeSession({ token: () => Promise.resolve(undefined) });
    renderApp("/scans?source=1#runs", { session, controlPlane: fakeControlPlane({}) });
    expect(await screen.findByText("Signing in…")).toBeVisible();
    await waitFor(() => expect(session.signIn).toHaveBeenCalledWith("/scans?source=1#runs"));
  });

  it("explains a token the control plane refuses right after signing in", async () => {
    const session = fakeSession({ justSignedIn: () => true });
    renderApp("/", {
      session,
      controlPlane: fakeControlPlane({
        "GET /me": {
          status: 401,
          body: { title: "Unauthenticated", status: 401, detail: "bad audience" },
        },
      }),
    });
    expect(await screen.findByRole("heading", { name: "Ilune refused the sign-in" })).toBeVisible();
    expect(screen.getByText("bad audience")).toBeVisible();
    expect(session.signIn).not.toHaveBeenCalled();
  });

  it("offers a retry when the control plane fails", async () => {
    let calls = 0;
    const controlPlane = fakeControlPlane({
      "GET /me": () => {
        calls += 1;
        return calls === 1
          ? { status: 503, body: { title: "Unavailable", status: 503, detail: "database down" } }
          : { status: 200, body: viewer };
      },
    });
    renderApp("/", { controlPlane });
    expect(await screen.findByRole("heading", { name: "Ilune is not answering" })).toBeVisible();
    expect(screen.getByText("database down")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeVisible();
  });
});

describe("the shell", () => {
  it("lists every section and marks the current one", async () => {
    renderApp("/identities", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: viewer } }),
    });
    const nav = await screen.findByRole("navigation", { name: "Main" });
    const links = within(nav).getAllByRole("link");
    expect(links.map((link) => link.textContent)).toEqual([
      "Overview",
      "Identities",
      "Reports",
      "Scanner & Sources",
    ]);
    expect(within(nav).getByRole("link", { name: "Identities" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(within(nav).getByRole("link", { name: "Overview" })).not.toHaveAttribute("aria-current");
    expect(document.title).toBe("Identities · Ilune");
  });
});

describe("the Scanner & Sources section", () => {
  it.each(["/scans", "/sources", "/sources/new", "/history"])(
    "marks Scanner & Sources current at %s",
    async (path) => {
      renderApp(path, {
        controlPlane: fakeControlPlane({
          "GET /me": { status: 200, body: viewer },
          "GET /sources": { status: 200, body: [] },
          "GET /scanners": { status: 200, body: [] },
          "GET /integrations": { status: 200, body: [] },
          "GET /health": { status: 200, body: { sources: [] } },
        }),
      });
      const nav = await screen.findByRole("navigation", { name: "Main" });
      expect(within(nav).getByRole("link", { name: "Scanner & Sources" })).toHaveAttribute(
        "aria-current",
        "page",
      );
    },
  );

  it("marks no section current at an address that only starts like one", async () => {
    renderApp("/sourcesfoo", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: viewer } }),
    });
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).getByRole("link", { name: "Scanner & Sources" })).not.toHaveAttribute(
      "aria-current",
    );
  });

  it.each(["viewer", "operator"])("offers no User management to a %s", async (role) => {
    renderApp("/", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: { ...viewer, role } } }),
    });
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).queryByRole("link", { name: "User management" })).toBeNull();
  });

  it("offers User management to an Administrator", async () => {
    renderApp("/", {
      controlPlane: fakeControlPlane({
        "GET /me": { status: 200, body: { ...viewer, role: "administrator" } },
      }),
    });
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).getByRole("link", { name: "User management" })).toBeVisible();
  });

  it("sends a Viewer who opens User management to the Overview", async () => {
    renderApp("/access", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: viewer } }),
    });
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeVisible();
    expect(screen.queryByRole("heading", { name: "User management" })).toBeNull();
  });

  it("says who is signed in, with their role, and signs them out", async () => {
    const { session } = renderApp("/", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: viewer } }),
    });
    expect(
      await screen.findByRole("button", { name: "Tom Becker · Viewer, account menu" }),
    ).toBeVisible();
    // jsdom does not implement popovers, so the menu cannot open here. The button must still point
    // at it, and Sign out must work once it is open.
    const menu = screen.getByRole("button", { name: /account menu/ }).getAttribute("popovertarget");
    const signOut = screen.getByRole("button", { name: "Sign out", hidden: true });
    expect(signOut.closest("[popover]")?.id).toBe(menu);
    await userEvent.click(signOut);
    expect(session.signOut).toHaveBeenCalledOnce();
  });

  it("answers an unknown path inside the app", async () => {
    renderApp("/nowhere", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: viewer } }),
    });
    expect(await screen.findByRole("heading", { name: "Page not found" })).toBeVisible();
    expect(screen.getByText("/nowhere")).toBeVisible();
    expect(screen.getByRole("link", { name: "search identities" })).toHaveAttribute(
      "href",
      "/identities",
    );
  });

  it("switches between the light and dark themes", async () => {
    renderApp("/", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: viewer } }),
    });
    await screen.findByRole("heading", { name: "Overview" });
    await userEvent.click(screen.getByRole("button", { name: "Switch to dark theme" }));
    expect(document.documentElement.dataset["theme"]).toBe("dark");
    await userEvent.click(screen.getByRole("button", { name: "Switch to light theme" }));
    expect(document.documentElement.dataset["theme"]).toBeUndefined();
  });
});

describe("waiting for a role", () => {
  const pending = { kind: "user", name: "Lena Fischer" };
  // Ilune has no Administrator yet, so the bootstrap token can still be claimed.
  const unclaimed = { ...pending, bootstrap_open: true };

  it("holds someone without a role outside the app", async () => {
    renderApp("/identities", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: pending } }),
    });
    expect(await screen.findByRole("heading", { name: "Waiting for access" })).toBeVisible();
    expect(screen.queryByRole("navigation", { name: "Main" })).toBeNull();
    expect(screen.getByRole("button", { name: /Waiting for a role, account menu/ })).toBeVisible();
  });

  it("lets them reload once a role is given, without leaving the page", async () => {
    let given = false;
    renderApp("/identities", {
      controlPlane: fakeControlPlane({
        "GET /me": () => ({ status: 200, body: given ? { ...pending, role: "viewer" } : pending }),
      }),
    });
    expect(await screen.findByRole("heading", { name: "Waiting for access" })).toBeVisible();
    given = true;
    await userEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(await screen.findByRole("navigation", { name: "Main" })).toBeVisible();
  });

  it("asks someone arriving after setup to name themselves, not for a token", async () => {
    const { session } = renderApp("/", {
      controlPlane: fakeControlPlane({ "GET /me": { status: 200, body: pending } }),
    });
    expect(await screen.findByText(/Tell them you signed in as/)).toHaveTextContent(
      "Tell them you signed in as Lena Fischer",
    );
    expect(screen.queryByLabelText(/Bootstrap token/)).toBeNull();
    expect(screen.queryByRole("heading", { name: /Setting up Ilune/ })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
    expect(session.signOut).toHaveBeenCalledOnce();
  });

  it("lets the first Administrator claim access with the bootstrap token", async () => {
    let claimed = false;
    const controlPlane = fakeControlPlane({
      "GET /me": () => ({
        status: 200,
        body: claimed ? { ...pending, role: "administrator" } : unclaimed,
      }),
      "POST /bootstrap/claim": () => {
        claimed = true;
        return { status: 204 };
      },
    });
    renderApp("/", { controlPlane });
    await userEvent.type(await screen.findByLabelText(/Bootstrap token/), "  boot-123  ");
    await userEvent.click(screen.getByRole("button", { name: "Claim administrator access" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeVisible();
    const claim = controlPlane.requests.find((request) => request.method === "POST");
    expect(await claim?.json()).toEqual({ token: "boot-123" });
  });

  it("explains a refused bootstrap token", async () => {
    renderApp("/", {
      controlPlane: fakeControlPlane({
        "GET /me": { status: 200, body: unclaimed },
        "POST /bootstrap/claim": { status: 403, body: { title: "Forbidden", status: 403 } },
      }),
    });
    const input = await screen.findByLabelText(/Bootstrap token/);
    await userEvent.type(input, "used-token");
    await userEvent.click(screen.getByRole("button", { name: "Claim administrator access" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Ilune did not accept that token");
    expect(input).toHaveAttribute("aria-invalid", "true");
  });

  it("masks the bootstrap token and keeps it nowhere after a failed claim", async () => {
    const token = "ilune_bootstrap_TOKEN-MUST-NEVER-STAY";
    const { client } = renderApp("/", {
      controlPlane: fakeControlPlane({
        "GET /me": { status: 200, body: unclaimed },
        "POST /bootstrap/claim": { status: 403, body: { title: "Forbidden", status: 403 } },
      }),
    });
    const input: HTMLInputElement = await screen.findByLabelText(/Bootstrap token/);
    expect(input).toHaveAttribute("type", "password");
    expect(input).toHaveAttribute("autocomplete", "one-time-code");
    expect(
      screen.getByText("ilune-server bootstrap-token", { selector: "small code" }),
    ).toBeVisible();
    await userEvent.type(input, token);
    await userEvent.click(screen.getByRole("button", { name: "Claim administrator access" }));
    await screen.findByRole("alert");
    expect(input.value).toBe("");
    const caches = JSON.stringify([
      client
        .getQueryCache()
        .getAll()
        .map((query) => query.state),
      client
        .getMutationCache()
        .getAll()
        .map((mutation) => mutation.state),
    ]);
    expect(caches).not.toContain(token);
  });
});

describe("an unreachable sign-in provider", () => {
  it("says so instead of waiting, and tries again", async () => {
    const signIn = vi
      .fn<Session["signIn"]>()
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValue();
    const session = fakeSession({ token: () => Promise.resolve(undefined), signIn });
    renderApp("/", { session, controlPlane: fakeControlPlane({}) });
    expect(
      await screen.findByRole("heading", { name: "The sign-in provider is not answering" }),
    ).toBeVisible();
    expect(screen.getByText("Failed to fetch")).toBeVisible();
    expect(screen.getByText("https://idp.example.test")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Signing in…")).toBeVisible();
    expect(signIn).toHaveBeenCalledTimes(2);
  });
});
