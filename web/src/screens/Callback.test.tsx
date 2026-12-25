import { screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, fakeSession, renderApp } from "@/test/render";

describe("the sign-in callback", () => {
  it("returns to the page the person started from", async () => {
    const session = fakeSession({ completeSignIn: () => Promise.resolve("/reports") });
    const { router } = renderApp("/auth/callback?code=abc&state=xyz", {
      session,
      controlPlane: fakeControlPlane({
        "GET /me": { status: 200, body: { kind: "user", name: "Tom Becker", role: "viewer" } },
      }),
    });
    await waitFor(() => expect(router.state.location.pathname).toBe("/reports"));
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeVisible();
  });

  it("explains a callback that cannot be used", async () => {
    const session = fakeSession({
      completeSignIn: () => Promise.reject(new Error("No matching state found in storage")),
    });
    renderApp("/auth/callback?code=abc&state=old", { session, controlPlane: fakeControlPlane({}) });
    expect(await screen.findByRole("heading", { name: "Sign-in did not finish" })).toBeVisible();
    expect(screen.getByText(/No matching state found in storage/)).toBeVisible();
  });
});
