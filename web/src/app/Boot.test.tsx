import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider, createMemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";

import { createQueryClient } from "@/app/queryClient";
import { recheckSignIn } from "@/app/Boot";
import { routes } from "@/app/routes";

function renderBoot() {
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={createMemoryRouter(routes, { initialEntries: ["/signed-out"] })} />
    </QueryClientProvider>,
  );
}

describe("starting the app", () => {
  it("explains settings it cannot read, and tries again", async () => {
    const settings = {
      apiBase: "",
      oidc: { issuer: "https://idp.example.test", clientId: "ilune-web" },
    };
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response("", { status: 404, statusText: "Not Found" }))
      .mockResolvedValue(new Response(JSON.stringify(settings)));
    vi.stubGlobal("fetch", fetcher);
    renderBoot();
    expect(await screen.findByRole("heading", { name: "Ilune could not start" })).toBeVisible();
    expect(screen.getByText(/answered 404 Not Found/)).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: "Signed out" })).toBeVisible();
    expect(fetcher).toHaveBeenCalledWith("/config.json", { cache: "no-store" });
  });
});

describe("recheckSignIn", () => {
  it("asks the gate to check the session again", async () => {
    const queryClient = createQueryClient();
    const whoAmI = vi.fn<() => Promise<string>>().mockResolvedValue("me");
    await queryClient.fetchQuery({ queryKey: ["me"], queryFn: whoAmI });
    const observer = queryClient.getQueryCache().find({ queryKey: ["me"] });
    expect(observer?.state.isInvalidated).toBe(false);
    recheckSignIn(queryClient);
    expect(observer?.state.isInvalidated).toBe(true);
  });

  it("leaves a /me request in flight alone, so a refused /me cannot loop", () => {
    const queryClient = createQueryClient();
    void queryClient.fetchQuery({ queryKey: ["me"], queryFn: () => new Promise<string>(() => {}) });
    recheckSignIn(queryClient);
    const query = queryClient.getQueryCache().find({ queryKey: ["me"] });
    expect(query?.state.isInvalidated).toBe(false);
  });
});
