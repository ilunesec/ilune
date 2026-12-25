import { QueryClientProvider, focusManager } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createApi } from "@/api/client";
import { type Services, ServicesContext } from "@/app/context";
import { createQueryClient } from "@/app/queryClient";
import { useHealth, useSheets } from "@/identities/queries";
import { fakeControlPlane, fakeSession } from "@/test/render";

function setUp() {
  const plane = fakeControlPlane({
    "GET /sources": { status: 200, body: [] },
    "GET /health": {
      status: 200,
      body: { database: {}, scheduler: {}, api_tokens: {}, sources: [] },
    },
    "GET /integrations": { status: 200, body: [] },
  });
  const session = fakeSession();
  const services: Services = {
    config: { apiBase: "", oidc: { issuer: "https://idp.example.test", clientId: "ilune-web" } },
    session,
    api: createApi({
      apiBase: "http://ilune.example.test",
      token: () => session.token(),
      onUnauthorized: vi.fn<() => void>(),
      fetch: plane.fetch,
    }),
  };
  const client = createQueryClient();
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>
      <ServicesContext value={services}>{children}</ServicesContext>
    </QueryClientProvider>
  );
  const reads = (path: string) =>
    plane.requests.filter((request) => new URL(request.url).pathname === `/api/v1${path}`).length;
  const mount = async () => {
    const view = renderHook(() => useSheets(), { wrapper });
    await waitFor(() => {
      expect(view.result.current.sources.isSuccess).toBe(true);
      expect(view.result.current.health.isSuccess).toBe(true);
    });
    return view;
  };
  const mountHealth = () => renderHook(() => useHealth(), { wrapper });
  return { reads, mount, mountHealth };
}

/** Leaves and returns to the window, then lets any refetch that starts reach the network. */
async function refocus() {
  await act(async () => {
    focusManager.setFocused(false);
    focusManager.setFocused(true);
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

describe("useSheets", () => {
  afterEach(() => {
    vi.useRealTimers();
    focusManager.setFocused(undefined);
  });

  it("reuses sources and health across pages for 30 seconds", async () => {
    const { reads, mount, mountHealth } = setUp();
    (await mount()).unmount();
    await mount();
    mountHealth();
    await refocus();
    expect(reads("/sources")).toBe(1);
    expect(reads("/health")).toBe(1);
  });

  it("refetches sources and health when the window regains focus after 30 seconds", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { reads, mount } = setUp();
    await mount();
    vi.setSystemTime(Date.now() + 31_000);
    await refocus();
    expect(reads("/sources")).toBe(2);
    expect(reads("/health")).toBe(2);
  });

  it("refetches sources and health when a page opens after 30 seconds", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { reads, mount } = setUp();
    (await mount()).unmount();
    vi.setSystemTime(Date.now() + 31_000);
    await mount();
    await waitFor(() => {
      expect(reads("/sources")).toBe(2);
      expect(reads("/health")).toBe(2);
    });
  });
});
