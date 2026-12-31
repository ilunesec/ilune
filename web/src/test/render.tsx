import { QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import { type InitialEntry, Outlet, RouterProvider, createMemoryRouter } from "react-router";
import { vi } from "vitest";

import { createApi } from "@/api/client";
import { type Services, ServicesContext } from "@/app/context";
import { createQueryClient } from "@/app/queryClient";
import { appRoutes } from "@/app/routes";
import type { Session } from "@/auth/session";

type Reply = { status: number; body?: unknown };
type Handler = (request: Request) => Reply | Promise<Reply>;

/** A control plane that answers by "METHOD /path" under /api/v1, and records what it got. */
export function fakeControlPlane(handlers: Record<string, Handler | Reply>) {
  const requests: Request[] = [];
  const fetcher = async (request: Request) => {
    requests.push(request.clone());
    const key = `${request.method} ${new URL(request.url).pathname.replace("/api/v1", "")}`;
    const handler = handlers[key];
    if (handler === undefined) throw new Error(`the fake control plane has no ${key}`);
    const reply = typeof handler === "function" ? await handler(request) : handler;
    if (reply.status === 204) return new Response(null, { status: 204 });
    const type = reply.status < 400 ? "application/json" : "application/problem+json";
    return new Response(JSON.stringify(reply.body ?? {}), {
      status: reply.status,
      headers: { "Content-Type": type },
    });
  };
  return { requests, fetch: fetcher as typeof fetch };
}

/** A signed-in session. The sign-in provider is across the network, so the session is faked. */
export function fakeSession(overrides: Partial<Session> = {}): Session {
  return {
    token: vi.fn<Session["token"]>(() => Promise.resolve("id-token")),
    signIn: vi.fn<Session["signIn"]>(() => Promise.resolve()),
    completeSignIn: vi.fn<Session["completeSignIn"]>(() => Promise.resolve("/")),
    signOut: vi.fn<Session["signOut"]>(() => Promise.resolve()),
    justSignedIn: vi.fn<Session["justSignedIn"]>(() => false),
    ...overrides,
  };
}

/** Renders the app at a path with a fake session and control plane. */
export function renderApp(
  path: InitialEntry,
  options: { session?: Session; controlPlane: ReturnType<typeof fakeControlPlane> },
) {
  const session = options.session ?? fakeSession();
  const services: Services = {
    config: { apiBase: "", oidc: { issuer: "https://idp.example.test", clientId: "ilune-web" } },
    session,
    api: createApi({
      apiBase: "http://ilune.example.test",
      token: () => session.token(),
      onUnauthorized: vi.fn<() => void>(),
      fetch: options.controlPlane.fetch,
    }),
  };
  const router = createMemoryRouter(
    [
      {
        element: (
          <ServicesContext value={services}>
            <Outlet />
          </ServicesContext>
        ),
        children: appRoutes,
      },
    ],
    { initialEntries: [path] },
  );
  const client = createQueryClient();
  const view = render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { ...view, router, session, client };
}
