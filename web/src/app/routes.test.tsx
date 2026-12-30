import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider, createMemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type * as accountMenu from "@/shell/AccountMenu";
import { createQueryClient } from "@/app/queryClient";
import { routes } from "@/app/routes";
import { fakeControlPlane, fakeSession, renderApp } from "@/test/render";

/** The parts that throw when a test names them here. */
const broken = vi.hoisted(() => new Set<"reports" | "accountMenu" | "session">());
const DETAIL = "cannot read properties of undefined";

vi.mock("@/overview/OverviewPage", () => ({ OverviewPage: () => <h1>Overview page</h1> }));
vi.mock("@/reports/ReportsPage", () => ({
  ReportsPage: () => {
    if (broken.has("reports")) throw new TypeError(DETAIL);
    return <h1>Reports page</h1>;
  },
}));
vi.mock("@/shell/AccountMenu", async (importOriginal) => {
  const actual = await importOriginal<typeof accountMenu>();
  return {
    AccountMenu: (props: Parameters<typeof actual.AccountMenu>[0]) => {
      if (broken.has("accountMenu")) throw new TypeError(DETAIL);
      return <actual.AccountMenu {...props} />;
    },
  };
});
// The sign-in provider is across the network, so the session is faked.
vi.mock("@/auth/session", () => ({
  createSession: () => {
    if (broken.has("session")) throw new TypeError(DETAIL);
    return fakeSession();
  },
}));

const signedIn = () =>
  fakeControlPlane({
    "GET /me": { status: 200, body: { name: "Robin Example", role: "viewer" } },
  });

/** React and React Router both report a render error here, in production builds too. */
let consoleError: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  broken.clear();
  consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
});

function expectNoDetail() {
  expect(document.body).not.toHaveTextContent(DETAIL);
  expect(document.body).not.toHaveTextContent("TypeError");
  expect(consoleError).toHaveBeenCalledWith(
    expect.anything(),
    expect.objectContaining({ message: DETAIL }),
  );
}

describe("a page that crashes", () => {
  it("says so in the page area, and keeps the navigation", async () => {
    broken.add("reports");
    renderApp("/reports", { controlPlane: signedIn() });

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Try again, or go to the overview.");
    expect(screen.getByRole("main")).toContainElement(alert);
    expect(screen.getByRole("heading", { name: "Something went wrong" })).toBeVisible();
    expect(screen.getByRole("navigation", { name: "Main" })).toBeVisible();
    expect(document.title).toBe("Something went wrong · Ilune");
    expectNoDetail();
  });

  it("is left behind by opening another page", async () => {
    broken.add("reports");
    renderApp("/reports", { controlPlane: signedIn() });
    await screen.findByRole("alert");

    const nav = screen.getByRole("navigation", { name: "Main" });
    await userEvent.click(within(nav).getByRole("link", { name: "Overview" }));

    expect(await screen.findByRole("heading", { name: "Overview page" })).toBeVisible();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("offers the overview and a reload", async () => {
    broken.add("reports");
    const { router } = renderApp("/reports", { controlPlane: signedIn() });
    await screen.findByRole("alert");
    const navigate = vi.spyOn(router, "navigate");

    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(navigate).toHaveBeenCalledWith(0);

    await userEvent.click(screen.getByRole("link", { name: "Go to the overview" }));
    expect(await screen.findByRole("heading", { name: "Overview page" })).toBeVisible();
  });
});

/** Renders the app as it starts for real, with Boot loading its settings first. */
function renderFromStart(path: string) {
  const settings = {
    apiBase: "http://ilune.example.test",
    oidc: { issuer: "https://idp.example.test", clientId: "ilune-web" },
  };
  const controlPlane = signedIn();
  vi.stubGlobal("fetch", (input: Request | string) =>
    typeof input === "string"
      ? Promise.resolve(new Response(JSON.stringify(settings)))
      : controlPlane.fetch(input),
  );
  render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={createMemoryRouter(routes, { initialEntries: [path] })} />
    </QueryClientProvider>,
  );
}

describe("a crash outside the pages", () => {
  it.each([
    { when: "the app's frame fails", part: "accountMenu" },
    { when: "starting fails, with no services to rely on", part: "session" },
  ] as const)("shows the full screen when $when", async ({ part }) => {
    broken.add(part);
    renderFromStart("/reports");

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Try again, or go to the overview.");
    expect(screen.getAllByRole("main")).toHaveLength(1);
    expect(screen.getByRole("heading", { name: "Something went wrong" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Try again" })).toBeVisible();
    expect(screen.getByRole("link", { name: "Go to the overview" })).toBeVisible();
    expect(screen.queryByRole("navigation", { name: "Main" })).not.toBeInTheDocument();
    expect(document.title).toBe("Something went wrong · Ilune");
    expectNoDetail();
  });

  it("shows the full screen when the browser blocks site data", async () => {
    broken.add("session");
    const storage = vi.spyOn(window, "localStorage", "get").mockImplementation(() => {
      throw new DOMException("denied", "SecurityError");
    });
    try {
      renderFromStart("/reports");
      expect(await screen.findByRole("heading", { name: "Something went wrong" })).toBeVisible();
    } finally {
      // The shared setup clears storage after each test.
      storage.mockRestore();
    }
  });
});
