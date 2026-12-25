import type { QueryClient } from "@tanstack/react-query";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const viewer = { kind: "user", name: "Tom Becker", role: "viewer" };
const operator = { ...viewer, name: "Priya Nair", role: "operator" };

const ID = "44444444-4444-4444-8444-444444444444";
const ENTRA = "11111111-1111-4111-8111-111111111111";
const AZURE = "22222222-2222-4222-8222-222222222222";
const SECRET = "SECRET-VALUE-MUST-NEVER-APPEAR";

const sources = [
  { id: AZURE, name: "contoso-azure", integration: "azure" },
  { id: ENTRA, name: "contoso.onmicrosoft.com", integration: "entra" },
];

const scanner = {
  id: ID,
  name: "ci-azure-scan",
  environment: "staging",
  late: false,
  sources: [],
  not_allowed: [],
  scan_requests: [],
};

const created = {
  scanner,
  token: {
    id: "77777777-7777-4777-8777-777777777777",
    name: "scanner ci-azure-scan",
    created_by: "user:priya",
    role: "operator",
    scope: "scanner",
    scanner_id: ID,
    created_at: "2026-11-16T10:00:00Z",
    expires_at: "2026-11-23T10:00:00Z",
    token: SECRET,
  },
};

const health = {
  database: { reachable: true },
  scheduler: { state: "running" },
  api_tokens: { expiring: 0, expired_in_use: 0 },
  sources: [],
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

function controlPlane(me: object, overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: me },
    "GET /scanners": { status: 200, body: [] },
    "GET /sources": { status: 200, body: sources },
    "GET /integrations": { status: 200, body: [] },
    "GET /health": { status: 200, body: health },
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

async function sentBody(plane: ReturnType<typeof fakeControlPlane>) {
  const sent = plane.requests.find((request) => request.method === "POST");
  if (sent === undefined) throw new Error("no POST /scanners was sent");
  return JSON.parse(await sent.text()) as unknown;
}

async function openAdd() {
  await userEvent.click(await screen.findByRole("button", { name: "Add a scanner" }));
  return screen.getByRole("form", { name: "Add a scanner" });
}

describe("Add a scanner", () => {
  it("is not shown to a viewer who opens its address", async () => {
    renderApp("/scans?add=scanner", { controlPlane: controlPlane(viewer) });
    expect(await screen.findByText(/No scanners yet/)).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Add a scanner" })).not.toBeInTheDocument();
  });

  it("is not offered to a viewer", async () => {
    renderApp("/scans", { controlPlane: controlPlane(viewer) });
    expect(await screen.findByText(/No scanners yet/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add a scanner" })).not.toBeInTheDocument();
  });

  it("creates the scanner with its settings and token lifetime", async () => {
    const plane = controlPlane(operator, { "POST /scanners": { status: 201, body: created } });
    renderApp("/scans", { controlPlane: plane });
    const form = await openAdd();
    const name = within(form).getByRole("textbox", { name: "Name" });
    expect(name).toHaveFocus();
    await userEvent.type(name, "  ci-azure-scan ");
    await userEvent.selectOptions(within(form).getByLabelText("Environment"), "staging");
    await userEvent.selectOptions(within(form).getByLabelText("Token expires"), "In 7 days");
    await userEvent.click(await within(form).findByRole("checkbox", { name: "contoso-azure" }));
    await userEvent.click(within(form).getByRole("button", { name: "Create scanner and token" }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    expect(await sentBody(plane)).toEqual({
      name: "ci-azure-scan",
      environment: "staging",
      expected_interval_hours: 24,
      sources: [AZURE],
      expires_in_days: 7,
    });
  });

  it("shows the token once with the scanner's ilune.yaml, which never holds it", async () => {
    const plane = controlPlane(operator, { "POST /scanners": { status: 201, body: created } });
    renderApp("/scans", { controlPlane: plane });
    const form = await openAdd();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "ci-azure-scan");
    await userEvent.click(within(form).getByRole("button", { name: "Create scanner and token" }));
    const once = await screen.findByRole("region", { name: "New scanner token" });
    expect(within(once).getByText("scanner ci-azure-scan")).toBeInTheDocument();
    expect(within(once).getByText(/expires 23 Nov 2026, 10:00 UTC/)).toBeInTheDocument();
    const config = screen.getByText(/token: "\$\{ILUNE_TOKEN\}"/);
    expect(config.textContent).not.toContain(SECRET);
    expect(screen.getByText("ilune scan --upload")).toBeInTheDocument();
  });

  it("forgets the token on Done, and offers Add a scanner again", async () => {
    const plane = controlPlane(operator, { "POST /scanners": { status: 201, body: created } });
    const { client, router } = renderApp("/scans", { controlPlane: plane });
    const form = await openAdd();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "ci-azure-scan");
    await userEvent.click(within(form).getByRole("button", { name: "Create scanner and token" }));
    await userEvent.click(await screen.findByRole("button", { name: "Done" }));
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add a scanner" })).toBeInTheDocument();
    // Done replaces the panel's address, so Back does not reopen an empty form.
    expect(router.state.historyAction).toBe("REPLACE");
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    expect(router.state.location.search + router.state.location.hash).not.toContain(SECRET);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(SECRET);
    expect(document.title).not.toContain(SECRET);
  });

  it("forgets the token when another tab is opened without Done", async () => {
    const plane = controlPlane(operator, { "POST /scanners": { status: 201, body: created } });
    const { client, router } = renderApp("/scans", { controlPlane: plane });
    const form = await openAdd();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "ci-azure-scan");
    await userEvent.click(within(form).getByRole("button", { name: "Create scanner and token" }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    await router.navigate("/sources");
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    await router.navigate("/scans");
    expect(await screen.findByRole("button", { name: "Add a scanner" })).toBeInTheDocument();
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();
  });
});

describe("Add a scanner's settings", () => {
  it("sends no interval for No expectation", async () => {
    const plane = controlPlane(operator, { "POST /scanners": { status: 201, body: created } });
    renderApp("/scans", { controlPlane: plane });
    const form = await openAdd();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "ci-azure-scan");
    await userEvent.selectOptions(
      within(form).getByLabelText("Expected to report"),
      "No expectation",
    );
    await userEvent.click(within(form).getByRole("button", { name: "Create scanner and token" }));
    await screen.findByText(SECRET);
    expect(await sentBody(plane)).not.toHaveProperty("expected_interval_hours");
  });

  it("keeps the page's other search parameters when it opens and closes", async () => {
    const { router } = renderApp("/scans?x=1", { controlPlane: controlPlane(operator) });
    await openAdd();
    expect(new URLSearchParams(router.state.location.search).get("x")).toBe("1");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(router.state.location.search).toBe("?x=1");
  });

  it("opens from its own address", async () => {
    renderApp("/scans?add=scanner", { controlPlane: controlPlane(operator) });
    expect(await screen.findByRole("form", { name: "Add a scanner" })).toBeInTheDocument();
  });

  it("does not call the sources absent when they did not load", async () => {
    const plane = controlPlane(operator, { "GET /sources": problem(500, "The database is down.") });
    renderApp("/scans?add=scanner", { controlPlane: plane });
    expect(await screen.findByText(/Ilune could not load the sources/)).toBeInTheDocument();
    expect(screen.queryByText("Ilune has no sources yet.")).not.toBeInTheDocument();
  });

  it("sends one request when Create is pressed twice", async () => {
    let answer: ((reply: { status: number; body: object }) => void) | undefined;
    const plane = controlPlane(operator, {
      "POST /scanners": () =>
        new Promise((resolve) => {
          answer = resolve;
        }),
    });
    renderApp("/scans", { controlPlane: plane });
    const form = await openAdd();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "ci-azure-scan");
    const create = within(form).getByRole("button", { name: "Create scanner and token" });
    await userEvent.dblClick(create);
    expect(plane.requests.filter((request) => request.method === "POST")).toHaveLength(1);
    answer?.({ status: 201, body: created });
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
  });

  it("waits for a name", async () => {
    renderApp("/scans", { controlPlane: controlPlane(operator) });
    const form = await openAdd();
    expect(within(form).getByRole("button", { name: "Create scanner and token" })).toBeDisabled();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "   ");
    expect(within(form).getByRole("button", { name: "Create scanner and token" })).toBeDisabled();
  });

  it("says why the scanner was not added, keeping what was typed", async () => {
    const plane = controlPlane(operator, {
      "POST /scanners": problem(409, "Another active scanner is named ci-azure-scan."),
    });
    renderApp("/scans", { controlPlane: plane });
    const form = await openAdd();
    await userEvent.type(within(form).getByRole("textbox", { name: "Name" }), "ci-azure-scan");
    await userEvent.click(within(form).getByRole("button", { name: "Create scanner and token" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not added: Another active scanner is named ci-azure-scan.",
    );
    expect(within(form).getByRole("textbox", { name: "Name" })).toHaveValue("ci-azure-scan");
  });

  it("closes on Cancel without adding", async () => {
    const plane = controlPlane(operator);
    renderApp("/scans", { controlPlane: plane });
    await openAdd();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("form", { name: "Add a scanner" })).not.toBeInTheDocument();
    expect(plane.requests.some((request) => request.method === "POST")).toBe(false);
  });

  it("links a scanner's name to its page", async () => {
    const plane = controlPlane(viewer, { "GET /scanners": { status: 200, body: [scanner] } });
    renderApp("/scans", { controlPlane: plane });
    expect(await screen.findByRole("link", { name: "ci-azure-scan" })).toHaveAttribute(
      "href",
      `/scanners/${ID}`,
    );
  });
});
