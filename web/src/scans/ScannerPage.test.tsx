import type { QueryClient } from "@tanstack/react-query";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const ISSUER = "https://idp.example.test";
const viewer = { kind: "user", name: "Tom Becker", role: "viewer", issuer: ISSUER, subject: "tom" };
const operator = { ...viewer, name: "Priya Nair", role: "operator", subject: "priya" };

const ID = "44444444-4444-4444-8444-444444444444";
const ENTRA = "11111111-1111-4111-8111-111111111111";
const AZURE = "22222222-2222-4222-8222-222222222222";
const SPARE = "33333333-3333-4333-8333-333333333333";
const SECRET = "SECRET-VALUE-MUST-NEVER-APPEAR";

const scanner = {
  id: ID,
  name: "ci-runner",
  environment: "production",
  expected_interval_hours: 24,
  last_contact_at: "2026-11-15T08:30:00Z",
  reported_version: "0.4.0",
  reported_host: "gh-runner-3",
  token_expires_at: "2099-02-01T00:00:00Z",
  late: false,
  sources: [
    { id: ENTRA, name: "contoso.onmicrosoft.com", integration: "entra", state: "configured" },
  ],
  not_allowed: [],
  scan_requests: [],
};

const sources = [
  { id: ENTRA, name: "contoso.onmicrosoft.com", integration: "entra" },
  { id: AZURE, name: "contoso-azure", integration: "azure" },
  { id: SPARE, name: "spare-tenant", integration: "entra" },
];

const health = {
  database: { reachable: true },
  scheduler: { state: "running" },
  api_tokens: { expiring: 0, expired_in_use: 0 },
  sources: [],
};

const created = {
  id: "77777777-7777-4777-8777-777777777777",
  name: "scanner ci-runner",
  created_by: "user:priya",
  role: "operator",
  scope: "scanner",
  scanner_id: ID,
  created_at: "2026-11-16T10:00:00Z",
  expires_at: "2027-02-14T10:00:00Z",
  token: SECRET,
};

type Handlers = Parameters<typeof fakeControlPlane>[0];

function controlPlane(me: object, body: object = scanner, overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: me },
    [`GET /scanners/${ID}`]: { status: 200, body },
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

const page = `/scanners/${ID}`;

async function bodyOf(plane: ReturnType<typeof fakeControlPlane>, key: string) {
  const [method, path] = key.split(" ");
  const sent = plane.requests.find(
    (request) => request.method === method && new URL(request.url).pathname.endsWith(path ?? ""),
  );
  if (sent === undefined) throw new Error(`no ${key} was sent`);
  return JSON.parse(await sent.text()) as unknown;
}

function countSent(plane: ReturnType<typeof fakeControlPlane>, method: string, suffix: string) {
  return plane.requests.filter((r) => r.method === method && r.url.endsWith(suffix)).length;
}

/** Whether any query or mutation the page keeps still has the text. */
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

describe("a scanner's page", () => {
  it("shows its environment, host, version, contact, token and sources to a viewer", async () => {
    renderApp(page, { controlPlane: controlPlane(viewer) });
    expect(await screen.findByRole("heading", { name: "ci-runner" })).toBeInTheDocument();
    expect(screen.getByText("gh-runner-3")).toBeInTheDocument();
    expect(screen.getByText(/version 0\.4\.0/)).toBeInTheDocument();
    expect(screen.getByText("15 Nov 2026, 08:30 UTC")).toBeInTheDocument();
    expect(screen.getByText("Expires 1 Feb 2099, 00:00 UTC")).toBeInTheDocument();
    expect(screen.getByText("1 source it may scan")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "contoso.onmicrosoft.com" })).toBeInTheDocument();
    expect(screen.getByText(/each source.s page holds its runs/)).toBeInTheDocument();
    for (const name of ["Edit", "Replace token", "Retire"]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  it("says a version not reported yet, rather than none", async () => {
    const quiet = { ...scanner, reported_version: undefined, reported_host: undefined };
    renderApp(page, { controlPlane: controlPlane(viewer, quiet) });
    expect(await screen.findByText(/version not reported yet/)).toBeInTheDocument();
  });

  it("says when no scanner has the address", async () => {
    const plane = controlPlane(viewer, scanner, {
      [`GET /scanners/${ID}`]: problem(404, "scanner not found"),
    });
    renderApp(page, { controlPlane: plane });
    expect(await screen.findByRole("heading", { name: "Scanner not found" })).toBeInTheDocument();
  });

  it("says why the scanner did not load", async () => {
    const plane = controlPlane(viewer, scanner, {
      [`GET /scanners/${ID}`]: problem(500, "The database is down."),
    });
    renderApp(page, { controlPlane: plane });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not load this scanner: The database is down.",
    );
    const before = countSent(plane, "GET", `/scanners/${ID}`);
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(countSent(plane, "GET", `/scanners/${ID}`)).toBe(before + 1));
  });

  it("marks Scanner & Sources as the current section", async () => {
    renderApp(page, { controlPlane: controlPlane(viewer) });
    expect(await screen.findByRole("link", { name: "Scanner & Sources" })).toHaveAttribute(
      "aria-current",
      "page",
    );
  });

  it("shows a retired scanner without actions", async () => {
    const retired = { ...scanner, retired_at: "2026-11-15T20:55:00Z" };
    renderApp(page, { controlPlane: controlPlane(operator, retired) });
    expect(await screen.findByText("Retired", { selector: ".chip" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retire" })).not.toBeInTheDocument();
  });

  it("says the sources it shows are from an earlier load when a refresh fails", async () => {
    let calls = 0;
    const plane = controlPlane(viewer, scanner, {
      "GET /sources": () => {
        calls += 1;
        return calls === 1 ? { status: 200, body: sources } : problem(400, "Refused.");
      },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Refresh" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not refresh the sources",
    );
  });

  it("refetches the scanner when Refresh is pressed, never on its own", async () => {
    const plane = controlPlane(viewer);
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(countSent(plane, "GET", `/scanners/${ID}`)).toBe(2));
  });
});

describe("editing a scanner", () => {
  it("saves its settings, with the sources ticked and the interval chosen", async () => {
    const plane = controlPlane(operator, scanner, {
      [`PUT /scanners/${ID}`]: { status: 200, body: { ...scanner, name: "ci-runner-2" } },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const form = screen.getByRole("form", { name: "Edit ci-runner" });
    const name = within(form).getByRole("textbox", { name: "Name" });
    await userEvent.clear(name);
    await userEvent.type(name, "ci-runner-2");
    await userEvent.selectOptions(within(form).getByLabelText("Expected to report"), "Weekly");
    await userEvent.click(await within(form).findByRole("checkbox", { name: "contoso-azure" }));
    const before = countSent(plane, "GET", "/health");
    await userEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("form")).not.toBeInTheDocument());
    await waitFor(() => expect(countSent(plane, "GET", "/health")).toBeGreaterThan(before));
    expect(await bodyOf(plane, `PUT /scanners/${ID}`)).toEqual({
      name: "ci-runner-2",
      environment: "production",
      expected_interval_hours: 168,
      sources: [ENTRA, AZURE],
    });
  });

  it("sends no interval for No expectation, and keeps an interval the list lacks", async () => {
    const odd = { ...scanner, expected_interval_hours: 5 };
    const plane = controlPlane(operator, odd, {
      [`PUT /scanners/${ID}`]: { status: 200, body: odd },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const interval = screen.getByLabelText("Expected to report");
    expect(interval).toHaveDisplayValue("Every 5 hours");
    await userEvent.selectOptions(interval, "No expectation");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("form")).not.toBeInTheDocument());
    expect(await bodyOf(plane, `PUT /scanners/${ID}`)).not.toHaveProperty(
      "expected_interval_hours",
    );
  });

  it("does not save without a name", async () => {
    renderApp(page, { controlPlane: controlPlane(operator) });
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    await userEvent.clear(screen.getByRole("textbox", { name: "Name" }));
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("keeps the form open and says why a change was refused", async () => {
    const plane = controlPlane(operator, scanner, {
      [`PUT /scanners/${ID}`]: problem(409, "Another active scanner is named ci-runner-2."),
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not saved: Another active scanner is named ci-runner-2.",
    );
    expect(screen.getByRole("form", { name: "Edit ci-runner" })).toBeInTheDocument();
  });

  it("offers the scanner's own sources when the source list fails to load", async () => {
    const plane = controlPlane(operator, scanner, {
      "GET /sources": problem(500, "The database is down."),
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    expect(await screen.findByText(/only those already on the list are shown/)).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "contoso.onmicrosoft.com" })).toBeChecked();
    const before = countSent(plane, "GET", "/sources");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(countSent(plane, "GET", "/sources")).toBe(before + 1));
  });
});

describe("editing a scanner added without an environment", () => {
  it("asks for one rather than saving production unasked", async () => {
    const bare = { ...scanner, environment: undefined };
    const plane = controlPlane(operator, bare, {
      [`PUT /scanners/${ID}`]: { status: 200, body: scanner },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    expect(screen.getByLabelText("Environment")).toHaveDisplayValue("Choose an environment");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByText("Choose its environment first.")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Environment"), "testing");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("form")).not.toBeInTheDocument());
    expect(await bodyOf(plane, `PUT /scanners/${ID}`)).toMatchObject({ environment: "testing" });
  });
});

describe("replacing a scanner's token", () => {
  it("hides the other actions while the new token shows, so none can drop it", async () => {
    const plane = controlPlane(operator, scanner, {
      [`POST /scanners/${ID}/token`]: { status: 201, body: created },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Replace token" }));
    await userEvent.click(screen.getByRole("button", { name: "Create new token" }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    for (const name of ["Edit", "Replace token", "Retire"]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  it("says there was no usable token when the one the page saw has expired", async () => {
    const expired = { ...scanner, token_expires_at: "2026-11-16T09:00:00Z" };
    const plane = controlPlane(operator, expired, {
      [`POST /scanners/${ID}/token`]: { status: 201, body: created },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Replace token" }));
    await userEvent.click(screen.getByRole("button", { name: "Create new token" }));
    expect(await screen.findByText(/had no usable token/)).toBeInTheDocument();
  });

  it("says when the scanner had no usable token before", async () => {
    const none = { ...scanner, token_expires_at: undefined };
    const plane = controlPlane(operator, none, {
      [`POST /scanners/${ID}/token`]: { status: 201, body: created },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Replace token" }));
    await userEvent.click(screen.getByRole("button", { name: "Create new token" }));
    expect(await screen.findByText(/had no usable token/)).toBeInTheDocument();
  });

  it("gives the earlier token's own expiry when it comes within the day", async () => {
    const soon = { ...scanner, token_expires_at: "2026-11-16T18:00:00Z" };
    const plane = controlPlane(operator, soon, {
      [`POST /scanners/${ID}/token`]: { status: 201, body: created },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Replace token" }));
    await userEvent.click(screen.getByRole("button", { name: "Create new token" }));
    expect(await screen.findByText(/stop working by 16 Nov 2026, 18:00 UTC/)).toBeInTheDocument();
  });

  it("shows the new token once, then forgets it", async () => {
    const plane = controlPlane(operator, scanner, {
      [`POST /scanners/${ID}/token`]: { status: 201, body: created },
    });
    const { client, router } = renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Replace token" }));
    await userEvent.selectOptions(screen.getByLabelText("Token expires"), "In 30 days");
    await userEvent.click(screen.getByRole("button", { name: "Create new token" }));
    const once = await screen.findByRole("region", { name: "New scanner token" });
    expect(within(once).getByText(SECRET)).toBeInTheDocument();
    expect(within(once).getByText("scanner ci-runner")).toBeInTheDocument();
    expect(screen.getByText(/stop working by 17 Nov 2026, 10:00 UTC/)).toBeInTheDocument();
    expect(await bodyOf(plane, `POST /scanners/${ID}/token`)).toEqual({
      expires_in_days: 30,
      revoke_earlier_tokens: false,
    });
    await userEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    expect(router.state.location.pathname + router.state.location.search).not.toContain(SECRET);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(SECRET);
  });

  it("forgets the token when the page is left without Done", async () => {
    const plane = controlPlane(operator, scanner, {
      [`POST /scanners/${ID}/token`]: { status: 201, body: created },
      "GET /scanners": { status: 200, body: [scanner] },
    });
    const { client, router } = renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Replace token" }));
    await userEvent.click(screen.getByRole("button", { name: "Create new token" }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    await router.navigate("/sources");
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
  });

  it("says why no token was created", async () => {
    const plane = controlPlane(operator, scanner, {
      [`POST /scanners/${ID}/token`]: problem(403, "Only a signed-in Operator can."),
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Replace token" }));
    await userEvent.click(screen.getByRole("button", { name: "Create new token" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No token created: Only a signed-in Operator can.",
    );
  });
});

describe("replacing a leaked scanner token", () => {
  it("stops a leaked token at once, and says it no longer works", async () => {
    const plane = controlPlane(operator, scanner, {
      [`POST /scanners/${ID}/token`]: { status: 201, body: created },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Replace token" }));
    const leaked = screen.getByRole("checkbox", {
      name: "The old token has leaked. Stop it now.",
    });
    expect(leaked).not.toBeChecked();
    expect(screen.getByText(/keeps working for 24 hours/)).toBeInTheDocument();
    expect(screen.queryByText(/A running upload stops/)).not.toBeInTheDocument();
    await userEvent.click(leaked);
    expect(screen.getByText(/A running upload stops/)).toBeInTheDocument();
    expect(screen.queryByText(/keeps working for 24 hours/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Create new token" }));
    expect(
      await screen.findByText(`The earlier tokens of ${scanner.name} no longer work.`),
    ).toBeInTheDocument();
    expect(screen.queryByText(/stop working by/)).not.toBeInTheDocument();
    expect(await bodyOf(plane, `POST /scanners/${ID}/token`)).toEqual({
      expires_in_days: 90,
      revoke_earlier_tokens: true,
    });
  });
});

describe("retiring a scanner", () => {
  it("asks first, then retires it", async () => {
    const plane = controlPlane(operator, scanner, {
      [`DELETE /scanners/${ID}`]: { status: 204 },
      "GET /scanners": { status: 200, body: [] },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Retire" }));
    expect(screen.getByText(/cannot be brought back/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Retire scanner" }));
    await waitFor(() => expect(countSent(plane, "DELETE", `/scanners/${ID}`)).toBe(1));
    await waitFor(() =>
      expect(screen.queryByText(/cannot be brought back/)).not.toBeInTheDocument(),
    );
  });

  it("shows the scanner retired at once, even when the refetch fails", async () => {
    let reads = 0;
    const plane = controlPlane(operator, scanner, {
      [`GET /scanners/${ID}`]: () => {
        reads += 1;
        return reads === 1 ? { status: 200, body: scanner } : problem(503, "Busy.");
      },
      [`DELETE /scanners/${ID}`]: { status: 204 },
      "GET /scanners": { status: 200, body: [] },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Retire" }));
    await userEvent.click(screen.getByRole("button", { name: "Retire scanner" }));
    expect(await screen.findByText("Retired", { selector: ".chip" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Replace token" })).not.toBeInTheDocument();
  });

  it("cancels without retiring", async () => {
    const plane = controlPlane(operator);
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Retire" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText(/cannot be brought back/)).not.toBeInTheDocument();
    expect(plane.requests.some((r) => r.method === "DELETE")).toBe(false);
  });

  it("says why it was not retired", async () => {
    const plane = controlPlane(operator, scanner, {
      [`DELETE /scanners/${ID}`]: problem(404, "scanner not found"),
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Retire" }));
    await userEvent.click(screen.getByRole("button", { name: "Retire scanner" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not retired: scanner not found");
  });
});

describe("sources a scanner reported that are not on its list", () => {
  const reporting = {
    ...scanner,
    not_allowed: [
      { name: "spare-tenant", integration: "entra" },
      { name: "unknown-tenant", integration: "entra" },
      { name: "contoso.onmicrosoft.com", integration: "entra" },
    ],
  };

  it("lists them, leaving out one allowed since its check-in", async () => {
    renderApp(page, { controlPlane: controlPlane(viewer, reporting) });
    const block = (await screen.findByRole("heading", { name: /Not allowed/ })).closest("section");
    if (block === null) throw new Error("no Not allowed section");
    expect(within(block).getByText("spare-tenant")).toBeInTheDocument();
    expect(within(block).getByText("unknown-tenant")).toBeInTheDocument();
    expect(within(block).queryByText("contoso.onmicrosoft.com")).not.toBeInTheDocument();
    expect(within(block).queryByRole("button")).not.toBeInTheDocument();
  });

  it("allows a source Ilune holds in Edit, and sends one it does not to Add a source", async () => {
    renderApp(page, { controlPlane: controlPlane(operator, reporting) });
    expect(await screen.findByRole("link", { name: "Add it as a source" })).toHaveAttribute(
      "href",
      "/sources/new",
    );
    await userEvent.click(screen.getByRole("button", { name: "Allow spare-tenant" }));
    const form = screen.getByRole("form", { name: "Edit ci-runner" });
    expect(await within(form).findByRole("checkbox", { name: "spare-tenant" })).toBeChecked();
  });

  it("says the sources did not load, and offers neither action meanwhile", async () => {
    const plane = controlPlane(operator, reporting, {
      "GET /sources": problem(500, "The database is down."),
    });
    renderApp(page, { controlPlane: plane });
    expect(await screen.findByText("unknown-tenant")).toBeInTheDocument();
    await waitFor(() => expect(countSent(plane, "GET", "/sources")).toBeGreaterThan(0));
    expect(screen.queryByRole("link", { name: "Add it as a source" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Allow / })).not.toBeInTheDocument();
    expect(await screen.findByText(/cannot tell which of these it holds/)).toBeInTheDocument();
  });
});

const request = {
  scanner_id: ID,
  source_id: ENTRA,
  source_name: "contoso.onmicrosoft.com",
  trigger: "on_demand",
  requested_at: "2026-11-16T09:00:00Z",
  tries: 0,
};
const waiting = {
  ...scanner,
  sources: [
    ...scanner.sources,
    { id: AZURE, name: "contoso-azure", integration: "azure", state: "configured" },
  ],
  scan_requests: [
    { ...request, id: "r1", state: "pending", requested_by: `user:${ISSUER}#priya` },
    {
      ...request,
      id: "r2",
      source_id: AZURE,
      source_name: "contoso-azure",
      state: "failed",
      requested_by: `user:${ISSUER}#tom`,
    },
    { ...request, id: "r3", state: "uploaded", requested_by: "system:scheduler" },
  ],
};

describe("the scans requested of a scanner", () => {
  it("lists the waiting and failed ones, naming who asked", async () => {
    renderApp(page, { controlPlane: controlPlane(operator, waiting) });
    expect(await screen.findByText("Not scanned")).toBeInTheDocument();
    const rows = screen.getAllByRole("row").slice(1);
    const text = rows.map((row) => row.textContent);
    expect(text.some((row) => row?.includes("Waiting for ci-runner") && row.includes("You"))).toBe(
      true,
    );
    expect(screen.getByText("Not scanned")).toBeInTheDocument();
    expect(screen.getByText("A person")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Requested scans 2" })).toBeInTheDocument();
  });
});

describe("refused changes to the scans requested of a scanner", () => {
  it("says why a cancel or a new request was refused", async () => {
    const plane = controlPlane(operator, waiting, {
      "POST /scan-requests/r1/cancel": problem(409, "The request has already closed."),
      [`POST /scanners/${ID}/scans`]: problem(409, "contoso-azure is past its end date."),
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(
      await screen.findByRole("button", {
        name: "Cancel the scan requested of contoso.onmicrosoft.com",
      }),
    );
    expect(await screen.findByText(/Not cancelled: The request has already closed/)).toBeVisible();
    await userEvent.click(
      await screen.findByRole("button", { name: "Request a scan of contoso-azure again" }),
    );
    expect(
      await screen.findByText(/Not requested: contoso-azure is past its end date/),
    ).toBeVisible();
  });

  it("cancels a waiting one and requests a failed one again", async () => {
    const plane = controlPlane(operator, waiting, {
      "POST /scan-requests/r1/cancel": { status: 200, body: {} },
      [`POST /scanners/${ID}/scans`]: { status: 202, body: waiting },
    });
    renderApp(page, { controlPlane: plane });
    await userEvent.click(
      await screen.findByRole("button", {
        name: "Cancel the scan requested of contoso.onmicrosoft.com",
      }),
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Request a scan of contoso-azure again" }),
    );
    await waitFor(async () =>
      expect(await bodyOf(plane, `POST /scanners/${ID}/scans`)).toEqual({
        override_deletion_threshold: false,
        sources: [AZURE],
      }),
    );
    expect(plane.requests.some((r) => r.url.endsWith("/scan-requests/r1/cancel"))).toBe(true);
  });

  it("lists a waiting one before a newer failed one", async () => {
    const [pending, failed] = waiting.scan_requests;
    const later = {
      ...waiting,
      scan_requests: [pending, { ...failed, requested_at: "2026-11-16T12:00:00Z" }],
    };
    renderApp(page, { controlPlane: controlPlane(operator, later) });
    expect(await screen.findByText("Not scanned")).toBeInTheDocument();
    const heading = screen.getByRole("heading", { name: "Requested scans 2" });
    const rows = within(heading.closest("section") ?? document.body).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("Waiting for ci-runner");
    expect(rows[2]).toHaveTextContent("Not scanned");
  });

  it("leaves out a failed one whose source is off the list", async () => {
    const off = { ...waiting, sources: scanner.sources };
    renderApp(page, { controlPlane: controlPlane(operator, off) });
    // The latest scans have loaded once a source on the list shows its own as unknown.
    expect(await screen.findByText("Unknown")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Requested scan 1" })).toBeInTheDocument();
    expect(screen.queryByText("Not scanned")).not.toBeInTheDocument();
  });

  it("leaves out failed ones, and says why, while the latest scans are unknown", async () => {
    const plane = controlPlane(operator, waiting, { "GET /health": problem(400, "Refused.") });
    renderApp(page, { controlPlane: plane });
    expect(await screen.findByText(/scans a scanner did not upload are not listed/)).toBeVisible();
    expect(screen.getByRole("heading", { name: "Requested scan 1" })).toBeInTheDocument();
    expect(screen.queryByText("Not scanned")).not.toBeInTheDocument();
  });

  it("offers a viewer no actions on them", async () => {
    renderApp(page, { controlPlane: controlPlane(viewer, waiting) });
    expect(await screen.findByText("Not scanned")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Cancel the scan/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /again$/ })).not.toBeInTheDocument();
  });
});

describe("a scanner's page while a scan is under way", () => {
  it("says the scanner is working, and asks again until it has finished", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let state = "pending";
      const busy = () => ({
        status: 200,
        body: {
          ...waiting,
          scan_requests: [
            {
              ...request,
              id: "r1",
              tries: 1,
              state,
              in_progress: true,
              requested_by: "system:scheduler",
            },
          ],
        },
      });
      const plane = controlPlane(operator, waiting, { [`GET /scanners/${ID}`]: busy });
      renderApp(page, { controlPlane: plane });
      expect(await screen.findByText("ci-runner is working on it")).toBeVisible();
      const healthBefore = countSent(plane, "GET", "/health");

      state = "uploaded";
      await act(() => vi.advanceTimersByTimeAsync(10_000));
      await waitFor(() => expect(screen.queryByText(/is working on it/)).not.toBeInTheDocument());
      // The latest scan of each source comes from the health.
      await waitFor(() => expect(countSent(plane, "GET", "/health")).toBeGreaterThan(healthBefore));
    } finally {
      vi.useRealTimers();
    }
  });
});
