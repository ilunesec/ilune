import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { AUDIT_PAGE } from "@/access/audit";
import { fakeControlPlane, renderApp } from "@/test/render";

const ISSUER = "https://ilune.example.test/dex";
const TOKEN = "77777777-7777-4777-8777-777777777777";
const SOURCE = "11111111-1111-4111-8111-111111111111";
const DELETED_SOURCE = "22222222-2222-4222-8222-222222222222";
const SCANNER = "33333333-3333-4333-8333-333333333333";

const admin = { kind: "user", name: "Grace Okafor", role: "administrator", issuer: ISSUER };

const users = [
  { issuer: ISSUER, subject: "grace", name: "Grace Okafor", role: "administrator", local: false },
  { issuer: ISSUER, subject: "kenji", name: "Kenji Mori", role: "operator", local: false },
];

const token = {
  id: TOKEN,
  name: "ci-github-scan",
  created_by: `user:${ISSUER}#grace`,
  role: "operator",
  scope: "scanner",
  created_at: "2026-11-01T09:00:00Z",
  expires_at: "2027-01-01T09:00:00Z",
};

let nextId = 100;
function event(fields: object) {
  nextId -= 1;
  return {
    id: nextId,
    occurred_at: "2026-11-01T14:02:00Z",
    actor: `user:${ISSUER}#grace`,
    action: "source.created",
    target: "",
    outcome: "succeeded",
    detail: {},
    ...fields,
  };
}

const roleChange = event({
  action: "user.role_set",
  target: `${ISSUER}#kenji`,
  detail: { previous: "viewer", role: "operator", tokens_revoked: 0 },
});
const refused = event({
  actor: `user:${ISSUER}#kenji`,
  action: "access.denied",
  target: "CreateToken",
  outcome: "denied",
});
const upload = event({
  actor: `api_token:${TOKEN}`,
  action: "scan.uploaded",
  target: "66666666-6666-4666-8666-666666666666",
  detail: { source: SOURCE, outcome: "complete" },
});
const scheduled = event({
  actor: "system:scheduler",
  action: "scan.scheduled",
  target: DELETED_SOURCE,
  outcome: "denied",
  detail: { source: "old-tenant", reason: "a scan of this source is already waiting" },
});
const nobody = event({ actor: "", action: "report.downloaded", target: "credential-expiry" });
const future = event({ action: "widget.frobbed", target: "w-1" });
const locked = event({
  action: "user.locked",
  target: `${ISSUER}#kenji`,
  outcome: "failed",
  detail: { password_locked: true, sessions_ended: false },
});
const provider = event({
  action: "signin.provider.created",
  target: "contoso-staff",
  detail: { type: "entra", name: "Contoso staff" },
});
const retired = event({
  action: "scanner.retired",
  target: SCANNER,
  detail: { reason: "its last usable token was revoked" },
});
const scheduleSet = event({
  action: "source.schedule_set",
  target: DELETED_SOURCE,
  detail: { enabled: true, interval_hours: 24 },
});
const strangerToken = event({ action: "api_token.revoked", target: "gone-token" });
const revokedUse = event({
  action: "api_token.revoked_presented",
  target: TOKEN,
  detail: { name: "ci-old-scan" },
});
const scannerToken = event({
  action: "api_token.created",
  target: TOKEN,
  detail: { name: "ci-github-scan", scope: "scanner" },
});
const scheduledOk = event({
  actor: "system:scheduler",
  action: "scan.scheduled",
  target: SOURCE,
  detail: { source: "contoso (organisation)" },
});
const roleRemoved = event({
  action: "user.role_removed",
  target: `${ISSUER}#kenji`,
  detail: { previous: "operator", tokens_revoked: 1 },
});
const firstRole = event({
  action: "user.role_set",
  target: `${ISSUER}#kenji`,
  detail: { previous: "", role: "viewer" },
});

const FIRST = [
  roleChange,
  refused,
  upload,
  scheduled,
  nobody,
  future,
  locked,
  provider,
  retired,
  scheduleSet,
  strangerToken,
  revokedUse,
  scannerToken,
  firstRole,
  roleRemoved,
  scheduledOk,
];

type Handlers = Parameters<typeof fakeControlPlane>[0];

const page = (events: object[], next?: number) => ({
  status: 200,
  body: next === undefined ? { events } : { events, next_before_id: next },
});

function controlPlane(overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: { ...admin, subject: "grace" } },
    "GET /audit": page(FIRST),
    "GET /users": { status: 200, body: users },
    "GET /tokens": { status: 200, body: [token] },
    "GET /sources": (request) => ({
      status: 200,
      body:
        new URL(request.url).searchParams.get("deleted") === "true"
          ? [{ id: DELETED_SOURCE, name: "old-tenant" }]
          : [{ id: SOURCE, name: "contoso (organisation)" }],
    }),
    "GET /scanners": { status: 200, body: [{ id: SCANNER, name: "ci-entra", scan_requests: [] }] },
    ...overrides,
  });
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

/** The text of each cell in the row that has a cell containing `what`. */
async function rowOf(what: string) {
  const cell = await screen.findByText(what, { selector: "td", exact: false });
  const row = cell.closest("tr");
  if (row === null) throw new Error(`${what} has no row`);
  return within(row)
    .getAllByRole("cell")
    .map((each) => each.textContent);
}

function auditRequests(plane: ReturnType<typeof fakeControlPlane>) {
  return plane.requests
    .map((request) => new URL(request.url))
    .filter((url) => url.pathname.endsWith("/audit"));
}

describe("The Audit log tab for each role", () => {
  it("is not offered to an Operator, who asks for no audit events", async () => {
    const plane = controlPlane({
      "GET /me": { status: 200, body: { ...admin, role: "operator", subject: "kenji" } },
      "GET /tokens": { status: 200, body: [] },
    });
    const { router } = renderApp("/access/audit", { controlPlane: plane });
    expect(await screen.findByRole("heading", { name: "Your tokens" })).toBeVisible();
    expect(router.state.location.pathname).toBe("/access/tokens");
    expect(screen.queryByRole("link", { name: "Audit log" })).toBeNull();
    expect(auditRequests(plane)).toEqual([]);
  });

  it("is the Administrator's last tab, and asks for one page", async () => {
    const plane = controlPlane();
    renderApp("/access/audit", { controlPlane: plane });
    expect(await screen.findByRole("heading", { name: "Audit log" })).toBeVisible();
    const tabs = screen.getByRole("navigation", { name: "User management" });
    expect(
      within(tabs)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["Users", "Sign-in", "Tokens", "Audit log"]);
    const [first] = auditRequests(plane);
    expect(first?.searchParams.get("limit")).toBe(String(AUDIT_PAGE));
    expect(first?.searchParams.has("before_id")).toBe(false);
  });
});

describe("The audit log", () => {
  it("says it is loading until the log answers", async () => {
    renderApp("/access/audit", {
      controlPlane: controlPlane({ "GET /audit": () => new Promise(() => undefined) }),
    });
    expect(await screen.findByText("Loading the audit log…")).toBeVisible();
  });

  it("says why the log did not load, and shows no empty log", async () => {
    renderApp("/access/audit", {
      controlPlane: controlPlane({ "GET /audit": problem(500, "The database is down.") }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not load the audit log: The database is down.",
    );
    expect(screen.queryByText("No events yet.")).toBeNull();
  });

  it("says when there are no events", async () => {
    renderApp("/access/audit", { controlPlane: controlPlane({ "GET /audit": page([]) }) });
    expect(await screen.findByText("No events yet.")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Show older" })).toBeNull();
  });

  it("says who did what to what, and how it ended", async () => {
    renderApp("/access/audit", { controlPlane: controlPlane() });
    expect(await rowOf("Changed a role")).toEqual([
      "1 Nov 2026, 14:02 UTC",
      "You",
      "Changed a roleKenji Mori: Viewer to Operator",
      "Done",
    ]);
    expect((await rowOf("Made a request")).slice(1)).toEqual([
      "Kenji Mori",
      "Made a request Ilune refusedCreateToken",
      "Refused",
    ]);
    expect((await rowOf("Uploaded a scan")).slice(1, 3)).toEqual([
      "ci-github-scan",
      "Uploaded a scancontoso (organisation)",
    ]);
    expect((await rowOf("Added a sign-in provider")).slice(2, 3)).toEqual([
      "Added a sign-in providerContoso staff",
    ]);
    expect((await rowOf("Gave a role"))[2]).toBe("Gave a roleKenji Mori: Viewer");
    expect((await rowOf("Removed a role"))[2]).toBe("Removed a roleKenji Mori: was Operator");
    expect((await rowOf("Created a scanner token"))[2]).toBe(
      "Created a scanner tokenci-github-scan",
    );
  });

  it("says what Ilune did on its own, and what the log records about how it ended", async () => {
    renderApp("/access/audit", { controlPlane: controlPlane() });
    expect((await rowOf("Skipped a scheduled scan")).slice(1)).toEqual([
      "Ilune (scheduler)",
      "Skipped a scheduled scanold-tenant",
      "Refuseda scan of this source is already waiting",
    ]);
    expect((await rowOf("Requested a scheduled scan")).slice(2)).toEqual([
      "Requested a scheduled scancontoso (organisation)",
      "Done",
    ]);
    expect((await rowOf("Tried to lock a local account")).slice(2)).toEqual([
      "Tried to lock a local accountKenji Mori",
      "FailedOpen sessions not ended",
    ]);
    expect((await rowOf("Retired a scanner")).slice(2)).toEqual([
      "Retired a scannerci-entra",
      "Doneits last usable token was revoked",
    ]);
    expect((await rowOf("Set a scan schedule"))[2]).toBe("Set a scan scheduleold-tenant");
    expect((await rowOf("Revoked a token"))[2]).toBe("Revoked a tokenA token not listed here");
    expect((await rowOf("Used a revoked token"))[2]).toBe("Used a revoked tokenci-old-scan");
  });
});

describe("Names the log cannot know yet", () => {
  it("shows an unknown actor or action as such, never blank", async () => {
    renderApp("/access/audit", { controlPlane: controlPlane() });
    expect((await rowOf("Downloaded a report")).slice(1, 3)).toEqual([
      "Unknown",
      "Downloaded a reportcredential-expiry",
    ]);
    expect((await rowOf("widget.frobbed")).slice(2, 3)).toEqual(["widget.frobbedw-1"]);
  });

  it("says a name is unknown when its list did not load, keeping what the event records", async () => {
    renderApp("/access/audit", {
      controlPlane: controlPlane({
        "GET /users": problem(500, "down"),
        "GET /tokens": problem(500, "down"),
        "GET /sources": problem(500, "down"),
        "GET /scanners": problem(500, "down"),
      }),
    });
    await waitFor(async () =>
      expect((await rowOf("Changed a role")).slice(1, 3)).toEqual([
        "Unknown",
        "Changed a roleUnknown: Viewer to Operator",
      ]),
    );
    expect((await rowOf("Uploaded a scan")).slice(1, 3)).toEqual([
      "Unknown",
      "Uploaded a scanUnknown",
    ]);
    expect((await rowOf("Retired a scanner"))[2]).toBe("Retired a scannerUnknown");
    expect((await rowOf("Skipped a scheduled scan"))[2]).toBe("Skipped a scheduled scanold-tenant");
    expect((await rowOf("Added a sign-in provider"))[1]).toBe("Unknown");
  });

  it("does not call a deleted source unlisted when the deleted sources did not load", async () => {
    renderApp("/access/audit", {
      controlPlane: controlPlane({
        "GET /sources": (request) =>
          new URL(request.url).searchParams.has("deleted")
            ? problem(500, "down")
            : { status: 200, body: [{ id: SOURCE, name: "contoso (organisation)" }] },
      }),
    });
    await waitFor(async () =>
      expect((await rowOf("Set a scan schedule"))[2]).toBe("Set a scan scheduleUnknown"),
    );
    expect((await rowOf("Uploaded a scan"))[2]).toBe("Uploaded a scancontoso (organisation)");
  });

  it("says a name is loading until its list answers", async () => {
    renderApp("/access/audit", {
      controlPlane: controlPlane({ "GET /users": () => new Promise(() => undefined) }),
    });
    expect((await rowOf("Changed a role")).slice(1, 3)).toEqual([
      "Loading…",
      "Changed a roleLoading…: Viewer to Operator",
    ]);
    expect((await rowOf("Uploaded a scan"))[1]).toBe("ci-github-scan");
  });

  it("says loading, not unknown, while the deleted sources may still name one", async () => {
    renderApp("/access/audit", {
      controlPlane: controlPlane({
        "GET /sources": (request) =>
          new URL(request.url).searchParams.has("deleted")
            ? new Promise(() => undefined)
            : problem(500, "down"),
      }),
    });
    await waitFor(async () =>
      expect((await rowOf("Set a scan schedule"))[2]).toBe("Set a scan scheduleLoading…"),
    );
  });

  it("marks the log out of date when a refresh fails", async () => {
    let calls = 0;
    renderApp("/access/audit", {
      controlPlane: controlPlane({
        "GET /audit": () => {
          calls += 1;
          return calls === 1 ? page(FIRST) : problem(503, "Busy.");
        },
      }),
    });
    await rowOf("Changed a role");
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not refresh the audit log",
    );
    expect(await rowOf("Changed a role")).toBeTruthy();
  });
});

describe("Older events", () => {
  const older = event({
    action: "owner.assigned",
    target: "55555555-5555-4555-8555-555555555555",
    detail: { object: "entra:app:payroll-prod", owner: "entra:user:ana" },
  });

  it("loads the page before the last event shown, then says there is nothing older", async () => {
    const plane = controlPlane({
      "GET /audit": (request) =>
        new URL(request.url).searchParams.get("before_id") === "40"
          ? page([older])
          : page(FIRST, 40),
    });
    renderApp("/access/audit", { controlPlane: plane });
    expect(screen.queryByText("No older events.")).toBeNull();
    await userEvent.click(await screen.findByRole("button", { name: "Show older" }));
    expect((await rowOf("Assigned an owner"))[2]).toBe(
      "Assigned an ownerentra:app:payroll-prod: entra:user:ana",
    );
    expect(await rowOf("Changed a role")).toBeTruthy();
    expect(screen.getByText("No older events.")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Show older" })).toBeNull();
    const [, second] = auditRequests(plane);
    expect(second?.searchParams.get("before_id")).toBe("40");
    expect(second?.searchParams.get("limit")).toBe(String(AUDIT_PAGE));
  });

  it("says why older events did not load, and keeps the events shown", async () => {
    const plane = controlPlane({
      "GET /audit": (request) =>
        new URL(request.url).searchParams.has("before_id")
          ? problem(500, "The database is down.")
          : page(FIRST, 40),
    });
    renderApp("/access/audit", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Show older" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not load older events: The database is down.",
    );
    expect(await rowOf("Changed a role")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Show older" })).toBeEnabled();
  });

  it("loads the log again, not an older page, after a refresh failed", async () => {
    let calls = 0;
    const plane = controlPlane({
      "GET /audit": () => {
        calls += 1;
        // The refresh and its one retry fail.
        return calls === 2 || calls === 3 ? problem(503, "Busy.") : page(FIRST, 40);
      },
    });
    renderApp("/access/audit", { controlPlane: plane });
    await rowOf("Changed a role");
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await userEvent.click(await screen.findByRole("button", { name: "Load the log again" }));
    expect(await screen.findByRole("button", { name: "Show older" })).toBeVisible();
    expect(auditRequests(plane).map((url) => url.searchParams.has("before_id"))).toEqual([
      false,
      false,
      false,
      false,
    ]);
  });
});
