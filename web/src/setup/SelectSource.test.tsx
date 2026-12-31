import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { fakeControlPlane, renderApp } from "@/test/render";

const operator = { kind: "user", name: "Priya Nair", role: "operator" };

const integration = (id: string, name: string) => ({
  id,
  display_name: name,
  version: "1.0.0",
  settings: [{ name: "tenant_id", help: "the tenant ID", required: true }],
  units: [],
});

/** What a release lists, in the API's order, which is by ID. */
const INTEGRATIONS = [
  integration("azure", "Microsoft Azure"),
  integration("entra", "Microsoft Entra ID"),
];

/** The API of an experimental build, which lists connectors that nobody can set up yet. */
const EXPERIMENTAL = {
  "GET /integrations": { status: 200, body: [...INTEGRATIONS, integration("gitlab", "GitLab")] },
};

function plane(overrides: Record<string, Parameters<typeof fakeControlPlane>[0][string]> = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: operator },
    "GET /integrations": { status: 200, body: INTEGRATIONS },
    "GET /scanners": { status: 200, body: [] },
    "GET /sources": { status: 200, body: [] },
    ...overrides,
  });
}

/** Presses Tab until the element has the focus, at most `presses` times. */
async function tabTo(element: HTMLElement, presses = 40): Promise<void> {
  if (document.activeElement === element || presses === 0) return;
  await userEvent.tab();
  await tabTo(element, presses - 1);
}

/** The entries under one of the page's two headings. */
const group = async (heading: string) =>
  within(await screen.findByRole("list", { name: heading })).getAllByRole("listitem");

describe("Select a source", () => {
  it("lists the sources that can be set up, then the others, by official name only", async () => {
    renderApp("/sources/new", { controlPlane: plane() });
    const available = await group("Available now");
    expect(available.map((entry) => entry.textContent)).toEqual([
      "Microsoft Entra ID",
      "Microsoft Azure",
    ]);
    const soon = await group("Coming soon");
    expect(soon.map((entry) => entry.textContent)).toEqual([
      "HashiCorp Vault",
      "GitHub",
      "Amazon Web Services",
      "Kubernetes",
      "Google Cloud",
    ]);
  });

  it("leaves out an experimental connector, which nobody can set up here", async () => {
    renderApp("/sources/new", { controlPlane: plane(EXPERIMENTAL) });
    await group("Available now");
    expect(screen.queryByText("GitLab")).toBeNull();
  });

  it("shows every source's logo", async () => {
    renderApp("/sources/new", { controlPlane: plane() });
    const entries = [...(await group("Available now")), ...(await group("Coming soon"))];
    const marked = entries.filter((entry) => entry.querySelector(".source-mark img") !== null);
    expect(marked).toHaveLength(7);
  });

  it("offers nothing to press for a source that is not ready", async () => {
    renderApp("/sources/new", { controlPlane: plane() });
    const soon = await screen.findByRole("list", { name: "Coming soon" });
    expect(within(soon).queryByRole("link")).toBeNull();
    expect(within(soon).queryByRole("button")).toBeNull();
  });

  it("links to the form that proposes a connector", async () => {
    renderApp("/sources/new", { controlPlane: plane() });
    expect(await screen.findByRole("link", { name: "Propose or contribute one" })).toHaveAttribute(
      "href",
      "https://github.com/ilunesec/ilune/issues/new?template=propose-connector.yml",
    );
  });

  it("opens a source's setup with the keyboard alone", async () => {
    renderApp("/sources/new", { controlPlane: plane() });
    const azure = await screen.findByRole("link", { name: "Microsoft Azure" });
    await tabTo(azure);
    expect(azure).toHaveFocus();
    await userEvent.keyboard("{Enter}");
    expect(
      await screen.findByRole("heading", { level: 1, name: "Set up Microsoft Azure" }),
    ).toBeVisible();
    expect(await screen.findByLabelText("Directory (tenant) ID")).toBeVisible();
  });

  it.each(["gitlab", "nothing-here"])("sends a setup address for %s back here", async (id) => {
    renderApp(`/sources/new/${id}`, { controlPlane: plane(EXPERIMENTAL) });
    expect(await screen.findByRole("heading", { name: "Select a source" })).toBeVisible();
  });

  it("says when the control plane has no integrations", async () => {
    renderApp("/sources/new", {
      controlPlane: plane({ "GET /integrations": { status: 200, body: [] } }),
    });
    expect(await screen.findByText(/no integrations/)).toBeVisible();
  });

  it("says when the integrations cannot be loaded", async () => {
    renderApp("/sources/new", {
      controlPlane: plane({
        "GET /integrations": { status: 500, body: { title: "Error", status: 500 } },
      }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("could not load the integrations");
  });

  it.each(["/sources/new", "/sources/new/entra"])(
    "tells a Viewer at %s which role it needs",
    async (path) => {
      renderApp(path, {
        controlPlane: plane({
          "GET /me": { status: 200, body: { ...operator, role: "viewer" } },
        }),
      });
      expect(await screen.findByText(/needs the Operator role/)).toBeVisible();
    },
  );
});
