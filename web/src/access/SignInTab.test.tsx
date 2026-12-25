import { type QueryClient, onlineManager } from "@tanstack/react-query";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import githubDark from "@/logos/github-dark.svg";
import githubLight from "@/logos/github-light.svg";
import googleLogo from "@/logos/google.svg";
import microsoftEntraId from "@/logos/microsoft-entra-id.svg";
import oktaLogo from "@/logos/okta.svg";
import openidLogo from "@/logos/openid.svg";
import { fakeControlPlane, renderApp } from "@/test/render";

const ISSUER = "https://ilune.example.test/dex";
const REDIRECT = `${ISSUER}/callback`;
const SECRET = "SECRET-VALUE-MUST-NEVER-APPEAR";
const TENANT = "00000000-0000-4000-8000-000000000001";

const admin = { kind: "user", name: "Grace Okafor", role: "administrator", issuer: ISSUER };

const local = { id: "local", type: "local", name: "Email", read_only: true, people: 2 };
const entra = {
  id: "contoso-staff",
  type: "entra",
  name: "Contoso staff",
  read_only: false,
  people: 12,
  client_id: "entra-client",
  has_secret: true,
  tenant_id: TENANT,
};
const google = {
  id: "google-1",
  type: "google",
  name: "Contoso Google",
  read_only: false,
  people: 1,
  client_id: "google-client",
  has_secret: true,
  hosted_domains: ["contoso.com", "contoso.org"],
};
const github = {
  id: "github-1",
  type: "github",
  name: "Contoso GitHub",
  read_only: false,
  people: 0,
  client_id: "github-client",
  has_secret: true,
  orgs: [],
};
const okta = {
  id: "okta-1",
  type: "oidc",
  name: "Contoso Okta",
  read_only: false,
  people: 3,
  client_id: "okta-client",
  has_secret: false,
  issuer: "https://contoso.okta.example.test",
};
const fromFile = { id: "ldap", type: "other", name: "Head office", read_only: true, people: 5 };

const PROVIDERS = [local, entra, google, github, okta, fromFile];

type Handlers = Parameters<typeof fakeControlPlane>[0];

const listing = (providers: object[] = PROVIDERS) => ({
  status: 200,
  body: { managed: true, redirect_uri: REDIRECT, providers },
});

function controlPlane(overrides: Handlers = {}) {
  return fakeControlPlane({
    "GET /me": { status: 200, body: { ...admin, subject: "grace" } },
    "GET /sign-in/providers": listing(),
    ...overrides,
  });
}

const problem = (status: number, detail: string) => ({
  status,
  body: { title: "Refused", status, detail },
});

/** Whether any query or mutation still has `text` in its data or in what it sent. */
function cachesHold(client: QueryClient, text: string): boolean {
  const queries = client
    .getQueryCache()
    .getAll()
    .map((query) => query.state.data);
  const mutations = client
    .getMutationCache()
    .getAll()
    .map((mutation) => [mutation.state.data, mutation.state.variables]);
  return JSON.stringify([queries, mutations]).includes(text);
}

function rowAround(cell: HTMLElement, name: string) {
  const row = cell.closest("tr");
  if (row === null) throw new Error(`${name} has no row`);
  return row;
}

async function rowOf(name: string) {
  return rowAround(await screen.findByText(name, { selector: "td strong" }), name);
}

function cellTexts(row: HTMLElement): (string | null)[] {
  return within(row)
    .getAllByRole("cell")
    .map((cell) => cell.textContent);
}

/** Returns the row without waiting for it. */
function rowNow(name: string) {
  return rowAround(screen.getByText(name, { selector: "td strong" }), name);
}

function sent(plane: ReturnType<typeof fakeControlPlane>, method: string, path: string) {
  return plane.requests.filter(
    (request) => request.method === method && new URL(request.url).pathname.endsWith(path),
  );
}

async function bodyOf(request: Request | undefined): Promise<unknown> {
  if (request === undefined) throw new Error("the request was not sent");
  return request.json();
}

function form(name: string) {
  return screen.getByRole("form", { name });
}

async function fill(label: RegExp, value: string) {
  const field = screen.getByLabelText(label);
  await userEvent.clear(field);
  if (value !== "") await userEvent.type(field, value);
}

describe("The Sign-in tab for each role", () => {
  it("is not offered to an Operator, who asks for no sign-in methods", async () => {
    const plane = controlPlane({
      "GET /me": { status: 200, body: { ...admin, role: "operator", subject: "priya" } },
      "GET /tokens": { status: 200, body: [] },
    });
    const { router } = renderApp("/access/sign-in", { controlPlane: plane });
    expect(await screen.findByRole("heading", { name: "Your tokens" })).toBeVisible();
    expect(router.state.location.pathname).toBe("/access/tokens");
    expect(screen.queryByRole("link", { name: "Sign-in" })).toBeNull();
    expect(plane.requests.some((request) => request.url.includes("/sign-in"))).toBe(false);
  });

  it("is the Administrator's second tab", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    expect(await screen.findByRole("heading", { name: "Sign-in methods" })).toBeVisible();
    const tabs = screen.getByRole("navigation", { name: "User management" });
    expect(
      within(tabs)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["Users", "Sign-in", "Tokens", "Audit log"]);
    expect(document.title).toContain("Sign-in");
  });
});

describe("The sign-in methods", () => {
  it("says it is loading until the methods answer", async () => {
    const plane = controlPlane({ "GET /sign-in/providers": () => new Promise(() => undefined) });
    renderApp("/access/sign-in", { controlPlane: plane });
    expect(await screen.findByText("Loading sign-in methods…")).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Sign-in methods" })).toBeNull();
  });

  it("says why the methods did not load, and shows no empty list", async () => {
    renderApp("/access/sign-in", {
      controlPlane: controlPlane({
        "GET /sign-in/providers": problem(500, "The database is down."),
      }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not load the sign-in methods: The database is down.",
    );
    expect(screen.queryByText("No sign-in methods yet.")).toBeNull();
    expect(screen.queryByRole("form", { name: "Add a sign-in provider" })).toBeNull();
  });

  it("offers no changes when sign-in is managed outside Ilune", async () => {
    renderApp("/access/sign-in", {
      controlPlane: controlPlane({
        "GET /sign-in/providers": { status: 200, body: { managed: false, providers: [] } },
      }),
    });
    expect(await screen.findByText("Sign-in is managed outside Ilune.")).toBeVisible();
    expect(screen.queryByRole("form", { name: "Add a sign-in provider" })).toBeNull();
  });

  it("says so when there are no methods, and still offers Add", async () => {
    renderApp("/access/sign-in", {
      controlPlane: controlPlane({ "GET /sign-in/providers": listing([]) }),
    });
    expect(await screen.findByText("No sign-in methods yet.")).toBeVisible();
    expect(form("Add a sign-in provider")).toBeVisible();
  });

  it.each([
    [true, "Accounts you create on the Users tab · authenticator app required at sign-in"],
    [false, "Accounts you create on the Users tab · authenticator app not required at sign-in"],
  ])("says whether local accounts need an authenticator app (%s)", async (required, text) => {
    const answer = listing();
    renderApp("/access/sign-in", {
      controlPlane: controlPlane({
        "GET /sign-in/providers": { ...answer, body: { ...answer.body, totp_required: required } },
      }),
    });
    expect(cellTexts(await rowOf("Email"))[2]).toBe(text);
  });

  it("describes each kind of method by who it lets sign in", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    const expected: [string, string, string, string][] = [
      ["Email", "Ilune (local accounts)", "Accounts you create on the Users tab", "2"],
      ["Contoso staff", "Microsoft Entra ID", `Accounts in tenant ${TENANT}`, "12"],
      ["Contoso Google", "Google Workspace", "Accounts in contoso.com, contoso.org", "1"],
      ["Contoso GitHub", "GitHub", "Organizations not recorded", "0"],
      ["Contoso Okta", "OpenID Connect", "Whoever the provider lets sign in to the app", "3"],
      ["Head office", "Set in Dex's own file", "As Dex's own file sets it", "5"],
    ];
    await rowOf("Head office");
    const shown = expected.map(([name]) => [name, ...cellTexts(rowNow(name)).slice(1, 4)]);
    expect(shown).toEqual(expected);
    expect(within(await rowOf("Contoso staff")).getByText("Client ID entra-client")).toBeVisible();
    expect(
      within(await rowOf("Contoso Okta")).getByText(
        "Client ID okta-client · https://contoso.okta.example.test · No client secret " +
          "(public client)",
      ),
    ).toBeVisible();
  });

  it("offers no change to local accounts or a provider set in Dex's own file", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    expect(within(await rowOf("Email")).queryAllByRole("button")).toEqual([]);
    expect(within(rowNow("Head office")).queryAllByRole("button")).toEqual([]);
    expect(screen.getByRole("button", { name: "Edit Contoso staff" })).toBeVisible();
  });

  it("marks the methods out of date when a refresh fails", async () => {
    let calls = 0;
    renderApp("/access/sign-in", {
      controlPlane: controlPlane({
        "GET /sign-in/providers": () => {
          calls += 1;
          return calls === 1 ? listing() : problem(503, "Busy.");
        },
      }),
    });
    await rowOf("Contoso staff");
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not refresh the sign-in methods",
    );
    expect(await rowOf("Contoso staff")).toBeVisible();
  });
});

describe("A provider saved under another address", () => {
  const OLD_REDIRECT = "http://localhost:15556/dex/callback";
  const STALE = "Sign-in with Contoso staff fails until you register the new redirect URI.";

  it("says which redirect URI to register and to save it again, until it is saved", async () => {
    let saved = false;
    const plane = controlPlane({
      "GET /sign-in/providers": () =>
        listing(
          PROVIDERS.map((provider) =>
            provider === entra && !saved
              ? { ...entra, stale_redirect_uri: OLD_REDIRECT }
              : provider,
          ),
        ),
      "PUT /sign-in/providers/contoso-staff": () => {
        saved = true;
        return { status: 200, body: entra };
      },
    });
    renderApp("/access/sign-in", { controlPlane: plane });
    const notice = (await screen.findByText(STALE)).closest(".note");
    if (!(notice instanceof HTMLElement)) throw new Error("the notice has no note");
    expect(notice).toHaveTextContent(
      `Dex still holds the redirect URI it was saved with, ${OLD_REDIRECT}, from an earlier`,
    );
    expect(within(notice).getByText(REDIRECT)).toBeVisible();
    expect(screen.getAllByText(/fails until you register/)).toHaveLength(1);

    await startEditing("Contoso staff");
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("Contoso staff saved.")).toBeVisible();
    await waitFor(() => expect(screen.queryByText(STALE)).toBeNull());
  });

  it("shows no notice on a provider saved under the current address", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    await rowOf("Contoso staff");
    expect(screen.queryByText(/fails until you register/)).toBeNull();
  });
});

const oidc = (name: string, issuer: string) => ({ ...okta, id: name, name, issuer });

/** The logo files a row shows, in both themes. */
function logos(name: string) {
  return [...rowNow(name).querySelectorAll(".source-mark img")].map((img) =>
    img.getAttribute("src"),
  );
}

describe("Each method's logo", () => {
  it("is the provider's own, telling Okta apart by its issuer's host", async () => {
    const providers = [
      entra,
      google,
      github,
      oidc("Okta", "https://contoso.okta.com/oauth2/default"),
      oidc("Okta preview", "https://dev-1.oktapreview.com"),
      oidc("Okta EMEA", "https://acme.okta-emea.com"),
      oidc("Look-alike", "https://okta.com.example.net"),
      oidc("Suffix look-alike", "https://notokta.com"),
      oidc("Unreadable issuer", "okta.com"),
      okta,
    ];
    renderApp("/access/sign-in", {
      controlPlane: controlPlane({ "GET /sign-in/providers": listing(providers) }),
    });
    await rowOf("Contoso Okta");
    expect(
      Object.fromEntries(providers.map((provider) => [provider.name, logos(provider.name)])),
    ).toEqual({
      "Contoso staff": [microsoftEntraId],
      "Contoso Google": [googleLogo],
      "Contoso GitHub": [githubLight, githubDark],
      Okta: [oktaLogo],
      "Okta preview": [oktaLogo],
      "Okta EMEA": [oktaLogo],
      "Look-alike": [openidLogo],
      "Suffix look-alike": [openidLogo],
      "Unreadable issuer": [openidLogo],
      "Contoso Okta": [openidLogo],
    });
  });
});

async function fillEntra() {
  await fill(/^Button text/, "Fabrikam staff");
  await fill(/^Tenant ID/, " fabrikam.onmicrosoft.com ");
  await fill(/^Client ID/, "fabrikam-client");
}

describe("Adding a provider", () => {
  it("shows the redirect URI to register", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    expect(await screen.findByText(REDIRECT)).toBeVisible();
  });

  it("says what is missing until an Entra provider has a client secret", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    await screen.findByRole("heading", { name: "Add a sign-in provider" });
    const add = screen.getByRole("button", { name: "Add provider" });
    expect(add).toBeDisabled();
    expect(screen.getByText("Enter the button text first.")).toBeVisible();
    await fillEntra();
    expect(screen.getByText("Enter the client secret first.")).toBeVisible();
    await fill(/^Client secret/, SECRET);
    expect(add).toBeEnabled();
  });

  it("adds an Entra provider, then forgets the secret it sent", async () => {
    const created = { ...entra, id: "fabrikam", name: "Fabrikam staff", people: 0 };
    const plane = controlPlane({ "POST /sign-in/providers": { status: 201, body: created } });
    const { client } = renderApp("/access/sign-in", { controlPlane: plane });
    await screen.findByRole("heading", { name: "Add a sign-in provider" });
    await fillEntra();
    await fill(/^Client secret/, SECRET);
    await userEvent.click(screen.getByRole("button", { name: "Add provider" }));
    expect(await screen.findByText("Fabrikam staff added.")).toBeVisible();
    expect(await bodyOf(sent(plane, "POST", "/sign-in/providers")[0])).toEqual({
      type: "entra",
      name: "Fabrikam staff",
      client_id: "fabrikam-client",
      client_secret: SECRET,
      tenant_id: "fabrikam.onmicrosoft.com",
    });
    expect(screen.getByLabelText(/^Button text/)).toHaveValue("");
    expect(screen.getByLabelText(/^Client secret/)).toHaveValue("");
    expect(document.body.innerHTML).not.toContain(SECRET);
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    await waitFor(() => expect(sent(plane, "GET", "/sign-in/providers")).toHaveLength(2));
  });

  it("adds Okta as a public OpenID Connect client without a secret", async () => {
    const plane = controlPlane({ "POST /sign-in/providers": { status: 201, body: okta } });
    renderApp("/access/sign-in", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: "Okta" }));
    expect(screen.getByRole("button", { name: "Okta" })).toHaveAttribute("aria-pressed", "true");
    await fill(/^Button text/, "Contoso Okta");
    await fill(/^Issuer URL/, "https://contoso.okta.example.test");
    await fill(/^Client ID/, "okta-client");
    await userEvent.click(screen.getByRole("button", { name: "Add provider" }));
    expect(await screen.findByText("Contoso Okta added.")).toBeVisible();
    expect(await bodyOf(sent(plane, "POST", "/sign-in/providers")[0])).toEqual({
      type: "oidc",
      name: "Contoso Okta",
      client_id: "okta-client",
      issuer: "https://contoso.okta.example.test",
    });
  });

  it.each([
    ["Google Workspace", /^Workspace domains/, "hosted_domains", "google"],
    ["GitHub", /^Organizations/, "orgs", "github"],
  ])("adds %s limited to a list split at commas", async (button, label, field, type) => {
    const plane = controlPlane({
      "POST /sign-in/providers": { status: 201, body: { ...google, name: "Listed" } },
    });
    renderApp("/access/sign-in", { controlPlane: plane });
    await userEvent.click(await screen.findByRole("button", { name: button }));
    await fill(/^Button text/, "Listed");
    await fill(label, "contoso, , fabrikam ,");
    await fill(/^Client ID/, "client");
    await fill(/^Client secret/, SECRET);
    await userEvent.click(screen.getByRole("button", { name: "Add provider" }));
    expect(await screen.findByText("Listed added.")).toBeVisible();
    expect(await bodyOf(sent(plane, "POST", "/sign-in/providers")[0])).toEqual({
      type,
      name: "Listed",
      client_id: "client",
      client_secret: SECRET,
      [field]: ["contoso", "fabrikam"],
    });
  });
});

describe("A failed add", () => {
  it.each([
    [409, "a provider with this name already exists"],
    [400, "tenant_id: common is refused"],
    [403, "administrators only"],
  ])("says why a %i refused it and asks for the secret again", async (status, detail) => {
    const plane = controlPlane({ "POST /sign-in/providers": problem(status, detail) });
    const { client } = renderApp("/access/sign-in", { controlPlane: plane });
    await screen.findByRole("heading", { name: "Add a sign-in provider" });
    await fillEntra();
    await fill(/^Client secret/, SECRET);
    await userEvent.click(screen.getByRole("button", { name: "Add provider" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(`Not added: ${detail}`);
    expect(screen.getByLabelText(/^Button text/)).toHaveValue("Fabrikam staff");
    expect(screen.getByLabelText(/^Client secret/)).toHaveValue("");
    expect(screen.getByText("Enter the client secret first.")).toBeVisible();
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
  });

  it("answers at once while the browser is offline, keeping no paused call", async () => {
    const plane = controlPlane({
      "POST /sign-in/providers": () => Promise.reject(new TypeError("Failed to fetch")),
    });
    const { client } = renderApp("/access/sign-in", { controlPlane: plane });
    await screen.findByRole("heading", { name: "Add a sign-in provider" });
    await fillEntra();
    await fill(/^Client secret/, SECRET);
    onlineManager.setOnline(false);
    try {
      await userEvent.click(screen.getByRole("button", { name: "Add provider" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(
        "Ilune could not tell whether the provider was added",
      );
      await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    } finally {
      onlineManager.setOnline(true);
    }
  });

  it("says it cannot tell whether a failed add happened, and reloads the list", async () => {
    const plane = controlPlane({ "POST /sign-in/providers": problem(502, "Dex did not answer.") });
    renderApp("/access/sign-in", { controlPlane: plane });
    await screen.findByRole("heading", { name: "Add a sign-in provider" });
    await fillEntra();
    await fill(/^Client secret/, SECRET);
    await userEvent.click(screen.getByRole("button", { name: "Add provider" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Ilune could not tell whether the provider was added; check the list above before trying " +
        "again. (Dex did not answer.)",
    );
    await waitFor(() => expect(sent(plane, "GET", "/sign-in/providers")).toHaveLength(2));
  });
});

async function startEditing(name: string) {
  await userEvent.click(await screen.findByRole("button", { name: `Edit ${name}` }));
  // Edit moves focus to the button text on the next frame. Typing before that frame can send
  // keystrokes meant for another field into the button text.
  await waitFor(() => expect(screen.getByLabelText(/^Button text/)).toHaveFocus());
  return form(`Edit ${name}`);
}

describe("Editing a provider", () => {
  it("fills the form with the saved settings but never a secret", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    const edit = await startEditing("Contoso staff");
    expect(within(edit).queryByRole("button", { name: "Okta" })).toBeNull();
    expect(within(edit).getByLabelText(/^Button text/)).toHaveValue("Contoso staff");
    expect(within(edit).getByLabelText(/^Tenant ID/)).toHaveValue(TENANT);
    expect(within(edit).getByLabelText(/^Client ID/)).toHaveValue("entra-client");
    expect(within(edit).getByLabelText(/^Client secret/)).toHaveValue("");
    await waitFor(() => expect(within(edit).getByLabelText(/^Button text/)).toHaveFocus());
  });

  it("saves a new button text and keeps the secret Dex holds", async () => {
    const plane = controlPlane({
      "PUT /sign-in/providers/contoso-staff": {
        status: 200,
        body: { ...entra, name: "Contoso people" },
      },
    });
    renderApp("/access/sign-in", { controlPlane: plane });
    await startEditing("Contoso staff");
    await fill(/^Button text/, "Contoso people");
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("Contoso people saved.")).toBeVisible();
    expect(await bodyOf(sent(plane, "PUT", "/sign-in/providers/contoso-staff")[0])).toEqual({
      type: "entra",
      name: "Contoso people",
      client_id: "entra-client",
      tenant_id: TENANT,
    });
    expect(screen.getByRole("heading", { name: "Add a sign-in provider" })).toBeVisible();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Edit Contoso staff" })).toHaveFocus(),
    );
  });
});

describe("An edit that moves the app", () => {
  it("asks for the secret again before a new client ID", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    await startEditing("Contoso staff");
    const save = screen.getByRole("button", { name: "Save changes" });
    await fill(/^Client ID/, "another-client");
    expect(
      screen.getByText("A new tenant, issuer or client ID needs the client secret again."),
    ).toBeVisible();
    expect(save).toBeDisabled();
    await fill(/^Client secret/, SECRET);
    expect(save).toBeEnabled();
  });

  it("asks for the secret again before another Entra tenant, but not for new domains", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    await startEditing("Contoso staff");
    expect(
      screen.getByText(
        "Changing the tenant ID or client ID needs the client secret again; changing only the " +
          "button text does not.",
      ),
    ).toBeVisible();
    await fill(/^Tenant ID/, "fabrikam.onmicrosoft.com");
    expect(screen.getByRole("button", { name: "Save changes" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await startEditing("Contoso Google");
    await fill(/^Workspace domains/, "fabrikam.com");
    expect(screen.getByRole("button", { name: "Save changes" })).toBeEnabled();
  });

  it("lets a public client move to another issuer without a secret", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    await startEditing("Contoso Okta");
    expect(screen.getByText("This provider has no client secret.")).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Replace the client secret of Contoso Okta" }),
    ).toBeNull();
    await fill(/^Issuer URL/, "https://other.example.test");
    expect(screen.getByRole("button", { name: "Save changes" })).toBeEnabled();
  });
});

describe("A failed or abandoned edit", () => {
  it("says above the list that a provider removed meanwhile no longer exists", async () => {
    let gone = false;
    const plane = controlPlane({
      "PUT /sign-in/providers/contoso-staff": () => {
        gone = true;
        return problem(404, "not found");
      },
      "GET /sign-in/providers": () =>
        listing(gone ? PROVIDERS.filter((provider) => provider !== entra) : PROVIDERS),
    });
    renderApp("/access/sign-in", { controlPlane: plane });
    await startEditing("Contoso staff");
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect(
      await screen.findByText("Contoso staff no longer exists, so the changes were not saved."),
    ).toBeVisible();
    await waitFor(() =>
      expect(screen.queryByText("Contoso staff", { selector: "td strong" })).toBeNull(),
    );
    expect(screen.getByRole("heading", { name: "Add a sign-in provider" })).toBeVisible();
    expect(
      screen.getByText("Contoso staff no longer exists, so the changes were not saved."),
    ).toBeVisible();
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Sign-in methods" })).toHaveFocus(),
    );
  });

  it("asks for the secret before a new client ID when it cannot tell if one is held", async () => {
    const unknown = { ...entra, has_secret: undefined };
    renderApp("/access/sign-in", {
      controlPlane: controlPlane({ "GET /sign-in/providers": listing([local, unknown]) }),
    });
    await startEditing("Contoso staff");
    await fill(/^Client ID/, "another-client");
    expect(screen.getByRole("button", { name: "Save changes" })).toBeDisabled();
  });

  it("says what is missing in plain words, and counts a list of only commas as empty", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    await userEvent.click(await screen.findByRole("button", { name: "GitHub" }));
    await fill(/^Button text/, "Listed");
    await fill(/^Organizations/, " , ,");
    expect(screen.getByText("Enter the organizations first.")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Okta" }));
    expect(screen.getByText("Enter the issuer URL first.")).toBeVisible();
  });

  it.each([
    [409, "this sign-in method is configured in Dex's own file", "Not saved: this sign-in"],
    [500, "boom", "Ilune could not tell whether the changes were saved"],
  ])("says why a %i stopped a save", async (status, detail, shown) => {
    const plane = controlPlane({
      "PUT /sign-in/providers/contoso-staff": problem(status, detail),
    });
    renderApp("/access/sign-in", { controlPlane: plane });
    await startEditing("Contoso staff");
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(shown);
  });

  it("goes back to Add on Cancel, with focus on the row's Edit", async () => {
    renderApp("/access/sign-in", { controlPlane: controlPlane() });
    await startEditing("Contoso staff");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("heading", { name: "Add a sign-in provider" })).toBeVisible();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Edit Contoso staff" })).toHaveFocus(),
    );
  });
});

const PUT = "PUT /sign-in/providers/contoso-staff";

async function replace(plane: ReturnType<typeof fakeControlPlane>) {
  const view = renderApp("/access/sign-in", { controlPlane: plane });
  await userEvent.click(
    await screen.findByRole("button", { name: "Replace the client secret of Contoso staff" }),
  );
  const panel = form("Replace the client secret of Contoso staff");
  const field = within(panel).getByLabelText(/^New client secret/);
  await waitFor(() => expect(field).toHaveFocus());
  await userEvent.type(field, SECRET);
  await userEvent.click(within(panel).getByRole("button", { name: "Replace secret" }));
  return view;
}

describe("Replacing a client secret", () => {
  it("sends the saved settings with the new secret, then forgets it", async () => {
    const plane = controlPlane({ [PUT]: { status: 200, body: entra } });
    const { client } = await replace(plane);
    expect(await screen.findByText("Secret replaced.")).toBeVisible();
    expect(await bodyOf(sent(plane, "PUT", "/sign-in/providers/contoso-staff")[0])).toEqual({
      type: "entra",
      name: "Contoso staff",
      client_id: "entra-client",
      client_secret: SECRET,
      tenant_id: TENANT,
    });
    expect(document.body.innerHTML).not.toContain(SECRET);
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Replace the client secret of Contoso staff" }),
      ).toHaveFocus(),
    );
  });

  it.each([
    [403, "administrators only", "Not replaced: administrators only"],
    [400, "client_secret is too long", "Not replaced: client_secret is too long"],
    [503, "Dex is down", "Ilune could not tell whether the secret was replaced"],
  ])("says why a %i stopped it and empties the field", async (status, detail, shown) => {
    const { client } = await replace(controlPlane({ [PUT]: problem(status, detail) }));
    expect(await screen.findByRole("alert")).toHaveTextContent(shown);
    expect(screen.getByLabelText(/^New client secret/)).toHaveValue("");
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
  });

  it("sends nothing when the saved settings lack a limit, which the PUT would clear", async () => {
    const plane = controlPlane();
    renderApp("/access/sign-in", { controlPlane: plane });
    await userEvent.click(
      await screen.findByRole("button", { name: "Replace the client secret of Contoso GitHub" }),
    );
    await userEvent.type(screen.getByLabelText(/^New client secret/), SECRET);
    await userEvent.click(screen.getByRole("button", { name: "Replace secret" }));
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Not replaced: Enter the organizations first. Use Edit to complete the provider's settings.",
    );
    expect(sent(plane, "PUT", "/sign-in/providers/github-1")).toEqual([]);
    expect(screen.getByLabelText(/^New client secret/)).toHaveValue("");
  });

  it("says above the list that a provider removed meanwhile no longer exists", async () => {
    const { client } = await replace(controlPlane({ [PUT]: problem(404, "not found") }));
    expect(
      await screen.findByText("Contoso staff no longer exists, so no secret was replaced."),
    ).toBeVisible();
    expect(screen.queryByRole("form", { name: /^Replace the client secret/ })).toBeNull();
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Sign-in methods" })).toHaveFocus(),
    );
    await waitFor(() => expect(cachesHold(client, SECRET)).toBe(false));
  });
});

const DELETE = "DELETE /sign-in/providers/contoso-staff";

async function askToRemove(plane: ReturnType<typeof fakeControlPlane>) {
  renderApp("/access/sign-in", { controlPlane: plane });
  await userEvent.click(await screen.findByRole("button", { name: "Remove Contoso staff" }));
}

describe("Removing a provider", () => {
  it("says who it affects, with focus on Cancel, and sends nothing on Cancel", async () => {
    const plane = controlPlane();
    await askToRemove(plane);
    expect(screen.getByText(/12 people sign in this way/)).toBeVisible();
    const cancel = screen.getByRole("button", { name: "Cancel" });
    await waitFor(() => expect(cancel).toHaveFocus());
    await userEvent.click(cancel);
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Remove Contoso staff" })).toHaveFocus(),
    );
    expect(sent(plane, "DELETE", "/sign-in/providers/contoso-staff")).toEqual([]);
  });

  it("removes it and says so above the list", async () => {
    let removed = false;
    const plane = controlPlane({
      [DELETE]: () => {
        removed = true;
        return { status: 204 };
      },
      "GET /sign-in/providers": () =>
        listing(removed ? PROVIDERS.filter((provider) => provider !== entra) : PROVIDERS),
    });
    await askToRemove(plane);
    await userEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(await screen.findByText("Contoso staff removed.")).toBeVisible();
    await waitFor(() =>
      expect(screen.queryByText("Contoso staff", { selector: "td strong" })).toBeNull(),
    );
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Sign-in methods" })).toHaveFocus(),
    );
  });

  it("treats a 404 as already removed", async () => {
    await askToRemove(controlPlane({ [DELETE]: problem(404, "not found") }));
    await userEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(
      await screen.findByText("Contoso staff was already removed. The list reloads."),
    ).toBeVisible();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    [409, "configured in Dex's own file", "Not removed: configured in Dex's own file"],
    [500, "boom", "Ilune could not tell whether the provider was removed"],
  ])("says why a %i stopped it", async (status, detail, shown) => {
    const plane = controlPlane({ [DELETE]: problem(status, detail) });
    await askToRemove(plane);
    await userEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(shown);
    await waitFor(() => expect(sent(plane, "GET", "/sign-in/providers")).toHaveLength(2));
  });
});
