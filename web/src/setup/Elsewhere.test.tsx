import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { certificateName, parseAddress, releaseTag } from "@/setup/file";
import { fakeControlPlane, renderApp } from "@/test/render";

const SOURCE = "11111111-1111-4111-8111-111111111111";
const CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e";
const PATH = `/sources/${SOURCE}/connect`;

function plane(version = "0.1.0") {
  return fakeControlPlane({
    "GET /me": { status: 200, body: { kind: "user", name: "Priya Nair", role: "operator" } },
    "GET /scanners": { status: 200, body: [] },
    "GET /health": {
      status: 200,
      body: { database: {}, scheduler: {}, api_tokens: {}, sources: [], build: { version } },
    },
    [`GET /sources/${SOURCE}`]: {
      status: 200,
      body: {
        id: SOURCE,
        name: "Contoso prod",
        integration: "entra",
        environment: "production",
        config: {},
        enabled: true,
      },
    },
    [`GET /sources/${SOURCE}/scanner-entry`]: (request) => {
      const query = new URL(request.url).searchParams;
      const secret =
        query.get("credential_type") === "client_secret"
          ? { secret_env: "ILUNE_CONTOSO_PROD_SECRET" }
          : {};
      return {
        status: 200,
        body: {
          credential_type: query.get("credential_type"),
          credential_types: [],
          entry: `Contoso-prod:\n  asked: "${query.toString()}"\n`,
          ...secret,
        },
      };
    },
  });
}

const open = (method: string, version?: string) =>
  renderApp(
    { pathname: PATH, state: { method, clientId: CLIENT } },
    { controlPlane: plane(version) },
  );

/** Opens the page, picks the place and gives the address. */
async function at(place: string, method = "client_certificate", version?: string) {
  open(method, version);
  if (method !== "workload_identity") {
    await userEvent.click(await screen.findByRole("radio", { name: place }));
  }
  await userEvent.click(await screen.findByLabelText(/^Address of Ilune/));
  await userEvent.paste("https://ilune.example.test/");
}

/** The text of every command and file on the page. */
const commands = async () => {
  await screen.findByText(/^server:/, { selector: "pre" });
  return [...document.querySelectorAll("pre")].map((pre) => pre.textContent ?? "");
};
const command = async (start: RegExp) => (await commands()).find((text) => start.test(text)) ?? "";

describe("the certificate's file name", () => {
  it.each([
    ["contoso-entra", "contoso-entra.pem"],
    ["(Contoso) Entra", "Contoso-Entra.pem"],
    ["-prod", "prod.pem"],
    ["本番", "certificate.pem"],
  ])("for %s is safe to pass to a command", (source, file) => {
    expect(certificateName(source)).toBe(file);
  });
});

describe("the address for a scanner elsewhere", () => {
  it("is asked for when the browser's works only on this computer", async () => {
    open("client_certificate");
    await userEvent.click(await screen.findByRole("radio", { name: "On another server" }));
    const field = screen.getByLabelText(/^Address of Ilune/);
    expect(field).toHaveValue("");
    expect(await screen.findByText(/Enter the address of Ilune to get/)).toBeVisible();
    await userEvent.click(field);
    await userEvent.paste("not an address");
    expect(screen.queryByText(/^server:/, { selector: "pre" })).toBeNull();
    await userEvent.clear(field);
    await userEvent.paste("https://ilune.internal:8443/");
    const file = await command(/^server:/);
    expect(file).toContain('url: "https://ilune.internal:8443"');
    expect(file).not.toContain("plain_http");
  });

  it("writes no file for http, because the scanner would send its token to it", async () => {
    open("client_certificate");
    await userEvent.click(await screen.findByRole("radio", { name: "On another server" }));
    await userEvent.click(screen.getByLabelText(/^Address of Ilune/));
    await userEvent.paste("http://ilune.internal:8080/");
    expect(screen.getByText(/The scanner sends its token to this address/)).toBeVisible();
    expect(screen.queryByText(/^server:/, { selector: "pre" })).toBeNull();
  });

  it.each([
    "ftp://ilune.example.test",
    "https://user@ilune.example.test",
    "https://ilune.example.test/?a=1",
    "https://ilune.example.test/#a",
    // A browser takes these as host names, but the file cannot hold them.
    'https://ilune"example.test',
    "https://${HOME}.example.test",
  ])("refuses %s", (value) => {
    expect(parseAddress(value)).toBeUndefined();
  });

  it.each([
    "http://localhost:8080",
    "https://127.1",
    "http://[::1]:8080",
    "http://0.0.0.0",
    "https://[::]",
  ])("writes no file for %s, which works only on Ilune's own computer", async (address) => {
    open("client_certificate");
    await userEvent.click(await screen.findByRole("radio", { name: "On another server" }));
    await userEvent.click(screen.getByLabelText(/^Address of Ilune/));
    await userEvent.paste(address);
    expect(screen.getByText(/work only on the computer that runs Ilune/)).toBeVisible();
    expect(screen.queryByText(/^server:/, { selector: "pre" })).toBeNull();
  });

  it("says why an address without https is refused", async () => {
    open("client_certificate");
    await userEvent.click(await screen.findByRole("radio", { name: "On another server" }));
    await userEvent.click(screen.getByLabelText(/^Address of Ilune/));
    await userEvent.paste("ilune.example.test");
    expect(screen.getByText(/^Start the address with https:/)).toBeVisible();
  });

  it.each(["https://ilune.example.test/?", "https://ilune.example.test/#"])(
    "drops the empty end of %s",
    (value) => {
      expect(parseAddress(value)).toBe("https://ilune.example.test");
    },
  );

  it("cannot add a line or a variable to the file", () => {
    expect(parseAddress('https://ilune.example.test/"\n${X}')).toBe(
      "https://ilune.example.test/%22$%7BX%7D",
    );
  });
});

describe("a scanner on another server", () => {
  it("runs in a terminal first, then as a service that alone reads its files", async () => {
    await at("On another server");
    await commands();
    const titles = screen
      .getAllByRole("heading", { level: 2 })
      .map((heading) => heading.textContent);
    expect(titles.indexOf("Start the scanner")).toBeLessThan(
      titles.indexOf("Run the scanner as a service"),
    );
    expect(screen.getByText(/stops when you close the terminal/)).toBeVisible();
    expect(await command(/^server:/)).toContain('url: "https://ilune.example.test"');
    expect(await command(/^server:/)).toContain("certificate_file=Contoso-prod.pem");
    expect(await command(/^chmod/)).toBe("chmod 600 Contoso-prod.pem");
    const copy = await command(/install -d/);
    expect(copy).toContain("-o ilune scanner.env /etc/ilune/");
    expect(copy).toContain("-o ilune Contoso-prod.pem /etc/ilune/");
    expect(await command(/^printf 'Scanner token/)).toContain(`"ILUNE_TOKEN='%s'\\n"`);
    expect(screen.getByText("Show the steps").closest("details")).not.toHaveAttribute("open");
  });

  it("saves a client secret under the variable that the file names", async () => {
    await at("On another server", "client_secret");
    expect(await command(/^printf 'Client secret/)).toContain("ILUNE_CONTOSO_PROD_SECRET=");
    expect(await command(/install -d/)).not.toContain(".pem");
  });
});

describe("a scanner in a pipeline", () => {
  it("says to use a private repository, whatever the platform", async () => {
    await at("In a CI/CD pipeline");
    expect(screen.getByText("Use a private repository.")).toBeVisible();
    await userEvent.click(screen.getByRole("radio", { name: "GitLab CI/CD" }));
    expect(screen.getByText("Use a private repository.")).toBeVisible();
  });

  it("writes a GitHub workflow that needs no GitHub CLI", async () => {
    await at("In a CI/CD pipeline");
    const workflow = await command(/^name: Ilune scan/);
    expect(workflow).toContain("go install github.com/ilunesec/ilune/cmd/ilune@v0.1.0");
    expect(workflow).toContain('echo "$(go env GOPATH)/bin" >> "$GITHUB_PATH"');
    expect(workflow).toContain("ilune scan --source Contoso-prod --config ilune/ilune.yaml");
    expect(workflow).toContain(
      "ILUNE_CONTOSO_PROD_111111_PEM: ${{ secrets.ILUNE_CONTOSO_PROD_111111_PEM }}",
    );
    expect(workflow).toContain("> /tmp/Contoso-prod.pem)");
    expect(workflow).not.toMatch(/\bgh |id-token/);
    expect(await command(/^server:/)).toContain("certificate_file=%2Ftmp%2FContoso-prod.pem");
    const table = screen.getByRole("table");
    expect(within(table).getByText("ILUNE_TOKEN")).toBeVisible();
    expect(within(table).getByText("ILUNE_CONTOSO_PROD_111111_PEM")).toBeVisible();
  });

  it("asks GitHub for a federated token", async () => {
    await at("In a CI/CD pipeline", "workload_identity");
    const workflow = await command(/^name: Ilune scan/);
    expect(workflow).toContain("id-token: write");
    expect(workflow).toContain('ILUNE_ENTRA_TOKEN="$(curl');
    expect(workflow).not.toContain("secrets.ILUNE_CONTOSO");
  });

  it("writes a GitLab job, with the certificate from a file variable", async () => {
    await at("In a CI/CD pipeline");
    await userEvent.click(await screen.findByRole("radio", { name: "GitLab CI/CD" }));
    const job = await command(/^ilune-scan:/);
    expect(job).toContain('cat "$ILUNE_CONTOSO_PROD_111111_PEM" > /tmp/Contoso-prod.pem');
    expect(job).not.toContain("id_tokens");
    expect(screen.getByRole("columnheader", { name: "Setting" })).toBeVisible();
    expect(screen.getByText("Type: File")).toBeVisible();
  });

  it("declares GitLab's id_tokens for federation", async () => {
    await at("In a CI/CD pipeline", "workload_identity");
    await userEvent.click(await screen.findByRole("radio", { name: "GitLab CI/CD" }));
    expect(await command(/^ilune-scan:/)).toContain("id_tokens:\n    ILUNE_ENTRA_TOKEN:");
  });

  it("gives another platform the commands", async () => {
    await at("In a CI/CD pipeline", "workload_identity");
    await userEvent.click(await screen.findByRole("radio", { name: "Another platform" }));
    await waitFor(async () => expect(await command(/^ilune scan/)).toContain("--upload"));
    expect(screen.getByText(/Before the scan, set/)).toHaveTextContent("ILUNE_ENTRA_TOKEN");
  });

  it("leaves the version open for a build that is not a release", async () => {
    await at("In a CI/CD pipeline", "client_secret", "dev");
    expect(await command(/^name: Ilune scan/)).toContain("cmd/ilune@v<version>");
  });

  it.each([
    ["v0.1.0-alpha.1", "v0.1.0-alpha.1"],
    ["1.2.3", "v1.2.3"],
    ["v0.1.0-3-gabc1234", "v<version>"],
    [undefined, "v<version>"],
  ])("installs %s as %s", (version, tag) => {
    expect(releaseTag(version)).toBe(tag);
  });
});
