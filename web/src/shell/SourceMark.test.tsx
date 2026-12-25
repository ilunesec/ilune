import { render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import githubDark from "@/logos/github-dark.svg";
import githubLight from "@/logos/github-light.svg";
import googleCloud from "@/logos/google-cloud.svg";
import google from "@/logos/google.svg";
import microsoftAzure from "@/logos/microsoft-azure.svg";
import okta from "@/logos/okta.svg";
import manifest from "@/logos/SOURCES.txt?raw";
import { SourceMark } from "@/shell/SourceMark";
import shellCss from "@/styles/shell.css?raw";

/** The logos visible in a theme. The stylesheet picks which variant shows. */
function visible(container: HTMLElement, theme: "light" | "dark"): string[] {
  if (theme === "dark") document.documentElement.dataset["theme"] = "dark";
  else delete document.documentElement.dataset["theme"];
  return [...container.querySelectorAll("img")]
    .filter((img) => getComputedStyle(img).display !== "none")
    .map((img) => img.getAttribute("src") ?? "");
}

function sources(container: HTMLElement): string[] {
  return [...container.querySelectorAll("img")].map((img) => img.getAttribute("src") ?? "");
}

/** Reads the table in the manifest, from file name to licence. */
function licences(): Map<string, string> {
  const rows = manifest
    .split("\n")
    .map((line) => line.split(/\s+/))
    .filter((cells) => cells[0]?.endsWith(".svg") === true);
  return new Map(rows.map((cells) => [cells[0] ?? "", cells.at(-2) ?? ""]));
}

describe("SourceMark", () => {
  const style = document.createElement("style");
  style.textContent = shellCss;
  beforeEach(() => document.head.append(style));
  afterEach(() => {
    style.remove();
    delete document.documentElement.dataset["theme"];
  });

  it("shows the owner's light logo in the light theme and its dark logo in the dark", () => {
    const { container } = render(<SourceMark integration="github" />);
    expect(visible(container, "light")).toEqual([githubLight]);
    expect(visible(container, "dark")).toEqual([githubDark]);
  });

  it("shows one logo in both themes when the owner has one version", () => {
    const { container } = render(<SourceMark integration="azure" size={24} />);
    expect(visible(container, "light")).toEqual([microsoftAzure]);
    expect(visible(container, "dark")).toEqual([microsoftAzure]);
    expect(container.firstElementChild).toHaveStyle({ width: "24px", height: "24px" });
  });

  // The IDs the connectors register (Metadata.ID in connectors/*), as /integrations lists them.
  it.each([
    ["entra", "logo"],
    ["azure", "logo"],
    ["aws", "logo"],
    ["gcp", "logo"],
    ["github", "logo"],
    ["gitlab", "logo"],
    ["kubernetes", "logo"],
    ["vault", "logo"],
    ["delinea_secret_server", "logo"],
    ["akeyless", "monogram"],
    ["conjur", "monogram"],
  ])("gives %s its own mark: a %s", (integration, kind) => {
    const { container } = render(<SourceMark integration={integration} />);
    const shown =
      kind === "logo"
        ? container.querySelector("img")
        : container.querySelector(".source-monogram");
    expect(shown).not.toBeNull();
  });

  it("keeps Google Cloud's logo for gcp sources apart from the Google sign-in logo", () => {
    expect(sources(render(<SourceMark integration="gcp" />).container)).toEqual([googleCloud]);
    expect(sources(render(<SourceMark integration="google" />).container)).toEqual([google]);
  });

  it("shows Okta's black logo white in the dark theme, where black would not read", () => {
    const { container } = render(<SourceMark integration="okta" />);
    const img = container.querySelector("img");
    if (img === null) throw new Error("okta shows no logo");
    expect(visible(container, "light")).toEqual([okta]);
    expect(getComputedStyle(img).filter).not.toBe("invert(1)");
    expect(visible(container, "dark")).toEqual([okta]);
    expect(getComputedStyle(img).filter).toBe("invert(1)");
  });

  it("shows Ilune's monogram for an integration without a logo", () => {
    const { container } = render(<SourceMark integration="akeyless" />);
    expect(sources(container)).toEqual([]);
    expect(container).toHaveTextContent("Ak");
  });

  it.each(["something-new", "constructor"])(
    "draws a neutral source card for an integration it does not know (%s)",
    (integration) => {
      const { container } = render(<SourceMark integration={integration} />);
      expect(sources(container)).toEqual([]);
      expect(container.querySelector("svg.source-drawing rect")).not.toBeNull();
      expect(container).toHaveTextContent("");
    },
  );

  it("is decorative, since the integration's name is written beside it", () => {
    const { container } = render(<SourceMark integration="gitlab" />);
    expect(container.firstElementChild).toHaveAttribute("aria-hidden", "true");
    expect(container.querySelector("img")).toHaveAttribute("alt", "");
  });

  it("records the terms of every logo it ships, and ships every logo it records", () => {
    const shipped = Object.keys(import.meta.glob("/src/logos/*.svg")).map((path) =>
      path.replace("/src/logos/", ""),
    );
    const recorded = licences();
    expect(shipped.length).toBeGreaterThan(0);
    const unlicensed = shipped.filter(
      (file) =>
        !["MIT", "CC0-1.0", "public-domain", "trademark"].includes(recorded.get(file) ?? ""),
    );
    expect(unlicensed).toEqual([]);
    expect([...recorded.keys()].filter((file) => !shipped.includes(file))).toEqual([]);
  });
});
