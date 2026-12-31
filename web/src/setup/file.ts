/** The scanner's ilune.yaml, and where it finds what the file names. */

export type Place = "docker" | "server" | "ci";

/** The variable that a pipeline puts its federated token in, as the docs name it. */
export const TOKEN_VARIABLE = "ILUNE_ENTRA_TOKEN";

/** The control plane's address on Compose's own network. */
const BESIDE_ILUNE = "http://ilune-server:8080";

/**
 * The certificate's file name: the source's name, without what a path may not have. It starts with
 * no dash, which a command would read as an option.
 */
export function certificateName(source: string): string {
  const name = source.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+/, "");
  return `${name === "" ? "certificate" : name}.pem`;
}

/** Where the scanner reads the certificate. */
export function certificatePath(place: Place, file: string): string {
  if (place === "docker") return `/etc/ilune/secrets/${file}`;
  return place === "ci" ? `/tmp/${file}` : file;
}

/** Whether only this computer can reach the address. */
export function isLoopback(address: string): boolean {
  const { hostname } = new URL(address);
  return /^(localhost\.?|\[::1?\]|0\.0\.0\.0|127\..*)$/.test(hostname);
}

/** A browser also takes quotes and ${...} in a host name, which would change the file. */
const HOST = /^[a-z0-9._\-[\]:]+$/;

function serverLines(place: Place, address: string): string[] {
  const url = place === "docker" ? BESIDE_ILUNE : address;
  const lines = [`  url: "${url}"`];
  // Never for another place: the scanner then refuses http, so its token is not sent unencrypted.
  if (place === "docker") lines.push("  plain_http: true   # never leaves this computer");
  return lines;
}

/** A source's entry as it stands under `sources:`. */
export const indented = (entry: string) =>
  entry
    .trimEnd()
    .split("\n")
    .map((line) => `  ${line}`)
    .join("\n");

/**
 * The whole file for one source. The token is always a variable: it is never written into the
 * file. `entry` is the source's entry as the control plane writes it.
 */
export function scannerFile(place: Place, address: string, entry: string): string {
  return [
    "server:",
    ...serverLines(place, address),
    '  token: "${ILUNE_TOKEN}"',
    "sources:",
    indented(entry),
    "",
  ].join("\n");
}

/**
 * The address as the file can hold it, or undefined while it is not one. A user name, query or
 * fragment is refused, so that nothing but an address goes into the file.
 */
export function parseAddress(value: string): string | undefined {
  if (!URL.canParse(value)) return undefined;
  const url = new URL(value);
  const extra = url.username + url.password + url.search + url.hash;
  const usable = ["http:", "https:"].includes(url.protocol) && HOST.test(url.hostname);
  if (!usable || extra !== "") return undefined;
  return `${url.origin}${url.pathname}`.replace(/\/+$/, "");
}

/** The pipeline secret that holds a certificate. Each source gets its own. */
export function certificateSecret(source: { id: string; name: string }): string {
  const name = source.name.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
  return `ILUNE_${name}_${source.id.slice(0, 6).toUpperCase()}_PEM`;
}

const RELEASE = /^v?(\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?)$/;

/** The tag to install. A build that is not a release leaves a placeholder. */
export function releaseTag(version: string | undefined): string {
  const release = version === undefined ? null : RELEASE.exec(version);
  return release === null ? "v<version>" : `v${release[1]}`;
}

/** The source's key in the file: the first line of its entry, without the colon. */
export const entryKey = (entry: string) => entry.split(":", 1)[0] ?? "";
