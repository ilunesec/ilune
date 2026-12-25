/** What the app needs to reach its API and sign people in, from /config.json. */
export interface AppConfig {
  /** The control plane's address. Empty if the control plane serves this app itself. */
  apiBase: string;
  oidc: { issuer: string; clientId: string };
}

export class ConfigError extends Error {
  override name = "ConfigError";
}

function text(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new ConfigError(`/config.json has no ${field}.`);
  }
  return value;
}

/** Checks the shape of /config.json and names the first missing field. */
export function parseConfig(raw: unknown): AppConfig {
  if (typeof raw !== "object" || raw === null) {
    throw new ConfigError("/config.json is not a JSON object.");
  }
  const settings = raw as Record<string, unknown>;
  const oidc = (settings["oidc"] ?? {}) as Record<string, unknown>;
  const config: AppConfig = {
    apiBase: text(settings["apiBase"], "apiBase").replace(/\/+$/, ""),
    oidc: {
      issuer: text(oidc["issuer"], "oidc.issuer"),
      clientId: text(oidc["clientId"], "oidc.clientId"),
    },
  };
  if (config.oidc.issuer === "" || config.oidc.clientId === "") {
    throw new ConfigError(
      "/config.json names no sign-in provider (oidc.issuer and oidc.clientId).",
    );
  }
  return config;
}

/** Fetches the settings the control plane generates for this deployment. */
export async function loadConfig(fetcher: typeof fetch = fetch): Promise<AppConfig> {
  let response: Response;
  try {
    response = await fetcher("/config.json", { cache: "no-store" });
  } catch (error) {
    throw new ConfigError(`The control plane did not answer: ${String(error)}`);
  }
  if (!response.ok) {
    throw new ConfigError(`/config.json answered ${response.status} ${response.statusText}.`);
  }
  let raw: unknown;
  try {
    raw = await response.json();
  } catch {
    throw new ConfigError("/config.json is not valid JSON.");
  }
  return parseConfig(raw);
}
