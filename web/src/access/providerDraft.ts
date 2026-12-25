import type { ProviderSettings, SignInProvider } from "@/access/signin";

/** Okta is an OpenID Connect provider with its own help text. */
export type Kind = "entra" | "google" | "okta" | "github" | "oidc";

export const KINDS: readonly { kind: Kind; label: string }[] = [
  { kind: "entra", label: "Microsoft Entra ID" },
  { kind: "google", label: "Google Workspace" },
  { kind: "okta", label: "Okta" },
  { kind: "github", label: "GitHub" },
  { kind: "oidc", label: "Other OpenID Connect provider" },
];

/** For each kind of provider, the field that limits who can sign in. */
export const LIMIT_FIELD: Record<
  Kind,
  {
    label: string;
    /** The label as it reads inside a sentence. */
    noun: string;
    help: string;
    placeholder: string;
  }
> = {
  entra: {
    label: "Tenant ID",
    noun: "tenant ID",
    help:
      "The Directory (tenant) ID, or a domain such as contoso.onmicrosoft.com. Accounts from " +
      "other tenants and personal Microsoft accounts cannot sign in.",
    placeholder: "contoso.onmicrosoft.com",
  },
  google: {
    label: "Workspace domains",
    noun: "Workspace domains",
    help:
      "Only accounts in these Google Workspace domains can sign in. Separate several with " +
      "commas.",
    placeholder: "contoso.com",
  },
  okta: {
    label: "Issuer URL",
    noun: "issuer URL",
    help:
      "Your Okta domain, or your authorization server's issuer. Only people assigned to the app " +
      "in Okta can sign in. Ilune saves Okta as an OpenID Connect provider.",
    placeholder: "https://contoso.okta.com",
  },
  github: {
    label: "Organizations",
    noun: "organizations",
    help: "Only members of these GitHub organizations can sign in. Separate several with commas.",
    placeholder: "contoso",
  },
  oidc: {
    label: "Issuer URL",
    noun: "issuer URL",
    help:
      "The provider's https issuer URL. Whoever the provider lets sign in to the app can sign " +
      "in.",
    placeholder: "https://id.contoso.com/realms/staff",
  },
};

/** `secret` is only what the person typed now. Ilune never shows a saved secret. */
export interface Draft {
  kind: Kind;
  name: string;
  clientId: string;
  secret: string;
  /** The tenant, domains, organizations or issuer, as typed. */
  limit: string;
}

export function emptyDraft(kind: Kind): Draft {
  return { kind, name: "", clientId: "", secret: "", limit: "" };
}

/** The domains that Okta hosts its customers' issuers on. */
const OKTA_DOMAINS = ["okta.com", "oktapreview.com", "okta-emea.com"];

/** The issuer's host, or "" for an issuer that is not a URL. */
function hostOf(issuer: string): string {
  // Not URL.canParse: the browsers the build targets include some without it.
  try {
    return new URL(issuer).hostname;
  } catch {
    return "";
  }
}

function isOktaIssuer(issuer: string | undefined): boolean {
  if (issuer === undefined) return false;
  // Only the host counts, so an issuer such as https://okta.com.example.net is not Okta's.
  const host = hostOf(issuer);
  return OKTA_DOMAINS.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

/**
 * The SourceMark a saved provider shows. Okta is saved as a plain OpenID Connect provider, so
 * only its issuer's host tells it apart.
 */
export function markOf(provider: SignInProvider): string {
  return provider.type === "oidc" && isOktaIssuer(provider.issuer) ? "okta" : provider.type;
}

/**
 * Whether a kind limits sign-in by something other than an issuer. Such a kind also needs a
 * client secret. Okta and other OpenID Connect providers may be public clients.
 */
export function limitIsNotIssuer(kind: Kind): boolean {
  return kind === "entra" || kind === "google" || kind === "github";
}

function limitOf(provider: SignInProvider): string {
  switch (provider.type) {
    case "entra":
      return provider.tenant_id ?? "";
    case "google":
      return (provider.hosted_domains ?? []).join(", ");
    case "github":
      return (provider.orgs ?? []).join(", ");
    default:
      return provider.issuer ?? "";
  }
}

/** Fills the form from a saved provider. The secret field starts empty. */
export function draftOf(provider: SignInProvider): Draft {
  const type = provider.type;
  // Only these four can be edited. Local accounts and Dex's own providers are read-only.
  const kind: Kind = type === "entra" || type === "google" || type === "github" ? type : "oidc";
  return {
    kind,
    name: provider.name,
    clientId: provider.client_id ?? "",
    secret: "",
    limit: limitOf(provider),
  };
}

function list(text: string): string[] {
  return text
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item !== "");
}

/**
 * The settings to send to the API. They include only the limit field that the kind uses, and a
 * secret only if one was typed.
 */
export function settingsOf(draft: Draft): ProviderSettings {
  const base: ProviderSettings = {
    type: draft.kind === "okta" ? "oidc" : draft.kind,
    name: draft.name.trim(),
    client_id: draft.clientId.trim(),
    ...(draft.secret === "" ? {} : { client_secret: draft.secret }),
  };
  const limit = draft.limit.trim();
  switch (draft.kind) {
    case "entra":
      return { ...base, tenant_id: limit };
    case "google":
      return { ...base, hosted_domains: list(limit) };
    case "github":
      return { ...base, orgs: list(limit) };
    default:
      return { ...base, issuer: limit };
  }
}

/** A list field needs at least one item that is not blank. */
function hasLimit(draft: Draft): boolean {
  if (draft.kind === "google" || draft.kind === "github") return list(draft.limit).length > 0;
  return draft.limit.trim() !== "";
}

/**
 * Whether the edit changes the client ID, the issuer or the tenant. The secret is then needed
 * again.
 */
function moves(draft: Draft, saved: SignInProvider): boolean {
  if (draft.clientId.trim() !== (saved.client_id ?? "")) return true;
  // An Entra tenant names the issuer the secret is sent to, so it counts as one.
  if (draft.kind === "entra") return draft.limit.trim() !== (saved.tenant_id ?? "");
  return !limitIsNotIssuer(draft.kind) && draft.limit.trim() !== (saved.issuer ?? "");
}

/**
 * Says why the form cannot be saved yet. Returns undefined if it can. An edit that changes the
 * client ID, issuer or Entra tenant needs the secret again, if Dex may have one for the
 * provider. This stops the saved secret from being sent to another app or issuer.
 */
export function missing(draft: Draft, saved: SignInProvider | undefined): string | undefined {
  if (draft.name.trim() === "") return "Enter the button text first.";
  const limit = LIMIT_FIELD[draft.kind].noun;
  if (!hasLimit(draft)) return `Enter the ${limit} first.`;
  if (draft.clientId.trim() === "") return "Enter the client ID first.";
  return secretMissing(draft, saved);
}

function secretMissing(draft: Draft, saved: SignInProvider | undefined): string | undefined {
  if (draft.secret !== "") return undefined;
  if (saved === undefined) {
    return limitIsNotIssuer(draft.kind) ? "Enter the client secret first." : undefined;
  }
  // If Dex may have a secret, treat it as having one, so it is never sent to another issuer or app.
  return saved.has_secret !== false && moves(draft, saved)
    ? "A new tenant, issuer or client ID needs the client secret again."
    : undefined;
}
