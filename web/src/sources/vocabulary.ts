import type { components } from "@/api/schema";

/**
 * Names for areas whose ID alone would be unclear, keyed by integration and unit, because a
 * "secrets" unit in another integration is not Key Vault's. Other areas read as their ID.
 */
const AREA_LABELS: Record<string, string> = {
  "azure.vaults": "Key vaults",
  "azure.secrets": "Key Vault secrets",
  "azure.keys": "Key Vault keys",
  "azure.certificates": "Key Vault certificates",
  "azure.inherited_role_assignments": "Inherited role assignments",
  "entra.app_permissions": "App permissions",
  "entra.sign_in_activity": "Sign-in activity",
};

/** Areas named after a product keep their capitals inside a phrase. */
const PROPER_AREAS = new Set(["azure.secrets", "azure.keys", "azure.certificates"]);

export function areaLabel(integration: string, unit: string): string {
  const known = AREA_LABELS[`${integration}.${unit}`];
  if (known !== undefined) return known;
  const words = unit.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** Such as "Applications, service principals, Key Vault secrets". */
export function areaList(integration: string, units: string[]): string {
  return units
    .map((unit, index) => {
      const label = areaLabel(integration, unit);
      if (index === 0 || PROPER_AREAS.has(`${integration}.${unit}`)) return label;
      return label.charAt(0).toLowerCase() + label.slice(1);
    })
    .join(", ");
}

/** Keyed by the coverage reason code. */
export const REASONS: Record<string, { why: string; fix: string }> = {
  permission_missing: {
    why: "The scanner's identity lacks a permission for this area.",
    fix: "Grant the permission that the source's setup page lists, then scan again.",
  },
  not_available: {
    why: "This cloud or edition of the source does not offer it.",
    fix: "Nothing to fix in Ilune. The area stays unread.",
  },
  licence_required: {
    why: "The source's licence does not include this data.",
    fix: "Nothing to fix in Ilune. The area stays unread until the licence changes.",
  },
  throttled: {
    why: "The source kept limiting requests after Ilune's retries ran out.",
    fix: "The next scan tries again.",
  },
  provider_error: {
    why: "The source answered with an error.",
    fix: "The next scan tries again. If it keeps failing, check the scanner's output.",
  },
  unreachable: {
    why: "The scanner could not reach the source.",
    fix:
      "Check that the source is running and that the scanner can reach its address, " +
      "then scan again.",
  },
  sign_in_failed: {
    why: "The scanner could not sign in to the source.",
    fix:
      "Run ilune check on the scanner to see why. Then fix the credential in its ilune.yaml or " +
      "environment, or its network access to the identity provider, and scan again.",
  },
  not_listed: {
    why:
      "The latest scan could not finish the list that names it, so it did not read it or " +
      "check that it still exists.",
    fix: "The scan's warnings say what could not be listed. Fix that, then scan again.",
  },
  limit_exceeded: {
    why: "One item held more than Ilune records, so part of it was left out.",
    fix: "The scan's warnings name the item.",
  },
  no_assertion: {
    why: "The integration finished without saying whether it read this area.",
    fix: "The next scan tries again.",
  },
  connector_error: {
    why: "The scan stopped with an error before this area.",
    fix: "The next scan tries again. If it keeps failing, check the scanner's output.",
  },
  cancelled: {
    why: "The scan was cancelled before this area.",
    fix: "The next scan reads it.",
  },
  run_not_reconcilable: {
    why: "The scan that read it did not finish, so Ilune did not apply what it read.",
    fix: "The next scan that finishes reads it.",
  },
};

type Cause = NonNullable<components["schemas"]["UnitCoverage"]["cause"]>;

/** Keyed by the cause of an unreachable area. */
const CAUSES: Record<Cause, string> = {
  connection_refused: "The connection was refused.",
  dns: "The source's hostname did not resolve.",
  tls_untrusted: "The scanner did not trust the source's TLS certificate.",
  timeout: "The connection timed out.",
};

/** An unknown reason reads as its code, with no fix. An unknown cause is left out. */
export function reasonParts(reason: string, cause?: Cause): { why: string; fix?: string } {
  const known = REASONS[reason];
  if (known === undefined) return { why: reason };
  const because = cause === undefined ? undefined : CAUSES[cause];
  return { why: because === undefined ? known.why : `${known.why} ${because}`, fix: known.fix };
}

/** Why, then what to do, as one line. */
export function reasonText(reason: string, cause?: Cause): string {
  const { why, fix } = reasonParts(reason, cause);
  return fix === undefined ? why : `${why} ${fix}`;
}

/** `run` is the tone of a run in progress. */
export const RUN_STATES: Record<string, { text: string; tone: "ok" | "warn" | "bad" | "run" }> = {
  complete: { text: "Complete", tone: "ok" },
  complete_with_warnings: { text: "Complete with warnings", tone: "warn" },
  partial: { text: "Partial", tone: "warn" },
  failed: { text: "Failed", tone: "bad" },
  cancelled: { text: "Cancelled", tone: "warn" },
  running: { text: "In progress", tone: "run" },
};

export function scheduleLabel(hours: number): string {
  if (hours % 24 === 0 && hours >= 48) return `Every ${hours / 24} days`;
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
}

/** The environment names the API uses. */
export const ENVIRONMENTS = [
  "production",
  "pre-production",
  "staging",
  "testing",
  "development",
] as const satisfies readonly components["schemas"]["Environment"][];

export function settingLabel(name: string): string {
  const words = name
    .split("_")
    .map((word) => (["id", "url", "api"].includes(word) ? word.toUpperCase() : word));
  const text = words.join(" ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** What /integrations does not say about a permission, in the words of the integration pages. */
export const PERMISSION_NOTES: Record<string, string> = {
  "AuditLog.Read.All": "The tenant also needs Microsoft Entra ID P1 or P2.",
  "User.Read.All":
    "Also covers User.ReadBasic.All, and adds whether each human owner's account is enabled " +
    "or disabled.",
  "User.ReadBasic.All":
    "Adds the names and email addresses of human owners, who otherwise show as object IDs. " +
    "Not needed if you grant User.Read.All.",
};

/** Where to find a setting's value, keyed by integration and setting. */
export const SETTING_HINTS: Record<string, { help: string }> = {
  "entra.tenant_id": {
    help: "Microsoft Entra admin center, Overview, Tenant ID.",
  },
  "azure.tenant_id": {
    help:
      "The tenant whose subscriptions Ilune reads: Microsoft Entra admin center, Overview, " +
      "Tenant ID.",
  },
};

/** The sources that can be set up here so far, in the order the page lists them. */
export const AVAILABLE_SOURCES: ReadonlySet<string> = new Set(["entra", "azure"]);

/** Official names that are longer than the ones the API gives. */
const OFFICIAL_NAMES: Partial<Record<string, string>> = {
  aws: "Amazon Web Services",
  azure: "Microsoft Azure",
};

export function officialName(integration: { id: string; display_name: string }): string {
  return OFFICIAL_NAMES[integration.id] ?? integration.display_name;
}
