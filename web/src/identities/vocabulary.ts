import type { components } from "@/api/schema";

export type Severity = "high" | "medium" | "low";
export type CheckId = components["schemas"]["CheckId"];
export type OwnerState = components["schemas"]["IdentityOwnerState"];
export type UseState = components["schemas"]["IdentityUse"];
export type RecordType = components["schemas"]["IdentityRecordType"];

/** Each named check: its fixed severity and what the UI calls it. */
export const CHECKS: Record<CheckId, { severity: Severity; text: string }> = {
  credential_expired: { severity: "high", text: "Credential expired" },
  privileged_stale: { severity: "high", text: "Privileged and stale: not used in 90 days" },
  owner_gone: { severity: "high", text: "Orphaned: owner removed" },
  owner_disabled: { severity: "high", text: "Owner's account is disabled" },
  external_privileged: { severity: "high", text: "Privileged third-party app" },
  key_too_small: { severity: "high", text: "Key too small" },
  weak_signature_algorithm: {
    severity: "high",
    text: "Certificate signed with SHA-1, MD5 or MD2",
  },
  credential_expiring: { severity: "medium", text: "Credential expires within 30 days" },
  secret_no_expiry: { severity: "medium", text: "Long-lived secret: never expires" },
  stale: { severity: "medium", text: "Stale: not used in 90 days" },
  no_owner: { severity: "medium", text: "Orphaned: no owner" },
  key_not_rotated: { severity: "medium", text: "Key not rotated in 90 days" },
  sas_no_expiry_policy: { severity: "medium", text: "No expiry policy for shared access links" },
  certificate_not_auto_renewed: { severity: "low", text: "Certificate not set to renew" },
  key_exportable: { severity: "low", text: "Private key can be exported" },
};

/** The checks in legend order: high first, then by name as the API lists them. */
export const CHECK_ORDER = Object.keys(CHECKS) as CheckId[];

/** For an identity with no finding that had checks which did not run. */
export const NOT_ALL_RUN = "Nothing flagged, some checks not run";

/** Plain names for the kinds the integrations record. An unknown kind shows as recorded. */
const KIND_LABELS: Record<string, string> = {
  "entra.application": "App registration",
  "entra.service_principal": "Service principal",
  "entra.managed_identity": "Managed identity",
  "entra.agent_blueprint": "Agent blueprint",
  "entra.agent_blueprint_principal": "Agent blueprint principal",
  "entra.agent_identity": "Agent identity",
  "entra.agent_user": "Agent user",
  "azure.storage_account": "Storage account",
  "azure.key_vault_secret": "Key Vault secret",
  "azure.key_vault_key": "Key Vault key",
  "azure.key_vault_certificate": "Key Vault certificate",
};

/** The kinds that have a plain name. */
export const NAMED_KINDS = Object.keys(KIND_LABELS);

export function kindLabel(kind: string): string {
  // A kind can come from the address, so a name such as "constructor" must not reach the
  // object's prototype.
  return Object.hasOwn(KIND_LABELS, kind) ? (KIND_LABELS[kind] ?? kind) : kind;
}

/** Kinds named after a product keep their capitals inside a sentence. */
const PROPER_KINDS = new Set([
  "azure.key_vault_secret",
  "azure.key_vault_key",
  "azure.key_vault_certificate",
]);

/** A kind's name inside a sentence: "app registration", "Key Vault secret". */
export function kindInSentence(kind: string): string {
  const label = kindLabel(kind);
  if (label === kind || PROPER_KINDS.has(kind)) return label;
  return label.charAt(0).toLowerCase() + label.slice(1);
}

/** Plain names for integrations. An unknown one shows its ID. */
const INTEGRATION_LABELS: Record<string, string> = {
  entra: "Microsoft Entra ID",
  azure: "Microsoft Azure",
};

export function integrationLabel(integration: string): string {
  return INTEGRATION_LABELS[integration] ?? integration;
}

/**
 * Most kinds start with their integration's ID. Delinea's start with "delinea", but its
 * integration ID is delinea_secret_server.
 */
const KIND_INTEGRATIONS = new Map([["delinea", "delinea_secret_server"]]);

/** The integration a record kind belongs to: "entra.service_principal" belongs to "entra". */
export function integrationOfKind(kind: string): string {
  const prefix = kind.split(".")[0] ?? "";
  return KIND_INTEGRATIONS.get(prefix) ?? prefix;
}

export const OWNER_STATES: readonly [OwnerState, string][] = [
  ["has", "Has an owner"],
  ["none", "Orphaned: no owner"],
  ["gone", "Orphaned: owner removed"],
  ["disabled", "Owner disabled"],
  ["not_recorded", "Owner not recorded by the source"],
];

/** What shows for an unknown last use where there is no room for the reason. */
export const LAST_USE_UNKNOWN = "Last use unknown";

export const USE_STATES: readonly [UseState, string][] = [
  ["recent", "Used in the last 90 days"],
  ["stale", "Stale: not used in 90 days"],
  ["not_measured", LAST_USE_UNKNOWN],
];

export const RECORD_TYPES: readonly [RecordType, string][] = [
  ["identity", "Identities"],
  ["secret_entry", "Secrets and keys in a store"],
];

/** Why each check fires and what to do about it, in plain words. */
export const EXPLAIN: Record<CheckId, { why: string; fix: string }> = {
  credential_expired: {
    why: "A secret, key or certificate is past its expiry date. Anything that still relies on it may stop working.",
    fix: "Remove the expired credential, or replace it if the app still needs one.",
  },
  credential_expiring: {
    why: "A secret, key or certificate expires within 30 days. After that, whatever relies on it may stop working.",
    fix: "Add a new credential, move the app to it, then remove the old one.",
  },
  secret_no_expiry: {
    why: "A secret has no end date, so it stays valid until someone deletes it, and a copy that leaked long ago still works.",
    fix: "Replace it with a secret that expires, or with a federated credential that needs no stored secret.",
  },
  stale: {
    why: "It has not signed in for 90 days or more.",
    fix: "Check with its owner. If nothing needs it, disable it, then delete it.",
  },
  privileged_stale: {
    why: "It holds privileged access but has not signed in for 90 days or more.",
    fix: "Remove the privileged permissions, or the identity if nothing needs it.",
  },
  no_owner: {
    why: "Nobody is recorded as responsible for it.",
    fix: "Add an owner in the source, or assign one in Ilune (Operators can).",
  },
  owner_gone: {
    why: "The source used to list an owner for it and no longer does, and no other owner is left.",
    fix: "Find who now looks after it and add them as owner.",
  },
  owner_disabled: {
    why: "Its owner's account is disabled or deleted, and no enabled owner remains.",
    fix: "Hand it to someone still in the organization.",
  },
  key_not_rotated: {
    why: "A storage account key has not been regenerated for over 90 days. Everyone who ever copied it can still use it.",
    fix: "Move apps to the other key, regenerate this one, then move them back, or turn off shared key access and use Entra ID roles.",
  },
  sas_no_expiry_policy: {
    why: "The storage account allows shared keys and sets no limit on how long a SAS token may be valid. Azure keeps no list of the tokens made.",
    fix: "Set a SAS expiration policy on the account, or turn off shared key access so tokens can only come from Entra ID.",
  },
  external_privileged: {
    why: "An app from another organization holds privileged access in your tenant.",
    fix: "Check it needs that access, and remove the permissions it does not.",
  },
  key_too_small: {
    why: "The key is an RSA key under 2048 bits, or uses an elliptic curve under 256 bits. Keys that small can be broken with enough computing power.",
    fix: "Create a new key of at least 2048 bits (RSA) or on P-256 or larger (EC), move what uses this one to it, then disable this one.",
  },
  weak_signature_algorithm: {
    why: "The certificate is signed with SHA-1, MD5 or MD2. Signatures made with them can be forged, and most clients no longer trust them.",
    fix: "Issue a new certificate signed with SHA-256 or stronger, deploy it, then remove this one.",
  },
  certificate_not_auto_renewed: {
    why: "The store could renew this certificate itself, but it is not set to. It will expire unless someone renews it by hand.",
    fix: "Turn on automatic renewal in the certificate's policy, or make sure someone owns renewing it.",
  },
  key_exportable: {
    why: "The private key can be exported from the store, so a copy can exist outside it, beyond the store's access control and logs. For a certificate, anyone who can read its secret can download it with the key.",
    fix: "For a key: if nothing needs to export it, create a non-exportable key and move to it; otherwise keep its release policy as narrow as it can be. For a certificate: set its policy to non-exportable and renew it, unless App Service or Front Door imports it, which needs it exportable; then keep who can read its secret narrow.",
  },
};

/** What each kind of record is, for the identity page's General section. */
export const KIND_INFO: Record<string, string> = {
  "entra.service_principal":
    "The identity an application uses to sign in to your tenant and use the permissions granted to it.",
  "entra.application":
    "The definition of an application in Microsoft Entra ID. Its secrets and certificates let the application sign in.",
  "entra.managed_identity":
    "An identity Azure creates for a resource and manages itself. No secret is stored anywhere.",
  "entra.agent_identity": "An identity for an AI agent, managed in Microsoft Entra ID.",
  "azure.storage_account":
    "Azure Storage for blobs, files, queues and tables. Ilune records the ways into it that it can see: the shared keys, the roles that reach it, and its policy for SAS tokens.",
  "azure.key_vault_secret":
    "A value stored in Key Vault, such as a password or connection string. Ilune records its name, dates and state, never the value.",
  "azure.key_vault_key":
    "A cryptographic key kept in Key Vault. Services ask Key Vault to use it; the private part never leaves the vault unless the key is exportable.",
  "azure.key_vault_certificate":
    "An X.509 certificate with its private key, kept in Key Vault. Key Vault also keeps a key and a secret of the same name for it.",
};

/**
 * Decides how a record's page is laid out. Identities act: they sign in and reach things.
 * Resources and stored entries are acted on, because keys and people get into them.
 */
export type Layout = "identity" | "entry" | "resource";

export function layoutOf(kind: string, recordType: RecordType): Layout {
  if (recordType === "secret_entry") return "entry";
  if (kind === "azure.storage_account") return "resource";
  return "identity";
}
