import type { ReactNode } from "react";

import {
  type Ref,
  counted,
  daysUntil,
  formatDate,
  inDays,
  nameOf,
  plural,
} from "@/identities/format";
import type { IdentitySummary } from "@/identities/queries";
import {
  CHECKS,
  LAST_USE_UNKNOWN,
  NOT_ALL_RUN,
  integrationOfKind,
  kindLabel,
  integrationLabel,
} from "@/identities/vocabulary";
import { type CheckNotRun, accountUnreadReason, isAccountUnread } from "@/identity/checksNotRun";
import type { Graph, GraphGroup, GraphNode, Tone } from "@/identity/lineage/model";
import {
  UNVERIFIED_CREDENTIALS,
  grantName,
  privilegeOf,
  relationshipOf,
} from "@/identity/AccessTabs";
import type { ApiRecord, EntryAccess, Finding, HeldCredential, Owner } from "@/identity/queries";
import { GrantIcon, KeyIcon, PersonIcon, StoreIcon, TrustIcon } from "@/shell/icons";
import { SourceMark } from "@/shell/SourceMark";

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="dinfo">
      {rows.map(([label, value]) => (
        <div key={label} className="dinfo-row">
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function findingsFact(checks: IdentitySummary["issues"]["checks"], notRun?: CheckNotRun[]) {
  if (checks.length > 0) return checks.map((c) => CHECKS[c].text).join("; ");
  if (notRun === undefined) return "…";
  return notRun.length === 0 ? "None" : NOT_ALL_RUN;
}

function selfNode({ summary, source, notRun }: GraphData): GraphNode {
  const { severity, count, checks } = summary.issues;
  const integration = integrationOfKind(summary.kind);
  const tone: Tone = severity === "high" ? "bad" : severity === "none" ? undefined : "warn";
  return {
    id: "self",
    kind: kindLabel(summary.kind),
    value: summary.display_name || summary.key,
    sub: integrationLabel(integration),
    tone,
    flag: count === 0 ? undefined : plural(count, "finding"),
    icon: <SourceMark integration={integration} size={22} />,
    details: (
      <Facts
        rows={[
          ["Type", kindLabel(summary.kind)],
          ["Source", `${integrationLabel(integration)} · ${source}`],
          ["Findings", findingsFact(checks, notRun)],
        ]}
      />
    ),
  };
}

const ownerColumn = (nodes: GraphNode[]): GraphGroup => ({
  id: "owners",
  title: "Owned by",
  direction: "in",
  nodes,
});

function ownerFlag(owner: Owner, gone: boolean, unread: boolean): string | undefined {
  if (gone) return `Account ${owner.account_state}`;
  return unread ? "Account state unknown" : undefined;
}

function accountFact(owner: Owner, unread: boolean): string {
  if (unread) return `Unknown. ${accountUnreadReason("the account", "To see this")}`;
  return owner.account_state ?? "Not recorded";
}

/** The owners, or one dashed box that says why there is none. */
function ownerGroup(summary: IdentitySummary, owners: Owner[] | undefined): GraphGroup {
  if (owners !== undefined && owners.length > 0) {
    return ownerColumn(
      owners.map((owner, n) => {
        const gone = owner.account_state === "disabled" || owner.account_state === "deleted";
        const unread = isAccountUnread(owner);
        return {
          id: `o${n}`,
          kind: "Owner",
          value: owner.display_name || owner.key,
          sub: owner.method === "manual" ? "Assigned in Ilune" : "Listed by the source",
          tone: gone ? ("bad" as const) : undefined,
          flag: ownerFlag(owner, gone, unread),
          icon: <PersonIcon width="16" height="16" />,
          details: (
            <Facts
              rows={[
                ["Contact", owner.contact || "Not recorded"],
                ["Account", accountFact(owner, unread)],
              ]}
            />
          ),
        };
      }),
    );
  }
  const state = summary.owner_state;
  const missing: Record<string, [string, Tone, string]> = {
    gone: ["No longer listed", "bad", "The source used to name an owner and no longer does."],
    none: ["No owner", "warn", "Nobody is recorded as responsible for it."],
  };
  const [value, tone, why] = missing[state] ?? [
    "Not recorded",
    undefined,
    "The source does not record owners for this.",
  ];
  return ownerColumn([
    {
      id: "o0",
      kind: "Owner",
      value,
      tone,
      dashed: true,
      flag: tone === undefined ? undefined : value,
      icon: <PersonIcon width="16" height="16" />,
      details: <p>{why}</p>,
    },
  ]);
}

function credentialTone(kind: string, expiry: string): { tone: Tone; flag?: string } {
  if (expiry === "none")
    return kind === "secret" ? { tone: "warn", flag: "Never expires" } : { tone: undefined };
  if (expiry === "unknown") return { tone: undefined };
  const left = daysUntil(expiry);
  if (left < 0) return { tone: "bad", flag: "Expired" };
  if (left <= 30) return { tone: "warn", flag: `Expires ${inDays(left)}` };
  return { tone: undefined };
}

const CREDENTIAL_WORDS: Record<string, string> = {
  secret: "Client secret",
  certificate: "Certificate",
  key: "Key",
  token: "Token",
};

function expiryWords(expiry: string): string {
  if (expiry === "none") return "No expiry date";
  if (expiry === "unknown") return "Expiry unknown";
  return `Expires ${formatDate(expiry)}`;
}

function usedWords(usage: HeldCredential["usage"]): string {
  if (!usage.known) return LAST_USE_UNKNOWN;
  return usage.last_used_at === undefined ? "No use in window" : formatDate(usage.last_used_at);
}

function credentialNode(held: HeldCredential, n: number): GraphNode {
  const content = held.record.content as {
    kind?: string;
    expiry?: string;
    identifiers?: Record<string, string>;
  };
  const kind = content.kind ?? held.record.kind;
  const label = CREDENTIAL_WORDS[kind] ?? kind;
  const ends = expiryWords(content.expiry ?? "unknown");
  const name = content.identifiers?.["key_name"];
  return {
    id: `c${n}`,
    kind: label,
    value: name ?? ends,
    sub: name === undefined ? undefined : ends,
    ...credentialTone(kind, content.expiry ?? "unknown"),
    icon: <KeyIcon />,
    details: (
      <Facts
        rows={[
          ["Kind", label],
          ["Expires", ends],
          ["Last used", usedWords(held.usage)],
        ]}
      />
    ),
  };
}

function trustNode(record: ApiRecord, n: number): GraphNode {
  const to = (record.content as { to?: Ref }).to ?? { key: record.key };
  return {
    id: `t${n}`,
    kind: "Federated credential",
    value: nameOf(to),
    sub: "No stored secret",
    icon: <TrustIcon />,
    details: (
      <p>
        The source accepts a token from {nameOf(to)} instead of a secret, so there is nothing stored
        that could leak.
      </p>
    ),
  };
}

function grantNode(record: ApiRecord, n: number): GraphNode {
  const content = record.content as {
    to?: Ref;
    attributes?: { grant?: Ref; privileged?: boolean };
  };
  const privileged = content.attributes?.privileged === true;
  const what = grantName(relationshipOf(record));
  const on = content.to === undefined ? record.key : nameOf(content.to);
  return {
    id: `g${n}`,
    kind: "Permission or role",
    value: what,
    sub: `on ${on}`,
    tone: privileged ? "bad" : undefined,
    flag: privileged ? "Privileged" : undefined,
    icon: <GrantIcon />,
    details: (
      <Facts
        rows={[
          ["Access", what],
          ["On", on],
          ["Privilege", privilegeOf(relationshipOf(record).attributes)],
        ]}
      />
    ),
  };
}

export interface GraphData {
  summary: IdentitySummary;
  /** The record's own content, for settings such as whether shared keys work. */
  content: Record<string, unknown>;
  source: string;
  owners: Owner[] | undefined;
  credentials: HeldCredential[];
  trusts: ApiRecord[];
  grantsOut: ApiRecord[];
  grantsIn: ApiRecord[];
  /** An entry's effective access. Undefined if Ilune did not compute it. */
  effectiveAccess: EntryAccess[] | undefined;
  findings: Finding[];
  /** False if the access may be larger than what Ilune holds. */
  accessComplete: boolean;
  /** The checks that did not run. Undefined while that loads. */
  notRun: CheckNotRun[] | undefined;
}

const usedFact = (summary: IdentitySummary) =>
  !summary.usage.known
    ? LAST_USE_UNKNOWN
    : summary.usage.last_used_at === undefined
      ? "No use in window"
      : formatDate(summary.usage.last_used_at);

/** An identity with no recorded grant has none only if every grant area was read. */
function noGrantNode(complete: boolean): GraphNode {
  return {
    id: "g0",
    kind: "Access",
    value: complete ? "None recorded" : "Unknown",
    dashed: true,
    icon: <GrantIcon />,
    details: <p>{complete ? "No grant from it is recorded." : MAY_BE_MORE}</p>,
  };
}

/** Why it has no credential to show. An unverified record may hold one that was not read. */
function noCredentialNode({ kind, unverified }: IdentitySummary): GraphNode {
  const managed = kind === "entra.managed_identity";
  let [value, why] = ["None recorded", "No credential is recorded for it."];
  if (unverified) [value, why] = ["Unknown", UNVERIFIED_CREDENTIALS];
  if (managed) {
    [value, why] = ["No stored secret", "Azure signs it in; there is no secret to leak or rotate."];
  }
  return {
    id: "c0",
    kind: managed ? "Managed by Azure" : "Credentials",
    value,
    dashed: true,
    icon: <KeyIcon />,
    details: <p>{why}</p>,
  };
}

/** Owners and the ways it signs in are on the left. What it can reach is on the right. */
export function identityGraph(data: GraphData): Graph {
  const credentials = data.credentials.filter((held) => held.record.presence === "present");
  const signsIn: GraphGroup = {
    id: "credentials",
    title: "Signs in with",
    direction: "in",
    nodes: [...credentials.map(credentialNode), ...data.trusts.map(trustNode)],
  };
  if (signsIn.nodes.length === 0) signsIn.nodes = [noCredentialNode(data.summary)];
  const reach: GraphGroup = {
    id: "grants",
    title: "Can access",
    direction: "out",
    nodes: withMore(
      data.grantsOut.map((grant, n) => grantNode(grant, n)),
      data.accessComplete,
    ),
  };
  if (reach.nodes.length === 0) reach.nodes = [noGrantNode(data.accessComplete)];
  return {
    self: selfNode(data),
    facts: [
      { label: "Last used", value: usedFact(data.summary) },
      {
        label: "First detected",
        value:
          data.summary.first_seen_at === undefined
            ? "Not recorded"
            : formatDate(data.summary.first_seen_at),
      },
    ],
    columns: [[ownerGroup(data.summary, data.owners), signsIn], "self", [reach]],
    links: [],
  };
}

function granteeNode(access: EntryAccess, n: number, entryKind: string): GraphNode {
  const through = grantName(relationshipOf(access.grant), entryKind);
  const name =
    access.grantee.display_name ??
    `Entra object ${(access.grantee.key.split("/").at(-1) ?? "").slice(0, 8)}…`;
  return {
    id: `r${n}`,
    kind:
      access.grantee.kind === undefined
        ? "Not an identity Ilune holds"
        : kindLabel(access.grantee.kind),
    value: name,
    sub: access.earlier_read === true ? `${through}, from an earlier read` : through,
    dashed: access.grantee.object_id === undefined,
    icon: <PersonIcon width="16" height="16" />,
    details: (
      <Facts
        rows={[
          ["Through", through],
          ["Key", access.grantee.key],
        ]}
      />
    ),
  };
}

function expiryFact(summary: IdentitySummary): string {
  const expiry = summary.entry?.expiry ?? "unknown";
  if (expiry === "none") return "Never";
  return expiry === "unknown" ? "Unknown" : formatDate(expiry);
}

function storeNode(store: Ref | undefined): GraphNode {
  return {
    id: "store",
    kind: "Store",
    value: store === undefined ? "Not recorded" : nameOf(store),
    icon: <StoreIcon />,
    details: <Facts rows={[["Key", store?.key ?? "Not recorded"]]} />,
  };
}

/** Owners and the store are on the left. Who has access is on the right, pointing in. */
export function entryGraph(data: GraphData): Graph {
  const storeGroup: GraphGroup = {
    id: "store",
    title: "Stored in",
    direction: "in",
    nodes: [storeNode(data.summary.entry?.store)],
  };
  const effectiveAccess: GraphGroup = {
    id: "effectiveAccess",
    title: "Has access",
    direction: "in",
    nodes: accessNodes(data),
  };
  return {
    self: selfNode(data),
    facts: [{ label: "Expires", value: expiryFact(data.summary) }],
    columns: [[ownerGroup(data.summary, data.owners), storeGroup], "self", [effectiveAccess]],
    links: [],
  };
}

/**
 * Shows who has access, that nobody does, or that Ilune did not compute it. Unknown is never
 * shown as none.
 */
function accessNodes({ effectiveAccess: access, summary, accessComplete }: GraphData) {
  if (access === undefined) return [ACCESS_UNKNOWN];
  if (access.length === 0) return [accessComplete ? NO_ACCESS : NOT_ALL_READ];
  const grantees = access.map((entry, n) => granteeNode(entry, n, summary.kind));
  return withMore(grantees, accessComplete);
}

const MAY_BE_MORE = "Some areas that hold grants were not read, so there may be access.";

const NOT_ALL_READ: GraphNode = {
  id: "r0",
  kind: "Has access",
  value: "Unknown",
  dashed: true,
  icon: <PersonIcon width="16" height="16" />,
  details: <p>{MAY_BE_MORE}</p>,
};

const MORE_ACCESS: GraphNode = {
  id: "more",
  kind: "More access",
  value: "Unknown",
  dashed: true,
  icon: <GrantIcon />,
  details: <p>{MAY_BE_MORE}</p>,
};

/** Marks a list that may be short, first, so that a long column does not hide the mark. */
const withMore = (nodes: GraphNode[], complete: boolean) =>
  complete || nodes.length === 0 ? nodes : [MORE_ACCESS, ...nodes];

const ACCESS_UNKNOWN: GraphNode = {
  id: "r0",
  kind: "Has access",
  value: "Not computed",
  dashed: true,
  icon: <PersonIcon width="16" height="16" />,
  details: (
    <p>
      Ilune could not compute effective access for this entry because its record does not say which
      grants reach it. The Access tab shows any grants Ilune holds on the entry itself.
    </p>
  ),
};

const NO_ACCESS: GraphNode = {
  id: "r0",
  kind: "Has access",
  value: "None found",
  dashed: true,
  icon: <PersonIcon width="16" height="16" />,
  details: <p>Ilune found no permission that gives anyone access to it.</p>,
};

function keyNode(held: HeldCredential, n: number, findings: Finding[]): GraphNode {
  const content = held.record.content as {
    identifiers?: Record<string, string>;
    created_at?: string;
  };
  const stale = findings.some(
    (f) => f.object_key === held.record.key && f.check === "key_not_rotated",
  );
  return {
    id: `k${n}`,
    kind: "Shared key",
    value: content.identifiers?.["key_name"] ?? held.record.key,
    sub: content.created_at === undefined ? undefined : `Created ${formatDate(content.created_at)}`,
    tone: stale ? "warn" : undefined,
    flag: stale ? "Not rotated" : undefined,
    icon: <KeyIcon />,
    details: (
      <p>
        Either shared key gives full access to everything in the account, and can sign SAS tokens.
      </p>
    ),
  };
}

const keyCount = (count: number, summary: IdentitySummary) =>
  counted(count, !summary.unverified, plural(count, "key"));

/** Keys, SAS tokens and roles all point into a resource. Nothing points out. */
export function resourceGraph(data: GraphData): Graph {
  const keys = data.credentials.filter((held) => held.record.presence === "present");
  const noSasLimit = data.summary.issues.checks.includes("sas_no_expiry_policy");
  const content = data.content as { attributes?: { allow_shared_key_access?: boolean } };
  const sharedKeys = content.attributes?.allow_shared_key_access !== false;
  const sas: GraphNode = {
    id: "sas",
    kind: "SAS tokens",
    value: "Not recorded",
    sub: noSasLimit ? "No lifetime limit" : "Azure keeps no list",
    dashed: true,
    tone: noSasLimit ? "warn" : undefined,
    icon: <KeyIcon />,
    details: (
      <p>
        {sharedKeys
          ? "Anyone holding a key can sign a SAS token. Azure keeps no list of the tokens made, so Ilune cannot show them."
          : "Shared key access is off, so SAS tokens can only come from Entra ID through a user delegation key. Azure keeps no list of them."}
      </p>
    ),
  };
  const roles: GraphGroup = {
    id: "roles",
    title: "Roles on it",
    direction: "in",
    nodes: data.grantsIn.map((record, n): GraphNode => {
      const grant = record.content as { from?: Ref };
      const who = grant.from ?? { key: record.key };
      const role = grantName(relationshipOf(record));
      return {
        id: `r${n}`,
        kind: "Role assignment",
        value: nameOf(who),
        sub: role,
        icon: <GrantIcon />,
        details: (
          <Facts
            rows={[
              ["Role", role],
              ["Key", who.key],
            ]}
          />
        ),
      };
    }),
  };
  roles.nodes = withMore(roles.nodes, data.accessComplete);
  if (roles.nodes.length === 0)
    roles.nodes = [
      {
        id: "r0",
        kind: "Roles",
        value: data.accessComplete ? "None on the account" : "Unknown",
        dashed: true,
        icon: <GrantIcon />,
        details: (
          <p>
            {data.accessComplete ? "" : `${MAY_BE_MORE} `}
            Roles on its resource group or subscription also reach it but are not listed yet.
          </p>
        ),
      },
    ];
  return {
    self: selfNode(data),
    facts: [{ label: "Shared keys", value: keyCount(keys.length, data.summary) }],
    columns: [
      [
        ownerGroup(data.summary, data.owners),
        {
          id: "keys",
          title: "Ways in",
          direction: "in",
          nodes: [...keys.map((held, n) => keyNode(held, n, data.findings)), sas],
        },
      ],
      "self",
      [roles],
    ],
    links: [],
  };
}
