import { Link } from "react-router";

import { type Ref, daysAgo, formatDate, nameOf } from "@/identities/format";
import { LAST_USE_UNKNOWN } from "@/identities/vocabulary";
import type { ApiRecord, EntryAccess, HeldCredential } from "@/identity/queries";

interface Relationship {
  from: Ref;
  to: Ref;
  attributes: Record<string, unknown>;
}

/** The parts of a relationship record the tabs show. A missing name falls back to the key. */
export function relationshipOf(record: ApiRecord): Relationship {
  const content = record.content as Partial<Relationship>;
  return {
    from: content.from ?? { key: "" },
    to: content.to ?? { key: "" },
    attributes: content.attributes ?? {},
  };
}

/**
 * A grantee with no page to link to. It shows the name, else a short Entra object ID or the key.
 * `resolved` means the server looked it up, so Ilune holds no identity for it.
 */
function Grantee({ who, resolved }: { who: Ref; resolved: boolean }) {
  if (who.display_name !== undefined) return <>{who.display_name}</>;
  const id = who.key.split("/").at(-1) ?? who.key;
  const short = id.length > 13 ? `${id.slice(0, 8)}…` : id;
  return (
    <>
      <span title={who.key}>
        {who.key.startsWith("entra-object:") ? `Entra object ${short}` : who.key}
      </span>
      {resolved ? (
        <span className="sub">Not an identity Ilune holds, such as a person or group</span>
      ) : null}
    </>
  );
}

const listOf = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];

/** A vault access policy's permissions that apply to an entry of this kind. */
function policyName(attributes: Record<string, unknown>, entryKind: string | undefined): string {
  const keys = entryKind === "azure.key_vault_key";
  const permissions = listOf(attributes[keys ? "key_permissions" : "secret_permissions"]);
  if (permissions.length === 0) return "Access policy";
  return `Access policy: ${keys ? "keys" : "secrets"} ${permissions.join(", ")}`;
}

/**
 * What a grant gives: the role or permission it names, a delegated grant's scopes, or an access
 * policy's permissions for the entry's kind.
 */
export function grantName(relationship: Relationship, entryKind?: string): string {
  const grant = relationship.attributes["grant"] as Ref | undefined;
  if (grant !== undefined) return nameOf(grant);
  const scopes = listOf(relationship.attributes["scopes"]);
  if (scopes.length > 0) return `Delegated: ${scopes.join(" ")}`;
  const kind = relationship.attributes["grant_kind"];
  if (kind === "policy") return policyName(relationship.attributes, entryKind);
  return typeof kind === "string" ? kind : "Granted";
}

/**
 * A grant's privilege as words. A grant without a privileged flag is one whose role or
 * permission the integration could not read. It reads as Not computed, not as Standard.
 */
export function privilegeOf(
  attributes: Record<string, unknown>,
): "Privileged" | "Standard" | "Not computed" {
  const privileged = attributes["privileged"];
  if (privileged === true) return "Privileged";
  if (privileged === false) return "Standard";
  return "Not computed";
}

function PrivilegeCell({ relationship }: { relationship: Relationship }) {
  const privilege = privilegeOf(relationship.attributes);
  if (privilege === "Privileged") return <span className="hp">Privileged</span>;
  if (privilege === "Not computed") return <span className="dim">Not computed</span>;
  return <>Standard</>;
}

const KIND_WORDS: Record<string, string> = {
  secret: "Client secret",
  certificate: "Certificate",
  key: "Key",
  token: "Token",
};

/** Only a secret with no end date is a finding, so only its "Never" is styled as a warning. */
function expiryCell(expiry: string, kind: string) {
  if (expiry === "none")
    return kind === "secret" ? <span className="owner-warn">Never</span> : "Never";
  if (expiry === "unknown") return <span className="nm">Unknown</span>;
  const passed = new Date(expiry).getTime() < Date.now();
  return (
    <span className={passed ? "owner-bad" : undefined}>
      {formatDate(expiry)}
      {passed ? ", expired" : ""}
    </span>
  );
}

function lastUsedCell(usage: HeldCredential["usage"]) {
  if (!usage.known) return <span className="nm">{LAST_USE_UNKNOWN}</span>;
  if (usage.last_used_at === undefined) return "No use in the source's window";
  return daysAgo(usage.last_used_at);
}

function credentialId(key: string, identifiers: Record<string, string> | undefined): string {
  return identifiers?.["key_id"] ?? identifiers?.["key_name"] ?? key.split(/[:/]/).at(-1) ?? key;
}

function CredentialRow({ held }: { held: HeldCredential }) {
  const { record, usage } = held;
  const content = record.content as {
    kind?: string;
    created_at?: string;
    expiry?: string;
    attributes?: { valid_from?: string };
    identifiers?: Record<string, string>;
  };
  const kind = content.kind ?? record.kind;
  const from = content.created_at ?? content.attributes?.valid_from;
  const id = credentialId(record.key, content.identifiers);
  return (
    <tr>
      <td>
        {KIND_WORDS[kind] ?? kind}
        {record.presence === "absent" ? <span className="sub">Removed from the source</span> : null}
      </td>
      <td>
        <code>{id}</code>
      </td>
      <td>{from === undefined ? <span className="nm">Not recorded</span> : formatDate(from)}</td>
      <td>{expiryCell(content.expiry ?? "unknown", kind)}</td>
      <td>{lastUsedCell(usage)}</td>
    </tr>
  );
}

export const UNVERIFIED_CREDENTIALS =
  "The last scan did not verify this record, so there may be credentials.";

/** Shows stored credentials, then federated trusts, which need no stored credential. */
export function CredentialsTab(props: {
  credentials: HeldCredential[];
  trusts: ApiRecord[];
  unverified: boolean;
}) {
  if (props.credentials.length === 0 && props.trusts.length === 0) {
    const none = props.unverified ? UNVERIFIED_CREDENTIALS : "No credentials recorded.";
    return <p className="nogap">{none}</p>;
  }
  return (
    <section className="d-sec dt-wrap">
      <table className="dt">
        <thead>
          <tr>
            <th className="caps">Kind</th>
            <th className="caps">ID</th>
            <th className="caps">Valid from</th>
            <th className="caps">Expires</th>
            <th className="caps">Last used</th>
          </tr>
        </thead>
        <tbody>
          {props.credentials.map((held) => (
            <CredentialRow key={held.record.key} held={held} />
          ))}
          {props.trusts.map((record) => (
            <tr key={record.key}>
              <td>
                Federated credential
                <span className="sub">{nameOf(relationshipOf(record).to)}</span>
              </td>
              <td colSpan={4} className="dim">
                No stored secret: the source accepts a token from this issuer instead.
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/**
 * Whether every area that may hold the identity's grants was read completely. `some` means not
 * all were, and `unread` names those areas and their sources. `unknown` means Ilune cannot tell.
 */
export type GrantsCoverage =
  | { read: "all" }
  | { read: "some"; unread: string }
  | { read: "unknown" };

/** Says when grants may be missing, so an empty list does not read as no access. */
function GrantsGap({ coverage }: { coverage: GrantsCoverage }) {
  if (coverage.read === "all") return null;
  if (coverage.read === "unknown") {
    return (
      <p className="muted">
        Ilune could not load which areas of its sources were read, so it cannot say whether this
        list is complete.
      </p>
    );
  }
  return (
    <p className="note warn">
      Not read completely: {coverage.unread}. This list may be incomplete.
    </p>
  );
}

/** The text for an empty list. It says how far the list can be trusted. */
const EMPTY: Record<GrantsCoverage["read"], string> = {
  all: "No access recorded.",
  some: "No access recorded among the areas Ilune read.",
  unknown: "No access recorded among the grants Ilune holds.",
};

/**
 * The identity's present grants, with a note if its sources' coverage may hide some. Until the
 * coverage loads, the grants show without the note and an empty list shows as loading.
 */
export function GrantsTab(props: { grants: ApiRecord[]; coverage: GrantsCoverage | undefined }) {
  const { grants, coverage } = props;
  if (coverage === undefined && grants.length === 0) return <p className="nogap">Loading…</p>;
  const gap = coverage === undefined ? null : <GrantsGap coverage={coverage} />;
  if (grants.length === 0) {
    return (
      <section className="d-sec">
        {gap}
        <p className="nogap">{EMPTY[coverage?.read ?? "all"]}</p>
      </section>
    );
  }
  return (
    <section className="d-sec">
      {gap}
      <div className="dt-wrap">
        <table className="dt">
          <thead>
            <tr>
              <th className="caps">Access</th>
              <th className="caps">On</th>
              <th className="caps">Privilege</th>
            </tr>
          </thead>
          <tbody>
            {grants.map((record) => {
              const relationship = relationshipOf(record);
              return (
                <tr key={record.key}>
                  <td>{grantName(relationship)}</td>
                  <td>{nameOf(relationship.to)}</td>
                  <td>
                    <PrivilegeCell relationship={relationship} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/**
 * Warns that the latest scan could not read the access inherited from above the entry's store.
 * Access given there may be missing. Rows through scopes kept from an earlier scan are marked,
 * because they may be out of date.
 */
function InheritedUnread({ earlier }: { earlier: number }) {
  return (
    <p className="note warn">
      The latest scan could not read the role assignments above this entry&apos;s store, so access
      given there may be missing from this list.
      {earlier > 0
        ? " Rows marked as from an earlier read reach the entry through scopes an earlier scan " +
          "read; they may no longer hold."
        : ""}
    </p>
  );
}

/** A grant that lets someone into an entry or resource. */
interface WayIn {
  who: Ref;
  objectId?: string | undefined;
  resolved: boolean;
  through: string;
  on: string;
  earlier?: boolean;
}

function WaysInTable({ ways }: { ways: WayIn[] }) {
  return (
    <div className="dt-wrap">
      <table className="dt">
        <thead>
          <tr>
            <th className="caps">Who</th>
            <th className="caps">Through</th>
            <th className="caps">Granted on</th>
          </tr>
        </thead>
        <tbody>
          {ways.map((grantee) => (
            <tr key={`${grantee.who.key} ${grantee.through} ${grantee.on}`}>
              <td>
                {grantee.objectId === undefined ? (
                  <Grantee who={grantee.who} resolved={grantee.resolved} />
                ) : (
                  <Link className="plink" to={`/identities/${grantee.objectId}`}>
                    {nameOf(grantee.who)}
                  </Link>
                )}
              </td>
              <td>{grantee.through}</td>
              <td>
                {grantee.on}
                {grantee.earlier === true ? (
                  <span className="sub nm">From an earlier read</span>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * Shown when Ilune cannot say who can get into an entry, so that an empty list does not read as
 * nobody. That happens if:
 * - the entry's record lists no access scopes, so its connector did not say which grants reach
 *   it
 * - the connector found a role it could not read that may reach it
 * The grants recorded on the entry itself are shown as recorded, without judging what they give.
 */
export function AccessNotWorkedOut({
  grants,
  entryKind,
}: {
  grants: ApiRecord[];
  entryKind: string;
}) {
  return (
    <section className="d-sec">
      <p className="note">
        Ilune could not compute effective access for this entry because its record does not say
        which grants reach it, either because its integration does not record them yet or because
        Ilune could not read a role that may reach it.{" "}
        {grants.length === 0
          ? "It holds no grant made on the entry itself; grants on its store or above may still reach it."
          : "Below are the grants it holds on the entry itself; grants on its store or above may also reach it."}
      </p>
      {grants.length === 0 ? null : <WaysInTable ways={entryGrants(grants, entryKind)} />}
    </section>
  );
}

/** Lists who can get into an entry or resource, through which grant and on which scope. */
export function EffectiveAccessTab(props: {
  effectiveAccess: WayIn[];
  rule: string;
  /** Whether the latest scan could not read the access inherited from above the store. */
  inheritedUnread?: boolean;
  /** For a resource, whose grants no server field says were all read. */
  coverage?: GrantsCoverage | undefined;
}) {
  const earlier = props.effectiveAccess.filter((grantee) => grantee.earlier === true).length;
  const { coverage } = props;
  const partial =
    props.inheritedUnread === true || (coverage !== undefined && coverage.read !== "all");
  return (
    <section className="d-sec">
      {props.inheritedUnread === true ? <InheritedUnread earlier={earlier} /> : null}
      {coverage === undefined ? null : <GrantsGap coverage={coverage} />}
      {props.effectiveAccess.length === 0 ? (
        <p className="nogap">
          {partial
            ? "Ilune found no grant that lets anyone in among the access it could read."
            : "Ilune found no grant that lets anyone in."}
        </p>
      ) : (
        <WaysInTable ways={props.effectiveAccess} />
      )}
      <p className="rule-note">
        <strong>How Ilune decides:</strong> {props.rule}
      </p>
    </section>
  );
}

/** An entry's effective access from GET /identities/{id}. */
export function entryAccess(effectiveAccess: EntryAccess[], entryKind: string) {
  return effectiveAccess.map((access) => {
    const relationship = relationshipOf(access.grant);
    return {
      who: { key: access.grantee.key, display_name: access.grantee.display_name },
      objectId: access.grantee.object_id,
      // The server looked the grantee up, so no object means Ilune holds no identity for it.
      resolved: true,
      through: grantName(relationship, entryKind),
      on: nameOf(relationship.to),
      earlier: access.earlier_read === true,
    };
  });
}

/** The grants made on an entry itself, for when Ilune did not compute its effective access. */
function entryGrants(grants: ApiRecord[], entryKind: string): WayIn[] {
  // Two sources may record the same grant. Show it once, as computed access does.
  const ways = new Map<string, WayIn>();
  for (const record of grants) {
    const relationship = relationshipOf(record);
    const through = grantName(relationship, entryKind);
    const way = { who: relationship.from, resolved: false, through, on: "This entry" };
    ways.set(`${way.who.key} ${through}`, way);
  }
  return [...ways.values()];
}

/** The grants made on a resource, which let people in through Entra ID. */
export function resourceAccess(grants: ApiRecord[]) {
  return grants.map((record) => {
    const relationship = relationshipOf(record);
    return {
      who: relationship.from,
      resolved: false,
      through: grantName(relationship),
      on: "This resource",
    };
  });
}
