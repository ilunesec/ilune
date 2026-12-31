import type { ReactNode } from "react";
import { Link } from "react-router";

import { counted, daysUntil, formatDate, inDays, plural } from "@/identities/format";
import type { IdentitySummary } from "@/identities/queries";
import {
  CHECKS,
  KIND_INFO,
  kindLabel,
  integrationLabel,
  integrationOfKind,
} from "@/identities/vocabulary";
import { accountUnreadReason, isAccountUnread } from "@/identity/checksNotRun";
import { entryUse, lastUseNote, lastUsedText } from "@/identity/lastUse";
import type { GrantsCoverage } from "@/identity/AccessTabs";
import { CredentialsCard, GrantsCard } from "@/identity/countCards";
import { OwnerPicker, RemoveOwner } from "@/identity/OwnerPicker";
import { Card, CopyButton, Row, Section, SeverityLabel } from "@/identity/parts";
import { personPath } from "@/people/PeoplePage";
import type { ApiRecord, HeldCredential, Owner } from "@/identity/queries";
import { ClockIcon, KeyIcon, PersonIcon, StoreIcon } from "@/shell/icons";
import { SourceMark } from "@/shell/SourceMark";

interface Content {
  source_state?: string;
  origin?: string;
  created_at?: string;
  updated_at?: string;
  attributes?: Record<string, unknown>;
}

type Tone = "hi" | "me" | "ok" | undefined;

const ORIGIN_WORDS: Record<string, string> = {
  internal: "Your organization",
  third_party: "Another organization",
  platform: "The platform (Microsoft)",
  unknown: "Not recorded",
};

const STATE_WORDS: Record<string, string> = {
  enabled: "Enabled",
  disabled: "Disabled",
  active: "Enabled",
  inactive: "Disabled",
};

export interface OverviewProps {
  summary: IdentitySummary;
  content: Content;
  owners: Owner[] | undefined;
  ownersError: Error | null;
  credentials: HeldCredential[];
  grants: ApiRecord[];
  /** How many have access. Undefined if Ilune did not compute an entry's effective access. */
  effectiveAccess: number | undefined;
  /** Whether the areas that hold its grants were read. Undefined while that loads. */
  coverage: GrantsCoverage | undefined;
  /** False if the access may be larger than what Ilune holds. */
  accessComplete: boolean;
  sourceName: string;
  onGoto: (tab: string) => void;
}

const dateOr = (value: string | undefined) =>
  value === undefined ? "Not recorded" : formatDate(value);

/** Only a secret's "Never" warns, because only that is a finding. */
function expiryCard(expiry: string, secret: boolean): { value: string; label: string; tone: Tone } {
  if (expiry === "none") {
    return { value: "Never", label: "No expiry date", tone: secret ? "me" : undefined };
  }
  if (expiry === "unknown") return { value: "Unknown", label: "Expiry", tone: undefined };
  const left = daysUntil(expiry);
  const label = `Expires ${formatDate(expiry)}`;
  if (left < 0) return { value: "Expired", label, tone: "hi" };
  const when = inDays(left);
  return { value: when[0]?.toUpperCase() + when.slice(1), label, tone: left <= 30 ? "me" : "ok" };
}

function NeedsAttention(props: { summary: IdentitySummary; onGoto: (tab: string) => void }) {
  const { checks, new: fresh } = props.summary.issues;
  if (checks.length === 0) return null;
  return (
    <Section title="Needs attention">
      {checks.map((check) => (
        <Row key={check} label={<SeverityLabel severity={CHECKS[check].severity} />}>
          {CHECKS[check].text}
        </Row>
      ))}
      <p className="nogap">
        <button type="button" className="linkbtn" onClick={() => props.onGoto("issues")}>
          What to do
        </button>
        {fresh > 0 ? ` · ${plural(fresh, "finding")} new since the last scan` : ""}
      </p>
    </Section>
  );
}

const ACCOUNT_UNREAD = accountUnreadReason("the account", "To see this");

function assignedText(owner: Owner): string {
  if (owner.method !== "manual") return "Listed by the source";
  const by = owner.assigned_by === undefined ? "" : ` by ${owner.assigned_by}`;
  const on = owner.assigned_at === undefined ? "" : ` on ${formatDate(owner.assigned_at)}`;
  return `Assigned in Ilune${by}${on}`;
}

function AccountUnreadNote({ owner }: { owner: Owner }) {
  if (!isAccountUnread(owner)) return null;
  return <span className="why">Account state unknown. {ACCOUNT_UNREAD}</span>;
}

function OwnerRow({ owner, objectId }: { owner: Owner; objectId: string }) {
  const gone = owner.account_state === "disabled" || owner.account_state === "deleted";
  return (
    <div className="owner-row">
      {owner.method === "manual" || owner.ref_kind === undefined || owner.ref_kind === "human" ? (
        <Link className="plink" to={personPath(owner.key)}>
          {owner.display_name || owner.key}
        </Link>
      ) : (
        <span>
          {owner.display_name || owner.key} <span className="muted">({owner.ref_kind})</span>
        </span>
      )}
      {gone ? <span className="owner-bad"> (account {owner.account_state})</span> : null}
      <AccountUnreadNote owner={owner} />
      <div className="how">
        {assignedText(owner)} <RemoveOwner objectId={objectId} owner={owner} />
      </div>
    </div>
  );
}

function NoOwner({ sourceRecordsOwners }: { sourceRecordsOwners: boolean }) {
  if (sourceRecordsOwners) return <p className="nogap owner-warn">No owner recorded.</p>;
  return (
    <p className="nogap">
      <span className="muted">Not recorded.</span> The source does not record who owns this, so
      Ilune shows an owner only once someone assigns one.
    </p>
  );
}

function Ownership(props: {
  owners: Owner[] | undefined;
  sourceRecordsOwners: boolean;
  summary: IdentitySummary;
  error: Error | null;
}) {
  const objectId = props.summary.object_id;
  if (props.error !== null) {
    return (
      <Section title="Ownership">
        <p className="problem" role="alert">
          Ilune could not load the owners: {props.error.message} Try again in a moment.
        </p>
      </Section>
    );
  }
  return (
    <Section title="Ownership">
      {props.owners === undefined ? "Loading owners…" : null}
      {props.owners?.length === 0 ? (
        <NoOwner sourceRecordsOwners={props.sourceRecordsOwners} />
      ) : (
        props.owners?.map((owner) => <OwnerRow key={owner.key} owner={owner} objectId={objectId} />)
      )}
      {/* Do not ask anyone to own an identity that is gone from its source. */}
      {props.owners === undefined || props.summary.presence === "absent" ? null : (
        <OwnerPicker objectId={objectId} owners={props.owners} />
      )}
    </Section>
  );
}

function General(props: { summary: IdentitySummary; extra?: ReactNode; source: string }) {
  const { summary } = props;
  const integration = integrationOfKind(summary.kind);
  const info = KIND_INFO[summary.kind];
  return (
    <Section title="General">
      <Row label="Type">
        <strong>{kindLabel(summary.kind)}</strong>
        {info === undefined ? null : <span className="why">{info}</span>}
      </Row>
      <Row label="Source">
        <span className="src">
          <SourceMark integration={integration} className="mark" />
          {integrationLabel(integration)} · {props.source}
        </span>
      </Row>
      {props.extra}
      <Row label="Records verified">
        {summary.unverified ? <span className="nm">Not all, in the last scan</span> : "Yes"}
      </Row>
    </Section>
  );
}

function Identifiers({ objectKey }: { objectKey: string }) {
  return (
    <Section title="Identifiers">
      <Row label="Key in Ilune">
        <code>{objectKey}</code>
        <CopyButton value={objectKey} />
      </Row>
    </Section>
  );
}

function Footer(props: { summary: IdentitySummary; source: string; note: string }) {
  const { summary } = props;
  const parts = [
    summary.first_seen_at === undefined
      ? ""
      : `First detected ${formatDate(summary.first_seen_at)}`,
    summary.presence === "absent"
      ? `last detected ${formatDate(summary.last_seen_at)}`
      : "present in the last scan",
    props.source,
    props.note,
  ];
  return <p className="ofoot">{parts.filter((part) => part !== "").join(" · ")}</p>;
}

export function IdentityOverview(props: OverviewProps) {
  const { summary, content } = props;
  return (
    <>
      <div className="ocards">
        <Card
          icon={<PersonIcon width="16" height="16" />}
          value={lastUsedText(summary)}
          label="Last used"
          note={lastUseNote(summary)}
        />
        <Card
          icon={<ClockIcon />}
          value={dateOr(content.created_at)}
          label="Created in the source"
        />
        <GrantsCard grants={summary.grants} coverage={props.coverage} />
        <CredentialsCard summary={summary} />
      </div>
      <NeedsAttention summary={summary} onGoto={props.onGoto} />
      <General
        summary={summary}
        source={props.sourceName}
        extra={
          <>
            <Row label="State in the source">
              {STATE_WORDS[content.source_state ?? ""] ?? "Not recorded"}
            </Row>
            <Row label="Belongs to">{ORIGIN_WORDS[content.origin ?? "unknown"]}</Row>
          </>
        }
      />
      <Ownership
        owners={props.owners}
        error={props.ownersError}
        sourceRecordsOwners
        summary={summary}
      />
      <Identifiers objectKey={summary.key} />
      <Footer summary={summary} source={props.sourceName} note="" />
    </>
  );
}

/** How far between start and expiry today falls, as a percentage, with its wording. */
function validityOf(start: string | undefined, expiry: string) {
  const end = new Date(expiry).getTime();
  const begin = start === undefined ? end : new Date(start).getTime();
  const elapsed = Date.now() - begin;
  const share = end <= begin ? 100 : Math.min(100, Math.max(0, (elapsed / (end - begin)) * 100));
  const left = daysUntil(expiry);
  const tone = left < 0 ? "bad" : left <= 30 ? "warn" : "";
  const label =
    left < 0
      ? `Expired ${plural(-left, "day")} ago`
      : left === 0
        ? "Expires in less than a day"
        : `Today · ${plural(left, "day")} left`;
  return { share, tone, label };
}

const TONE_CLASS: Record<string, string | undefined> = {
  bad: "owner-bad",
  warn: "owner-warn",
  "": undefined,
};

function Ends(props: { start: string | undefined; end: ReactNode }) {
  return (
    <div className="vends">
      <div>
        <strong>{dateOr(props.start)}</strong>
        Created
      </div>
      <div className="r">
        {props.end}
        Expires
      </div>
    </div>
  );
}

/** For a validity with no end date to measure against, either none or none recorded. */
function OpenValidity(props: { start: string | undefined; expiry: string; secret: boolean }) {
  const never = props.expiry === "none";
  return (
    <div className="validity">
      <div className="vbar open" aria-hidden="true" />
      <span className="visually-hidden">
        {never ? "No expiry date: valid until deleted." : "Expiry unknown."}
      </span>
      <Ends
        start={props.start}
        end={
          <strong className={never && !props.secret ? undefined : "owner-warn"}>
            {never ? "Never" : "Unknown"}
          </strong>
        }
      />
    </div>
  );
}

function ValidityBar(props: { start: string | undefined; expiry: string; secret: boolean }) {
  if (props.expiry === "none" || props.expiry === "unknown") return <OpenValidity {...props} />;
  const { share, tone, label } = validityOf(props.start, props.expiry);
  // Without a start date Ilune cannot tell how far through its life it is, so it shows no progress.
  const known = props.start !== undefined;
  return (
    <div className="validity">
      <div className={known ? `vbar ${tone}` : "vbar"} aria-hidden="true">
        {known ? (
          <>
            <div className="used" style={{ width: `${share}%` }} />
            <div
              className={share > 70 ? "now end" : "now"}
              style={{ left: `calc(${share}% - 1px)` }}
            >
              <span>{label}</span>
            </div>
          </>
        ) : null}
      </div>
      <span className="visually-hidden">{label}.</span>
      <Ends
        start={props.start}
        end={<strong className={TONE_CLASS[tone]}>{formatDate(props.expiry)}</strong>}
      />
    </div>
  );
}

/** The store, expiry and state of an entry, with words for what was not recorded. */
function entryFacts(summary: IdentitySummary) {
  const entry = summary.entry;
  if (entry === undefined)
    return { expiry: "unknown", state: "Not recorded", store: "Not recorded" };
  return {
    expiry: entry.expiry,
    state: STATE_WORDS[entry.state] ?? "Not recorded",
    store: entry.store.display_name ?? entry.store.key,
  };
}

export function EntryOverview(props: OverviewProps) {
  const { summary, content } = props;
  const { expiry, state, store } = entryFacts(summary);
  const secret = summary.entry?.class === "secret";
  const card = expiryCard(expiry, secret);
  return (
    <>
      <div className="ocards">
        <Card icon={<ClockIcon />} value={card.value} label={card.label} tone={card.tone} />
        <Card
          icon={<PersonIcon width="16" height="16" />}
          value={
            props.effectiveAccess === undefined
              ? "Not computed"
              : counted(props.effectiveAccess, props.accessComplete)
          }
          label="Has access"
          note={
            props.accessComplete ? undefined : "The role assignments above the store were not read."
          }
        />
        <Card
          icon={<ClockIcon />}
          value={dateOr(content.updated_at)}
          label="Last changed in the store"
        />
        <Card icon={<StoreIcon />} value={state} label="State in the store" />
      </div>
      <NeedsAttention summary={summary} onGoto={props.onGoto} />
      <General
        summary={summary}
        source={props.sourceName}
        extra={<Row label="Store">{store}</Row>}
      />
      <Ownership
        owners={props.owners}
        error={props.ownersError}
        sourceRecordsOwners={false}
        summary={summary}
      />
      <Section title="Validity">
        <ValidityBar start={content.created_at} expiry={expiry} secret={secret} />
        <Row label="Last changed">{dateOr(content.updated_at)}</Row>
      </Section>
      <Identifiers objectKey={summary.key} />
      <Footer summary={summary} source={props.sourceName} note={entryUse(summary)} />
    </>
  );
}

interface KeyFacts {
  key: string;
  name: string;
  created: string | undefined;
}

function keysOf(credentials: HeldCredential[]): KeyFacts[] {
  return credentials
    .filter((held) => held.record.presence === "present")
    .map((held) => {
      const facts = held.record.content as {
        identifiers?: Record<string, string>;
        created_at?: string;
      };
      return {
        key: held.record.key,
        name: facts.identifiers?.["key_name"] ?? held.record.key,
        created: facts.created_at,
      };
    });
}

function oldestAge(keys: KeyFacts[]): number | undefined {
  const ages = keys.flatMap((key) => (key.created === undefined ? [] : [-daysUntil(key.created)]));
  return ages.length === 0 ? undefined : Math.max(...ages);
}

function WaysIn(props: {
  keys: KeyFacts[];
  unverified: boolean;
  sharedKeys: boolean;
  sas: string | undefined;
  sasFlagged: boolean;
  roles: string;
  onGoto: (tab: string) => void;
}) {
  return (
    <Section title="Ways in">
      <Row label="Shared keys">
        {props.keys.length === 0 ? (props.unverified ? "Unknown" : "None recorded") : null}
        {props.keys.map((key) => (
          <div key={key.key}>
            {key.name}{" "}
            <span className="muted">
              {key.created === undefined ? "" : `created ${formatDate(key.created)}`}
            </span>
          </div>
        ))}
        <span className="why">
          {props.sharedKeys
            ? "Shared key access is allowed: either key gives full access to everything in the account."
            : "Shared key access is turned off, so the keys do not work."}
        </span>
      </Row>
      <Row label="SAS tokens">
        <SasState sas={props.sas} flagged={props.sasFlagged} />
        <span className="why">
          {props.sharedKeys
            ? "Anyone holding a key can sign a SAS token. Azure keeps no list of the tokens made, so Ilune cannot show them."
            : "With shared key access off, SAS tokens can only come from Entra ID through a user delegation key."}
        </span>
      </Row>
      <Row label="Roles">
        <button type="button" className="linkbtn" onClick={() => props.onGoto("access")}>
          {props.roles} on this resource
        </button>
      </Row>
    </Section>
  );
}

function SasState(props: { sas: string | undefined; flagged: boolean }) {
  if (props.sas !== undefined) return <>Limited to {props.sas}</>;
  return props.flagged ? (
    <span className="owner-warn">No lifetime limit set</span>
  ) : (
    <>No lifetime limit set</>
  );
}

function ResourceCards(props: {
  keys: string;
  sharedKeys: boolean;
  roles: string;
  oldest: number | undefined;
  sas: string | undefined;
  sasFlagged: boolean;
}) {
  const { sharedKeys, oldest, sas } = props;
  return (
    <div className="ocards">
      <Card
        icon={<KeyIcon />}
        value={props.keys}
        label={sharedKeys ? "Shared keys, allowed" : "Shared keys, turned off"}
        tone={sharedKeys ? undefined : "ok"}
      />
      <Card
        icon={<PersonIcon width="16" height="16" />}
        value={props.roles}
        label="Roles on this resource"
      />
      <Card
        icon={<ClockIcon />}
        value={oldest === undefined ? "Not recorded" : plural(oldest, "day")}
        label="Oldest key's age"
        tone={oldest !== undefined && oldest > 90 ? "me" : undefined}
      />
      <Card
        icon={<StoreIcon />}
        value={sas ?? "No limit"}
        label="SAS token lifetime"
        tone={props.sasFlagged ? "me" : undefined}
      />
    </div>
  );
}

export function ResourceOverview(props: OverviewProps & { effectiveAccess: number }) {
  const { summary, content } = props;
  const attributes = content.attributes ?? {};
  const sharedKeys = attributes["allow_shared_key_access"] !== false;
  const sasPeriod = attributes["sas_expiration_period"];
  const sas = typeof sasPeriod === "string" ? sasPeriod : undefined;
  const sasFlagged = summary.issues.checks.includes("sas_no_expiry_policy");
  const keys = keysOf(props.credentials);
  const oldest = oldestAge(keys);
  return (
    <>
      <ResourceCards
        keys={counted(keys.length, !summary.unverified)}
        sharedKeys={sharedKeys}
        roles={counted(props.effectiveAccess, props.accessComplete)}
        oldest={oldest}
        sas={sas}
        sasFlagged={sasFlagged}
      />
      <NeedsAttention summary={summary} onGoto={props.onGoto} />
      <General summary={summary} source={props.sourceName} />
      <Ownership
        owners={props.owners}
        error={props.ownersError}
        sourceRecordsOwners={false}
        summary={summary}
      />
      <WaysIn
        keys={keys}
        unverified={summary.unverified}
        sharedKeys={sharedKeys}
        sas={sas}
        sasFlagged={sasFlagged}
        roles={counted(
          props.effectiveAccess,
          props.accessComplete,
          plural(props.effectiveAccess, "role assignment"),
        )}
        onGoto={props.onGoto}
      />
      <Identifiers objectKey={summary.key} />
      <Footer summary={summary} source={props.sourceName} note={entryUse(summary)} />
    </>
  );
}
