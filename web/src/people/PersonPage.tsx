import { useMemo } from "react";
import { Link, useParams } from "react-router";

import type { IdentitySummary } from "@/identities/queries";
import { NOT_ALL_RUN, integrationOfKind, kindLabel } from "@/identities/vocabulary";
import { type CheckNotRun, useChecksNotRun } from "@/identity/checksNotRun";
import { Lineage } from "@/identity/lineage/Lineage";
import type { Graph, GraphGroup, GraphLink, GraphNode } from "@/identity/lineage/model";
import { Card } from "@/identity/parts";
import { grantName, relationshipOf } from "@/identity/AccessTabs";
import type { ApiRecord } from "@/identity/queries";
import { type PersonCoverage, usePersonCoverage } from "@/people/coverage";
import { accountUnreadReason, isAccountUnread } from "@/identity/checksNotRun";
import { AccountState, initials } from "@/people/PeoplePage";
import { type Person, useObjects, useOwnedIdentities, usePerson } from "@/people/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { GrantIcon, PersonIcon } from "@/shell/icons";
import { SourceMark } from "@/shell/SourceMark";
import { type Ref, counted, nameOf } from "@/identities/format";

/**
 * The person graph shows what a person can reach through at most this many identities, worst
 * first.
 */
const REACH_THROUGH = 10;

function findingsSub(count: number, notRun: CheckNotRun[] | undefined): string {
  if (count > 0) return `${count} ${count === 1 ? "finding" : "findings"}`;
  if (notRun === undefined) return "…";
  return notRun.length === 0 ? "Nothing flagged" : NOT_ALL_RUN;
}

function identityNode(
  identity: IdentitySummary,
  n: number,
  notRun: CheckNotRun[] | undefined,
): GraphNode {
  const { severity, count } = identity.issues;
  return {
    id: `i${n}`,
    kind: kindLabel(identity.kind),
    value: identity.display_name || identity.key,
    sub: findingsSub(count, notRun),
    tone: severity === "high" ? "bad" : severity === "none" ? undefined : "warn",
    icon: <SourceMark integration={integrationOfKind(identity.kind)} />,
    details: <p>Select Open its page for its credentials, access and findings.</p>,
    href: `/identities/${identity.object_id}`,
  };
}

interface Target {
  key: string;
  what: string;
  on: string;
  privileged: boolean;
  via: number[];
}

/** What one grant gives and on what. `key` tells apart targets that have the same name. */
function grantFacts(record: ApiRecord) {
  const content = record.content as {
    to?: Ref;
    attributes?: { grant?: Ref; privileged?: boolean };
  };
  return {
    what: grantName(relationshipOf(record)),
    on: content.to === undefined ? "" : nameOf(content.to),
    key: `${content.attributes?.grant?.key ?? grantName(relationshipOf(record))}|${content.to?.key ?? ""}`,
    privileged: content.attributes?.privileged === true,
  };
}

/** What the person's identities can reach, merged across them, privileged and widest first. */
function reachOf(grantsByIdentity: ApiRecord[][]): Target[] {
  const targets = new Map<string, Target>();
  grantsByIdentity.forEach((grants, n) => {
    for (const record of grants) {
      const { what, on, key, privileged } = grantFacts(record);
      const target = targets.get(key) ?? { key, what, on, privileged: false, via: [] };
      target.privileged ||= privileged;
      if (!target.via.includes(n)) target.via.push(n);
      targets.set(key, target);
    }
  });
  return [...targets.values()].toSorted(
    (a, b) => Number(b.privileged) - Number(a.privileged) || b.via.length - a.via.length,
  );
}

const NOTHING_REACHED: GraphNode = {
  id: "r0",
  kind: "Access",
  value: "None recorded",
  dashed: true,
  icon: <GrantIcon />,
  details: <p>No grant is recorded for the identities this person owns.</p>,
};

/** The owned identities that reach a target, each linking to its page. */
function GrantedThrough({ via, owned }: { via: number[]; owned: IdentitySummary[] }) {
  return (
    <>
      <p className="muted">Granted through:</p>
      {via.map((v) => {
        const identity = owned[v];
        if (identity === undefined) return null;
        return (
          <div key={identity.object_id}>
            <Link to={`/identities/${identity.object_id}`}>
              {identity.display_name || identity.key}
            </Link>
          </div>
        );
      })}
    </>
  );
}

function targetNode(target: Target, n: number, owned: IdentitySummary[]): GraphNode {
  const via = `via ${target.via.length} ${target.via.length === 1 ? "identity" : "identities"}`;
  return {
    id: `r${n}`,
    kind: "Permission or role",
    value: target.what,
    sub: target.on === "" ? via : `on ${target.on} · ${via}`,
    tone: target.privileged ? "bad" : undefined,
    flag: target.privileged ? "Privileged" : undefined,
    icon: <GrantIcon />,
    details: <GrantedThrough via={target.via} owned={owned} />,
  };
}

const REACH_STATE: Record<"loading" | "error", GraphNode> = {
  loading: {
    id: "r0",
    kind: "Access",
    value: "Loading…",
    dashed: true,
    icon: <GrantIcon />,
    details: <p>Ilune is still reading what these identities can reach.</p>,
  },
  error: {
    id: "r0",
    kind: "Access",
    value: "Could not be loaded",
    dashed: true,
    tone: "warn",
    icon: <GrantIcon />,
    details: (
      <p>Ilune could not read what some of these identities can reach. Try again in a moment.</p>
    ),
  },
};

type ReachState = "ready" | "loading" | "error";

const reachUnknown = (why: string): GraphNode => ({
  ...NOTHING_REACHED,
  value: "Unknown",
  details: <p>{why} There may be access.</p>,
});

function reachNodes(
  targets: Target[],
  owned: IdentitySummary[],
  state: ReachState,
  gap: string | undefined,
): GraphNode[] {
  if (state !== "ready") return [REACH_STATE[state]];
  if (targets.length === 0) return [gap === undefined ? NOTHING_REACHED : reachUnknown(gap)];
  return targets.map((target, n) => targetNode(target, n, owned));
}

const accountGone = ({ account_state: state }: Person) =>
  state === "disabled" || state === "deleted";

function accountFlag(person: Person): string | undefined {
  if (accountGone(person)) return "Account gone";
  return isAccountUnread(person) ? "Account state unknown" : undefined;
}

function AccountUnreadNote({ person }: { person: Person }) {
  if (!isAccountUnread(person)) return null;
  return <p className="nogap">{accountUnreadReason("the account", "To see this")}</p>;
}

function personGraph(
  person: Person,
  owned: IdentitySummary[],
  reach: { targets: Target[]; state: ReachState; gap: string | undefined },
  checks: ReturnType<typeof useChecksNotRun>,
): Graph {
  const { targets, state: reachState } = reach;
  const owns: GraphGroup = {
    id: "owns",
    title: "Owns",
    direction: "out",
    nodes: owned.map((identity, n) => identityNode(identity, n, checks([identity]))),
  };
  const reached: GraphGroup = {
    id: "reach",
    title: "Can reach",
    direction: "none",
    nodes: reachNodes(targets, owned, reachState, reach.gap),
  };
  const ready = reachState === "ready";
  const links: GraphLink[] = (ready ? targets : []).flatMap((target, n) =>
    target.via.map((v) => ({
      from: `i${v}`,
      to: `r${n}`,
      tone: target.privileged ? ("bad" as const) : undefined,
    })),
  );
  const gone = accountGone(person);
  return {
    self: {
      id: "self",
      kind: "Person",
      value: person.display_name,
      sub: gone ? `Account ${person.account_state}` : person.contact,
      tone: gone ? "bad" : undefined,
      flag: accountFlag(person),
      icon: <PersonIcon width="16" height="16" />,
      details: (
        <>
          <p>{person.contact}</p>
          <AccountUnreadNote person={person} />
        </>
      ),
    },
    facts: [],
    columns: ["self", [owns], [reached]],
    links,
  };
}

/** A number of the person's, or "…" until Ilune knows whether it is complete. */
const shownAs = (count: number, complete: boolean | undefined) =>
  complete === undefined ? "…" : counted(count, complete);

function issueTone({ high, medium }: Person["owns"]) {
  if (high > 0) return "hi";
  return medium > 0 ? "me" : undefined;
}

const soleTone = (sole: number, gone: boolean) => (sole > 0 && gone ? "hi" : undefined);

function PersonCards(props: {
  owns: Person["owns"];
  gone: boolean;
  coverage: PersonCoverage | undefined;
}) {
  const { owns, gone, coverage } = props;
  return (
    <div className="ocards">
      <Card
        icon={<PersonIcon width="16" height="16" />}
        value={shownAs(owns.identities, coverage?.identities)}
        label="Identities owned"
      />
      <Card
        icon={<PersonIcon width="16" height="16" />}
        value={shownAs(owns.sole, coverage?.identities)}
        label="Owned by this person alone"
        tone={soleTone(owns.sole, gone)}
      />
      <Card
        icon={<GrantIcon />}
        value={shownAs(owns.high + owns.medium, coverage?.findings)}
        label="With high or medium findings"
        tone={issueTone(owns)}
      />
      <Card
        icon={<GrantIcon />}
        value={shownAs(owns.privileged, coverage?.privileged)}
        label="With privileged access"
      />
    </div>
  );
}

/** Nothing until Ilune knows whether the count is complete. */
function SoleOwned({ count, complete }: { count: number; complete: boolean | undefined }) {
  if (complete === undefined) return null;
  if (!complete && count === 0) return "Ilune cannot tell how many identities have no other owner.";
  return `${counted(count, complete)} identities have no other owner.`;
}

/** What the reader must do about a person whose account is gone. */
function GoneNote(props: { person: Person; complete: boolean | undefined }) {
  const { account_state: state, owns } = props.person;
  return (
    <p className="note warn">
      <strong>This person's account is {state}.</strong>{" "}
      <SoleOwned count={owns.sole} complete={props.complete} /> Assign new owners before their
      credentials expire or someone needs to change them.
    </p>
  );
}

/** What each owned identity can reach, and whether that has loaded. */
function useReach(shown: IdentitySummary[]) {
  const objects = useObjects(shown.map((identity) => identity.object_id));
  const grants = objects.map((o) =>
    (o.data?.outgoing ?? []).filter((r) => r.kind === "has_permission" && r.presence === "present"),
  );
  let state: ReachState = "ready";
  if (objects.some((o) => o.isPending)) state = "loading";
  if (objects.some((o) => o.isError)) state = "error";
  return { targets: reachOf(grants), state };
}

function ReachGap({ gap }: { gap: string | undefined }) {
  if (gap === undefined) return null;
  return <p className="note warn">{gap} There may be more access than shown.</p>;
}

/** The graph follows only some identities, so the rest may reach more. */
const unfollowed = (listed: number, followed: number) =>
  listed > followed ? "The graph does not follow every identity they own." : undefined;

/** The person, what they own and what that reaches, once what they own has loaded. */
function OwnedGraph(props: {
  person: Person;
  owned: ReturnType<typeof useOwnedIdentities>;
  shown: IdentitySummary[];
  coverage: PersonCoverage | undefined;
}) {
  const { person, owned, shown, coverage } = props;
  const reach = useReach(shown);
  const checks = useChecksNotRun();
  if (owned.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not load what they own: {owned.error.message} Try again in a moment.
      </p>
    );
  }
  if (owned.isPending) return <p className="nogap">Loading what they own…</p>;
  // Without the coverage, no box can say that nothing is reached.
  const state = coverage === undefined && reach.targets.length === 0 ? "loading" : reach.state;
  const gap = coverage?.reachGap ?? unfollowed(owned.data.identities.length, shown.length);
  const shownReach = { targets: reach.targets, state, gap };
  return <Lineage graph={personGraph(person, shown, shownReach, checks)} />;
}

/** Says that the graph leaves some identities out, and links to all of them. */
function Shortened(props: { person: Person; held: number; complete: boolean | undefined }) {
  const { person, held, complete } = props;
  if (held <= REACH_THROUGH) return null;
  return (
    <p className="nogap">
      The graph shows the {REACH_THROUGH} identities that need attention most.{" "}
      <Link to={`/identities?owner=${encodeURIComponent(person.key)}`}>
        See all {shownAs(person.owns.identities, complete)} in the list
      </Link>
    </p>
  );
}

function PersonView({ person }: { person: Person }) {
  const owned = useOwnedIdentities(person.key);
  const identities = useMemo(() => owned.data?.identities ?? [], [owned.data]);
  const shown = identities.slice(0, REACH_THROUGH);
  const { owns } = person;
  const coverage = usePersonCoverage(owned);
  const gone = accountGone(person);
  useDocumentTitle(person.display_name);
  return (
    <div className="detail">
      <div className="crumbs">
        <Link to="/identities">Identities</Link> / <Link to="/identities/people">People</Link> /{" "}
        {person.display_name}
      </div>
      <div className="d-title">
        <span className="av big" aria-hidden="true">
          {initials(person.display_name)}
        </span>
        <h1>{person.display_name}</h1>
        <AccountState person={person} />
      </div>
      <div className="d-sub">{person.contact}</div>
      <AccountUnreadNote person={person} />
      <PersonCards owns={owns} gone={gone} coverage={coverage} />
      {gone ? <GoneNote person={person} complete={coverage?.identities} /> : null}
      <ReachGap gap={coverage?.reachGap} />
      <OwnedGraph person={person} owned={owned} shown={shown} coverage={coverage} />
      <Shortened person={person} held={identities.length} complete={coverage?.identities} />
    </div>
  );
}

/** What one person owns and what that can reach. */
export function PersonPage() {
  const key = useParams()["key"] ?? "";
  const person = usePerson(key);
  if (person.isPending) return <div className="detail">Loading…</div>;
  if (person.isError || person.data === null) {
    return (
      <div className="detail">
        <h1>{person.isError ? "Ilune could not load this person" : "Not found"}</h1>
        <p className="lede">
          {person.isError
            ? `${person.error.message} Try again in a moment.`
            : "No source names this person as an owner."}{" "}
          <Link to="/identities/people">All people</Link>
        </p>
      </div>
    );
  }
  return <PersonView person={person.data} />;
}
