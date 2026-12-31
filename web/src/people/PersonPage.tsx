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
import { AccountState, initials } from "@/people/PeoplePage";
import { type Person, useObjects, useOwnedIdentities, usePerson } from "@/people/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { GrantIcon, PersonIcon } from "@/shell/icons";
import { SourceMark } from "@/shell/SourceMark";
import { nameOf, type Ref } from "@/identities/format";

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

function reachNodes(targets: Target[], owned: IdentitySummary[], state: ReachState): GraphNode[] {
  if (state !== "ready") return [REACH_STATE[state]];
  if (targets.length === 0) return [NOTHING_REACHED];
  return targets.map((target, n) => targetNode(target, n, owned));
}

function personGraph(
  person: Person,
  owned: IdentitySummary[],
  targets: Target[],
  reachState: ReachState,
  checks: ReturnType<typeof useChecksNotRun>,
): Graph {
  const owns: GraphGroup = {
    id: "owns",
    title: "Owns",
    direction: "out",
    nodes: owned.map((identity, n) => identityNode(identity, n, checks([identity]))),
  };
  const reach: GraphGroup = {
    id: "reach",
    title: "Can reach",
    direction: "none",
    nodes: reachNodes(targets, owned, reachState),
  };
  const ready = reachState === "ready";
  const links: GraphLink[] = (ready ? targets : []).flatMap((target, n) =>
    target.via.map((v) => ({
      from: `i${v}`,
      to: `r${n}`,
      tone: target.privileged ? ("bad" as const) : undefined,
    })),
  );
  const gone = person.account_state === "disabled" || person.account_state === "deleted";
  return {
    self: {
      id: "self",
      kind: "Person",
      value: person.display_name,
      sub: gone ? `Account ${person.account_state}` : person.contact,
      tone: gone ? "bad" : undefined,
      flag: gone ? "Account gone" : undefined,
      icon: <PersonIcon width="16" height="16" />,
      details: <p>{person.contact}</p>,
    },
    facts: [],
    columns: ["self", [owns], [reach]],
    links,
  };
}

function PersonCards({ owns, gone }: { owns: Person["owns"]; gone: boolean }) {
  const issueTone = owns.high > 0 ? "hi" : owns.medium > 0 ? "me" : undefined;
  return (
    <div className="ocards">
      <Card
        icon={<PersonIcon width="16" height="16" />}
        value={owns.identities}
        label="Identities owned"
      />
      <Card
        icon={<PersonIcon width="16" height="16" />}
        value={owns.sole}
        label="Owned by this person alone"
        tone={owns.sole > 0 && gone ? "hi" : undefined}
      />
      <Card
        icon={<GrantIcon />}
        value={owns.high + owns.medium}
        label="With high or medium findings"
        tone={issueTone}
      />
      <Card icon={<GrantIcon />} value={owns.privileged} label="With privileged access" />
    </div>
  );
}

function PersonView({ person }: { person: Person }) {
  const owned = useOwnedIdentities(person.key);
  const identities = useMemo(() => owned.data?.identities ?? [], [owned.data]);
  const shown = identities.slice(0, REACH_THROUGH);
  const objects = useObjects(shown.map((identity) => identity.object_id));
  const grants = objects.map((o) =>
    (o.data?.outgoing ?? []).filter((r) => r.kind === "has_permission" && r.presence === "present"),
  );
  const targets = reachOf(grants);
  const reachState = objects.some((o) => o.isError)
    ? "error"
    : objects.some((o) => o.isPending)
      ? "loading"
      : "ready";
  const { owns } = person;
  const checks = useChecksNotRun();
  const gone = person.account_state === "disabled" || person.account_state === "deleted";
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
      <PersonCards owns={owns} gone={gone} />
      {gone ? (
        <p className="note warn">
          <strong>This person's account is {person.account_state}.</strong> {owns.sole} identities
          have no other owner. Assign new owners before their credentials expire or someone needs to
          change them.
        </p>
      ) : null}
      {owned.isError ? (
        <p className="problem" role="alert">
          Ilune could not load what they own: {owned.error.message} Try again in a moment.
        </p>
      ) : owned.isPending ? (
        <p className="nogap">Loading what they own…</p>
      ) : (
        <Lineage graph={personGraph(person, shown, targets, reachState, checks)} />
      )}
      {identities.length > REACH_THROUGH ? (
        <p className="nogap">
          The graph shows the {REACH_THROUGH} identities that need attention most.{" "}
          <Link to={`/identities?owner=${encodeURIComponent(person.key)}`}>
            See all {owns.identities} in the list
          </Link>
        </p>
      ) : null}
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
