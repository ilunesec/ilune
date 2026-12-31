import { type ReactNode, useMemo } from "react";
import { Link, useParams, useSearchParams } from "react-router";

import { ApiError } from "@/api/client";
import type { IdentitySummary } from "@/identities/queries";
import { useSources } from "@/identities/queries";
import {
  type Layout,
  NOT_ALL_RUN,
  integrationOfKind,
  kindLabel,
  layoutOf,
} from "@/identities/vocabulary";
import {
  AccessNotWorkedOut,
  CredentialsTab,
  GrantsTab,
  EffectiveAccessTab,
  type GrantsCoverage,
  entryAccess,
  relationshipOf,
  resourceAccess,
} from "@/identity/AccessTabs";
import { type CheckNotRun, useChecksNotRun } from "@/identity/checksNotRun";
import { useGrantsCoverage } from "@/identity/grantCoverage";
import { HistoryTab, IssuesTab } from "@/identity/IssuesTab";
import { entryGraph, identityGraph, resourceGraph } from "@/identity/lineage/build";
import { Lineage } from "@/identity/lineage/Lineage";
import {
  EntryOverview,
  IdentityOverview,
  type OverviewProps,
  ResourceOverview,
} from "@/identity/OverviewTab";
import {
  type ApiRecord,
  type IdentityDetail,
  type ObjectDetail,
  useIdentityDetail,
  useObjectDetail,
  useObjectEvents,
  useOwners,
} from "@/identity/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { SeverityMark } from "@/shell/icons";
import { SourceMark } from "@/shell/SourceMark";

type TabId = "overview" | "graph" | "issues" | "credentials" | "access" | "history";

/** Only identities sign in, so only they have a Credentials tab. */
const TABS: Record<Layout, readonly TabId[]> = {
  identity: ["overview", "graph", "issues", "credentials", "access", "history"],
  entry: ["overview", "graph", "issues", "access", "history"],
  resource: ["overview", "graph", "issues", "access", "history"],
};

const TAB_LABELS: Record<TabId, string> = {
  overview: "Overview",
  graph: "Graph",
  issues: "Findings",
  credentials: "Credentials",
  access: "Access",
  history: "History",
};

const RULES: Record<Exclude<Layout, "identity">, string> = {
  entry:
    "for a Key Vault entry, the access policies of its vault that give access to it, or, in a vault that uses Azure roles, assignments of the built-in Key Vault roles that give access to it, on the entry, the vault, its resource group or the subscription.",
  resource:
    "role assignments made on this resource. Roles on its resource group or subscription also reach it but are not listed yet, and anyone holding a shared key has full access.",
};

function primary(detail: IdentityDetail): IdentitySummary | undefined {
  return detail.summaries.find((s) => s.presence === "present") ?? detail.summaries[0];
}

function unflagged(notRun: CheckNotRun[] | undefined): string {
  if (notRun === undefined) return "…";
  return notRun.length === 0 ? "Nothing flagged" : NOT_ALL_RUN;
}

function HeadingSeverity(props: { summary: IdentitySummary; notRun: CheckNotRun[] | undefined }) {
  const { summary } = props;
  const { severity, count } = summary.issues;
  if (summary.presence === "absent") return null;
  if (severity === "none") {
    return (
      <span className="sev low">
        <SeverityMark severity="none" className="mark" />
        {unflagged(props.notRun)}
      </span>
    );
  }
  return (
    <span className={`sev ${severity}`}>
      <SeverityMark severity={severity} className={`mark ${severity}`} />
      {severity[0]?.toUpperCase() + severity.slice(1)}: {count}{" "}
      {count === 1 ? "finding" : "findings"}
    </span>
  );
}

function Heading(props: {
  summary: IdentitySummary;
  source: string;
  notRun: CheckNotRun[] | undefined;
}) {
  const { summary } = props;
  const name = summary.display_name || summary.key;
  useDocumentTitle(name);
  return (
    <>
      <div className="crumbs">
        <Link to="/identities">All identities</Link> / {props.source}
      </div>
      <div className="d-title">
        <h1>{name}</h1>
        <HeadingSeverity summary={summary} notRun={props.notRun} />
      </div>
      <div className="d-sub">
        <SourceMark integration={integrationOfKind(summary.kind)} className="mark" />
        {kindLabel(summary.kind)} in {props.source}
        {summary.unverified ? (
          <span className="nm"> · some records not verified in the last scan</span>
        ) : null}
      </div>
      {summary.presence === "absent" ? (
        <p className="d-absent">No longer in the source. Ilune keeps its record and history.</p>
      ) : null}
    </>
  );
}

const presentOf = (list: ApiRecord[] | undefined, kind: string) =>
  (list ?? []).filter((r) => r.kind === kind && r.presence === "present");

function relationshipsOf(object: ObjectDetail | undefined) {
  const own = (summary: IdentitySummary) =>
    object?.records.find(
      (r) =>
        r.source_id === summary.source_id && (r.type === "identity" || r.type === "secret_entry"),
    );
  return {
    grantsOut: presentOf(object?.outgoing, "has_permission"),
    grantsIn: presentOf(object?.incoming, "has_permission"),
    trusts: presentOf(object?.outgoing, "federated_with").filter(
      (r) => relationshipOf(r).from.key !== "",
    ),
    unitOf: (summary: IdentitySummary) => own(summary)?.unit,
    contentOf: (summary: IdentitySummary) =>
      (own(summary)?.content ?? {}) as OverviewProps["content"],
  };
}
type Relationships = ReturnType<typeof relationshipsOf>;

interface PanelData {
  object: ReturnType<typeof useObjectDetail>;
  layout: Layout;
  detail: IdentityDetail;
  overview: OverviewProps;
  relationships: Relationships;
  coverage: GrantsCoverage | undefined;
  notRun: CheckNotRun[] | undefined;
  events: ReturnType<typeof useObjectEvents>;
}

/** Grants and trusts come from the object's relationships. Until those load, say so. */
function Unavailable({ object }: { object: PanelData["object"] }) {
  if (object.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not load this record's relationships: {object.error.message} Try again in a
        moment.
      </p>
    );
  }
  return <p className="nogap">Loading…</p>;
}

/**
 * Shows the access the server computed for an entry. If it computed none, it shows the grants
 * recorded on the entry itself, which come from its relationships.
 */
function EntryAccessPanel({ detail, relationships, overview, object }: PanelData) {
  const kind = overview.summary.kind;
  if (detail.effective_access === undefined) {
    if (!object.isSuccess) return <Unavailable object={object} />;
    return <AccessNotWorkedOut grants={relationships.grantsIn} entryKind={kind} />;
  }
  return (
    <EffectiveAccessTab
      effectiveAccess={entryAccess(detail.effective_access, kind)}
      rule={RULES.entry}
      inheritedUnread={detail.inherited_access_unread === true}
    />
  );
}

function AccessPanel(data: PanelData) {
  const { layout, relationships, object, coverage } = data;
  if (layout === "entry") return <EntryAccessPanel {...data} />;
  if (!object.isSuccess) return <Unavailable object={object} />;
  if (layout === "identity") {
    return <GrantsTab grants={relationships.grantsOut} coverage={coverage} />;
  }
  // Until the coverage loads, no grant does not mean that nothing lets anyone in.
  if (coverage === undefined && relationships.grantsIn.length === 0) {
    return <p className="nogap">Loading…</p>;
  }
  return (
    <EffectiveAccessTab
      effectiveAccess={resourceAccess(relationships.grantsIn)}
      rule={RULES.resource}
      coverage={coverage}
    />
  );
}

function OverviewPanel({ layout, overview, relationships }: PanelData) {
  if (layout === "entry") return <EntryOverview {...overview} />;
  if (layout === "resource") {
    return <ResourceOverview {...overview} effectiveAccess={relationships.grantsIn.length} />;
  }
  return <IdentityOverview {...overview} />;
}

const GRAPHS = { identity: identityGraph, entry: entryGraph, resource: resourceGraph };

function GraphPanel({ layout, detail, overview, relationships, object, notRun }: PanelData) {
  if (!object.isSuccess) return <Unavailable object={object} />;
  const graph = GRAPHS[layout]({
    summary: overview.summary,
    content: overview.content as Record<string, unknown>,
    source: overview.sourceName,
    owners: overview.owners,
    credentials: detail.credentials,
    trusts: relationships.trusts,
    grantsOut: relationships.grantsOut,
    grantsIn: relationships.grantsIn,
    effectiveAccess: detail.effective_access,
    findings: detail.findings,
    accessComplete: overview.accessComplete,
    notRun,
  });
  return <Lineage graph={graph} />;
}

const PANELS: Record<TabId, (data: PanelData) => ReactNode> = {
  overview: (data) => <OverviewPanel {...data} />,
  graph: (data) => <GraphPanel {...data} />,
  issues: ({ detail, overview, notRun }) => (
    <IssuesTab
      notRun={notRun}
      findings={detail.findings}
      absent={overview.summary.presence === "absent"}
      objectKey={detail.key}
    />
  ),
  credentials: ({ detail, relationships, object, overview }) =>
    object.isSuccess ? (
      <CredentialsTab
        credentials={detail.credentials}
        trusts={relationships.trusts}
        unverified={
          // A managed identity has no stored credential, whatever was read.
          overview.summary.unverified && overview.summary.kind !== "entra.managed_identity"
        }
      />
    ) : (
      <Unavailable object={object} />
    ),
  access: (data) => <AccessPanel {...data} />,
  history: ({ events }) => (
    <HistoryTab
      events={events.data?.pages.flatMap((page) => page.events)}
      loading={events.isPending}
      error={events.error}
      more={events.hasNextPage}
      loadingMore={events.isFetchingNextPage}
      onMore={() => void events.fetchNextPage()}
    />
  ),
};

/** A count in a tab's label. A count that may be short says so, and none is shown for none read. */
function tabCount(count: number | undefined, complete: boolean): string | undefined {
  if (count === undefined || (count === 0 && !complete)) return undefined;
  return complete ? String(count) : `at least ${count}`;
}

/** The number in each tab's label. */
function tabCounts({
  layout,
  detail,
  relationships,
  overview,
  object,
}: PanelData): Partial<Record<TabId, string | undefined>> {
  const access = layout === "identity" ? relationships.grantsOut.length : overview.effectiveAccess;
  const credentials = detail.credentials.length + relationships.trusts.length;
  // The trusts among the credentials come from the object.
  const allCredentials = object.isSuccess && !overview.summary.unverified;
  return {
    issues: tabCount(detail.findings.length, true),
    credentials: tabCount(credentials, allCredentials),
    access: tabCount(access, overview.accessComplete),
  };
}

function LoadProblem({ error }: { error: Error }) {
  const missing = error instanceof ApiError && error.status === 404;
  return (
    <div className="detail">
      <h1>{missing ? "Not found" : "Ilune could not load this record"}</h1>
      <p className="lede">
        {missing
          ? "Ilune holds no identity, stored entry or resource with this ID."
          : `${error.message} Try again in a moment.`}{" "}
        <Link to="/identities">Back to all identities</Link>
      </p>
    </div>
  );
}

function Tabs(props: {
  tabs: readonly TabId[];
  tab: TabId;
  counts: Partial<Record<TabId, string | undefined>>;
  onPick: (tab: TabId) => void;
}) {
  return (
    <div className="dtabs" role="tablist" aria-label="Parts of this record">
      {props.tabs.map((id) => (
        <button
          key={id}
          type="button"
          role="tab"
          aria-selected={id === props.tab}
          onClick={() => props.onPick(id)}
        >
          {TAB_LABELS[id]}
          {props.counts[id] === undefined ? "" : ` (${props.counts[id]})`}
        </button>
      ))}
    </div>
  );
}

/**
 * How many have access, and whether that is all of them. An entry's access is worked out by the
 * server, which says what it could not read. If it computed none, there is no count, never zero.
 */
function accessCount(
  layout: Layout,
  detail: IdentityDetail,
  relationships: Relationships,
  coverage: GrantsCoverage | undefined,
  /** False until the grants themselves have loaded, or if they could not. */
  loaded: boolean,
) {
  if (layout !== "entry") {
    return {
      effectiveAccess: relationships.grantsIn.length,
      accessComplete: loaded && coverage?.read === "all",
    };
  }
  return {
    // A grant known only from an earlier read may no longer hold, so it is not counted.
    effectiveAccess: detail.effective_access?.filter((access) => access.earlier_read !== true)
      .length,
    accessComplete: detail.inherited_access_unread !== true,
  };
}

function Detail(props: { id: string; detail: IdentityDetail; summary: IdentitySummary }) {
  const { id, detail, summary } = props;
  const [params, setParams] = useSearchParams();
  const owners = useOwners(id);
  const events = useObjectEvents(id);
  const object = useObjectDetail(id);
  const relationships = useMemo(() => relationshipsOf(object.data), [object.data]);
  const sources = useSources().data;
  const coverage = useGrantsCoverage(
    detail.summaries.map((each) => each.source_id),
    [...relationships.grantsOut, ...relationships.grantsIn],
    summary.kind,
  );
  const checks = useChecksNotRun();
  const notRun = checks(
    [summary, ...detail.summaries.filter((each) => each !== summary)],
    relationships.unitOf(summary),
  );
  const layout = layoutOf(summary.kind, summary.record_type);
  const tabs = TABS[layout];
  const tab = tabs.find((t) => t === params.get("tab")) ?? "overview";
  const goto = (next: string) =>
    setParams(next === "overview" ? {} : { tab: next }, { replace: true });
  const source = sources?.find((c) => c.id === summary.source_id)?.name ?? "its source";
  const overview: OverviewProps = {
    summary,
    content: relationships.contentOf(summary),
    owners: owners.data,
    ownersError: owners.error,
    credentials: detail.credentials,
    grants: relationships.grantsOut,
    ...accessCount(layout, detail, relationships, coverage, object.isSuccess),
    coverage,
    sourceName: source,
    onGoto: goto,
  };
  const data = { object, layout, detail, overview, relationships, coverage, notRun, events };
  return (
    <div className="detail">
      <Heading summary={summary} source={source} notRun={notRun} />
      <Tabs tabs={tabs} tab={tab} counts={tabCounts(data)} onPick={goto} />
      <div role="tabpanel" aria-label={TAB_LABELS[tab]}>
        {PANELS[tab](data)}
      </div>
    </div>
  );
}

/** The page of one identity, secret-store entry or resource. */
export function IdentityPage() {
  const id = useParams()["id"] ?? "";
  const detail = useIdentityDetail(id);
  if (detail.isPending) return <div className="detail">Loading…</div>;
  if (detail.isError) return <LoadProblem error={detail.error} />;
  const summary = primary(detail.data);
  if (summary === undefined) return <LoadProblem error={new ApiError(404, undefined)} />;
  return <Detail id={id} detail={detail.data} summary={summary} />;
}
