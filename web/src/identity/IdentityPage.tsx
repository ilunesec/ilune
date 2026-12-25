import { type ReactNode, useMemo } from "react";
import { Link, useParams, useSearchParams } from "react-router";

import { ApiError } from "@/api/client";
import type { IdentitySummary, Integration, Source, SourceHealth } from "@/identities/queries";
import { useHealth, useIntegrations, useSources } from "@/identities/queries";
import { type Layout, integrationOfKind, kindLabel, layoutOf } from "@/identities/vocabulary";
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
import { unreadGrantAreas } from "@/sources/coverage";
import { areaList } from "@/sources/vocabulary";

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

function HeadingSeverity({ summary }: { summary: IdentitySummary }) {
  const { severity, count } = summary.issues;
  if (summary.presence === "absent") return null;
  if (severity === "none") {
    return (
      <span className="sev low">
        <SeverityMark severity="none" className="mark" />
        Nothing flagged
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

function Heading(props: { summary: IdentitySummary; source: string }) {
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
        <HeadingSeverity summary={summary} />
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
  return {
    grantsOut: presentOf(object?.outgoing, "has_permission"),
    grantsIn: presentOf(object?.incoming, "has_permission"),
    trusts: presentOf(object?.outgoing, "federated_with").filter(
      (r) => relationshipOf(r).from.key !== "",
    ),
    contentOf: (summary: IdentitySummary) =>
      (object?.records.find(
        (r) =>
          r.source_id === summary.source_id && (r.type === "identity" || r.type === "secret_entry"),
      )?.content ?? {}) as OverviewProps["content"],
  };
}
type Relationships = ReturnType<typeof relationshipsOf>;

interface PanelData {
  object: ReturnType<typeof useObjectDetail>;
  layout: Layout;
  detail: IdentityDetail;
  overview: OverviewProps;
  relationships: Relationships;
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

/**
 * Only this tab needs the health and integrations, which hold every source's coverage, so the
 * other tabs do not wait for them.
 */
function IdentityGrants({ grants, detail }: { grants: ApiRecord[]; detail: IdentityDetail }) {
  const own = detail.summaries.map((summary) => summary.source_id);
  const coverage = useGrantsCoverage(own, grants);
  return <GrantsTab grants={grants} coverage={coverage} />;
}

function AccessPanel(data: PanelData) {
  const { layout, relationships, object } = data;
  if (layout === "entry") return <EntryAccessPanel {...data} />;
  if (!object.isSuccess) return <Unavailable object={object} />;
  if (layout === "identity") {
    return <IdentityGrants grants={relationships.grantsOut} detail={data.detail} />;
  }
  return (
    <EffectiveAccessTab
      effectiveAccess={resourceAccess(relationships.grantsIn)}
      rule={RULES.resource}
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

function GraphPanel({ layout, detail, overview, relationships, object }: PanelData) {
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
  });
  return <Lineage graph={graph} />;
}

const PANELS: Record<TabId, (data: PanelData) => ReactNode> = {
  overview: (data) => <OverviewPanel {...data} />,
  graph: (data) => <GraphPanel {...data} />,
  issues: ({ detail, overview }) => (
    <IssuesTab
      findings={detail.findings}
      absent={overview.summary.presence === "absent"}
      objectKey={detail.key}
    />
  ),
  credentials: ({ detail, relationships, object }) =>
    object.isSuccess ? (
      <CredentialsTab credentials={detail.credentials} trusts={relationships.trusts} />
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

/** The number in each tab's label. */
function tabCounts(
  layout: Layout,
  detail: IdentityDetail,
  relationships: Relationships,
  effectiveAccess: number | undefined,
) {
  return {
    issues: detail.findings.length,
    credentials: detail.credentials.length + relationships.trusts.length,
    access: layout === "identity" ? relationships.grantsOut.length : effectiveAccess,
  } as Partial<Record<TabId, number>>;
}

/**
 * The sources whose scans may record the identity's grants. These are its own sources, the
 * sources of the grants shown and any other source of the same tenant. Another integration, such
 * as Azure's role assignments, may grant to the identity without recording anything else about
 * it.
 */
function grantSources(sources: Source[], own: string[], grants: ApiRecord[]) {
  const ids = new Set([...own, ...grants.map((grant) => grant.source_id)]);
  const tenants = new Set(sources.filter((source) => ids.has(source.id)).map(tenantOf));
  tenants.delete(undefined);
  return {
    sources: sources.filter((source) => ids.has(source.id) || tenants.has(tenantOf(source))),
    // A source missing from the list, such as a deleted one, has coverage that Ilune cannot read.
    missing: [...ids].some((id) => !sources.some((source) => source.id === id)),
  };
}

/** The integrations accept a tenant ID in either case and key records in lower case. */
const tenantOf = (source: Source) => source.config["tenant_id"]?.toLowerCase();

/** The areas of a source that may hold grants and that no scan read completely, or unknown. */
function sourceGap(
  source: Source,
  health: SourceHealth[],
  integrations: Integration[],
): { unknown: true } | { unread: string } | undefined {
  const entry = health.find((candidate) => candidate.id === source.id);
  if (entry === undefined) return { unknown: true };
  const integration = integrations.find((candidate) => candidate.id === source.integration);
  const unread = unreadGrantAreas(entry, integration);
  if (unread === undefined) return { unknown: true };
  if (unread.length === 0) return undefined;
  return { unread: `${areaList(source.integration, unread)} in ${source.name}` };
}

function coverageOf(
  sources: Source[],
  health: SourceHealth[],
  integrations: Integration[],
  grantsOf: { own: string[]; grants: ApiRecord[] },
): GrantsCoverage {
  const relevant = grantSources(sources, grantsOf.own, grantsOf.grants);
  const gaps = relevant.sources.map((source) => sourceGap(source, health, integrations));
  if (relevant.missing || gaps.some((gap) => gap !== undefined && "unknown" in gap)) {
    return { read: "unknown" };
  }
  const unread = gaps.flatMap((gap) => (gap !== undefined && "unread" in gap ? [gap.unread] : []));
  return unread.length === 0 ? { read: "all" } : { read: "some", unread: unread.join("; ") };
}

/**
 * Whether the areas that may hold the identity's grants were read completely. Undefined while
 * the sources, health and integrations load. A source missing from the health, or an integration
 * Ilune does not know, makes it unknown, never read.
 */
function useGrantsCoverage(own: string[], grants: ApiRecord[]): GrantsCoverage | undefined {
  const sources = useSources();
  const health = useHealth();
  const integrations = useIntegrations();
  if (sources.data !== undefined && health.data !== undefined && integrations.data !== undefined) {
    return coverageOf(sources.data, health.data.sources, integrations.data, { own, grants });
  }
  const failed = [sources, health, integrations].some((query) => query.isError);
  return failed ? { read: "unknown" } : undefined;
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
  counts: Partial<Record<TabId, number>>;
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

function Detail(props: { id: string; detail: IdentityDetail; summary: IdentitySummary }) {
  const { id, detail, summary } = props;
  const [params, setParams] = useSearchParams();
  const owners = useOwners(id);
  const events = useObjectEvents(id);
  const object = useObjectDetail(id);
  const relationships = useMemo(() => relationshipsOf(object.data), [object.data]);
  const sources = useSources().data;
  const layout = layoutOf(summary.kind, summary.record_type);
  const tabs = TABS[layout];
  const tab = tabs.find((t) => t === params.get("tab")) ?? "overview";
  const goto = (next: string) =>
    setParams(next === "overview" ? {} : { tab: next }, { replace: true });
  const source = sources?.find((c) => c.id === summary.source_id)?.name ?? "its source";
  // If Ilune did not compute an entry's effective access, it has no count. It never shows zero.
  const effectiveAccess =
    layout === "entry" ? detail.effective_access?.length : relationships.grantsIn.length;
  const overview: OverviewProps = {
    summary,
    content: relationships.contentOf(summary),
    owners: owners.data,
    ownersError: owners.error,
    credentials: detail.credentials,
    grants: relationships.grantsOut,
    effectiveAccess,
    sourceName: source,
    onGoto: goto,
  };
  return (
    <div className="detail">
      <Heading summary={summary} source={source} />
      <Tabs
        tabs={tabs}
        tab={tab}
        counts={tabCounts(layout, detail, relationships, effectiveAccess)}
        onPick={goto}
      />
      <div role="tabpanel" aria-label={TAB_LABELS[tab]}>
        {PANELS[tab]({ object, layout, detail, overview, relationships, events })}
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
