import type { Integration, Source, SourceHealth } from "@/identities/queries";
import { useHealth, useIntegrations, useSources } from "@/identities/queries";
import type { GrantsCoverage } from "@/identity/AccessTabs";
import type { ApiRecord } from "@/identity/queries";
import { unreadGrantAreas } from "@/sources/coverage";
import { areaList } from "@/sources/vocabulary";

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
export function useGrantsCoverage(own: string[], grants: ApiRecord[]): GrantsCoverage | undefined {
  const sources = useSources();
  const health = useHealth();
  const integrations = useIntegrations();
  if (sources.data !== undefined && health.data !== undefined && integrations.data !== undefined) {
    return coverageOf(sources.data, health.data.sources, integrations.data, { own, grants });
  }
  const failed = [sources, health, integrations].some((query) => query.isError);
  return failed ? { read: "unknown" } : undefined;
}
