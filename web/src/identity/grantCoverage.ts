import { useMemo } from "react";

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
 * it. A resource gets no grant from the rest of its tenant, such as an Entra ID role on a
 * storage account, so it asks for its own sources only.
 */
function grantSources(sources: Source[], own: string[], grants: ApiRecord[], tenantWide = true) {
  const ids = new Set([...own, ...grants.map((grant) => grant.source_id)]);
  return {
    sources: tenantWide
      ? tenantSources(sources, ids)
      : sources.filter((source) => ids.has(source.id)),
    // A source missing from the list, such as a deleted one, has coverage that Ilune cannot read.
    missing: [...ids].some((id) => !sources.some((source) => source.id === id)),
  };
}

/** These sources and the others of their tenants. */
export function tenantSources(sources: Source[], ids: Set<string>): Source[] {
  const tenants = new Set(sources.filter((source) => ids.has(source.id)).map(tenantOf));
  tenants.delete(undefined);
  return sources.filter((source) => ids.has(source.id) || tenants.has(tenantOf(source)));
}

/** The integrations accept a tenant ID in either case and key records in lower case. */
const tenantOf = (source: Source) => source.config["tenant_id"]?.toLowerCase();

/** App registrations and blueprints hold no grants. Their service principals do. */
export const KINDS_WITHOUT_GRANTS = new Set(["entra.application", "entra.agent_blueprint"]);

/** The sources, their health and their integrations, once all three have loaded. */
export interface Loaded {
  sources: Source[];
  health: SourceHealth[];
  integrations: Integration[];
}

/** A source with areas that may hold grants and that no scan read completely. */
export interface GrantGap {
  source: Source;
  integration: Integration;
  health: SourceHealth;
  units: string[];
}

/**
 * The gaps in the grant areas of the sources that may record an identity's grants. Undefined if
 * a source is missing from the health or has an integration Ilune does not know.
 */
export function grantGaps(
  loaded: Loaded,
  own: string[],
  grants: ApiRecord[],
  tenantWide?: boolean,
): GrantGap[] | undefined {
  const relevant = grantSources(loaded.sources, own, grants, tenantWide);
  if (relevant.missing) return undefined;
  const gaps: GrantGap[] = [];
  for (const source of relevant.sources) {
    const health = loaded.health.find((candidate) => candidate.id === source.id);
    const integration = loaded.integrations.find((each) => each.id === source.integration);
    if (health === undefined || integration === undefined) return undefined;
    const units = unreadGrantAreas(health, integration) ?? [];
    if (units.length > 0) gaps.push({ source, integration, health, units });
  }
  return gaps;
}

function coverageOf(
  loaded: Loaded,
  own: string[],
  grants: ApiRecord[],
  tenantWide: boolean,
): GrantsCoverage {
  const gaps = grantGaps(loaded, own, grants, tenantWide);
  if (gaps === undefined) return { read: "unknown" };
  const unread = gaps.map(
    ({ source, units }) => `${areaList(source.integration, units)} in ${source.name}`,
  );
  return unread.length === 0 ? { read: "all" } : { read: "some", unread: unread.join("; ") };
}

/** The sheets as one value: "failed" if any failed, undefined while any loads. */
export function useLoaded(): Loaded | "failed" | undefined {
  const sources = useSources();
  const health = useHealth();
  const integrations = useIntegrations();
  const failed = [sources, health, integrations].some((query) => query.isError);
  return useMemo(() => {
    if (sources.data && health.data && integrations.data) {
      return {
        sources: sources.data,
        health: health.data.sources,
        integrations: integrations.data,
      };
    }
    return failed ? "failed" : undefined;
  }, [sources.data, health.data, integrations.data, failed]);
}

/**
 * Whether the areas that may hold the grants of a record of this kind were read completely.
 * Undefined while the sources, health and integrations load. A source missing from the health,
 * or an integration Ilune does not know, makes it unknown, never read.
 */
export function useGrantsCoverage(
  own: string[],
  grants: ApiRecord[],
  kind: string,
): GrantsCoverage | undefined {
  const loaded = useLoaded();
  if (KINDS_WITHOUT_GRANTS.has(kind) && grants.length === 0) return { read: "all" };
  if (loaded === undefined) return undefined;
  if (loaded === "failed") return { read: "unknown" };
  return coverageOf(loaded, own, grants, kind !== "azure.storage_account");
}
