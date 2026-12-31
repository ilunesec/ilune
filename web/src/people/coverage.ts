import type { IdentitySummary } from "@/identities/queries";
import type { GrantsCoverage } from "@/identity/AccessTabs";
import { useChecksNotRun } from "@/identity/checksNotRun";
import { COVERAGE_NOT_LOADED } from "@/identity/lastUse";
import {
  KINDS_WITHOUT_GRANTS,
  type Loaded,
  tenantSources,
  useGrantsCoverage,
  useLoaded,
} from "@/identity/grantCoverage";
import { areasOf } from "@/sources/coverage";

/** Whether every area of this source that lists identities was read. False if unknown. */
function sourceListed(loaded: Loaded, id: string): boolean {
  const health = loaded.health.find((each) => each.id === id);
  const integration = loaded.integrations.find((each) => each.id === health?.integration);
  if (integration === undefined) return false;
  const listing = new Set(
    integration.units.filter((u) => u.produces.includes("identity")).map((u) => u.id),
  );
  return areasOf(health, integration).every((area) => area.read || !listing.has(area.id));
}

/**
 * Whether every identity they own could be listed: in the sources of those listed, in the rest of
 * their tenants, and in every source if none is listed. An unread area may hold more of them.
 */
function identitiesRead(loaded: Loaded | "failed", owned: IdentitySummary[]): boolean {
  if (loaded === "failed") return false;
  const ids = new Set(owned.map((each) => each.source_id));
  const sources = ids.size === 0 ? loaded.sources : tenantSources(loaded.sources, ids);
  return [...ids, ...sources.map((each) => each.id)].every((id) => sourceListed(loaded, id));
}

/** The sources of the identities that can hold grants. */
function grantSourceIds(owned: IdentitySummary[] | undefined): string[] {
  const holders = (owned ?? []).filter((each) => !KINDS_WITHOUT_GRANTS.has(each.kind));
  return holders.map((each) => each.source_id);
}

/** An identity already counted as high or medium cannot add to that count. */
const allRun = (owned: IdentitySummary[], checks: ReturnType<typeof useChecksNotRun>) =>
  owned.every(
    (each) =>
      each.issues.severity === "high" ||
      each.issues.severity === "medium" ||
      checks([each])?.length === 0,
  );

/** Which of a person's numbers are complete, and why their reach may not be. */
export interface PersonCoverage {
  identities: boolean;
  findings: boolean;
  privileged: boolean;
  /** Why they may reach more than the graph shows. Undefined if Ilune read it all. */
  reachGap: string | undefined;
}

/** For what they own that did not load: every number may be short. */
const NOT_LOADED: PersonCoverage = {
  identities: false,
  findings: false,
  privileged: false,
  reachGap: undefined,
};

function reachGap(grants: GrantsCoverage, identities: boolean): string | undefined {
  if (grants.read === "some") return `Not read completely: ${grants.unread}.`;
  if (grants.read === "unknown") return COVERAGE_NOT_LOADED;
  return identities ? undefined : "Not every area that lists identities was read completely.";
}

/** What `GET /identities` answers about what a person owns. */
interface Owned {
  identities: IdentitySummary[];
  /** Every identity they own, which may be more than `identities` holds. */
  total?: number | undefined;
}

function coverageOfOwned(
  { identities: listed, total = listed.length }: Owned,
  loaded: Loaded | "failed",
  grants: GrantsCoverage,
  checks: ReturnType<typeof useChecksNotRun>,
): PersonCoverage {
  const read = identitiesRead(loaded, listed);
  const all = read && total <= listed.length;
  return {
    identities: all,
    findings: all && allRun(listed, checks),
    privileged: all && grants.read === "all",
    reachGap: reachGap(grants, read),
  };
}

/** Undefined while what they own or the coverage loads. */
export function usePersonCoverage(owned: {
  data: Owned | undefined;
  isError: boolean;
}): PersonCoverage | undefined {
  const loaded = useLoaded();
  const checks = useChecksNotRun();
  const grants = useGrantsCoverage(grantSourceIds(owned.data?.identities), [], "");
  if (owned.isError) return NOT_LOADED;
  if (owned.data === undefined || loaded === undefined || grants === undefined) return undefined;
  return coverageOfOwned(owned.data, loaded, grants, checks);
}
