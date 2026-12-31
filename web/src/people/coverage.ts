import type { IdentitySummary } from "@/identities/queries";
import type { GrantsCoverage } from "@/identity/AccessTabs";
import { useChecksNotRun } from "@/identity/checksNotRun";
import { COVERAGE_NOT_LOADED } from "@/identity/lastUse";
import {
  KINDS_WITHOUT_GRANTS,
  type Loaded,
  useGrantsCoverage,
  useLoaded,
} from "@/identity/grantCoverage";
import { areasOf } from "@/sources/coverage";

/**
 * Whether the areas behind these identities' sources that list identities were all read, or
 * false if Ilune cannot tell. An unread one may hold more that the person owns.
 */
function identitiesRead(loaded: Loaded | "failed", owned: IdentitySummary[]): boolean {
  if (loaded === "failed") return false;
  return owned.every((identity) => {
    const health = loaded.health.find((each) => each.id === identity.source_id);
    const integration = loaded.integrations.find((each) => each.id === health?.integration);
    if (integration === undefined) return false;
    const listing = new Set(
      integration.units.filter((u) => u.produces.includes("identity")).map((u) => u.id),
    );
    return areasOf(health, integration).every((area) => area.read || !listing.has(area.id));
  });
}

/** The sources of the identities that can hold grants. */
function grantSourceIds(owned: IdentitySummary[] | undefined): string[] {
  const holders = (owned ?? []).filter((each) => !KINDS_WITHOUT_GRANTS.has(each.kind));
  return holders.map((each) => each.source_id);
}

const allRun = (owned: IdentitySummary[], checks: ReturnType<typeof useChecksNotRun>) =>
  owned.every((each) => checks([each])?.length === 0);

/** Which of a person's numbers are complete, and why their reach may not be. */
export interface PersonCoverage {
  identities: boolean;
  findings: boolean;
  privileged: boolean;
  /** Undefined if every grant area of what they own was read. */
  grantGap: string | undefined;
}

function grantGap(grants: GrantsCoverage): string | undefined {
  if (grants.read === "all") return undefined;
  return grants.read === "some" ? `Not read completely: ${grants.unread}.` : COVERAGE_NOT_LOADED;
}

/**
 * Undefined while what they own or the coverage loads. `total` counts every identity they own,
 * which may be more than `owned` holds.
 */
export function usePersonCoverage(
  owned: IdentitySummary[] | undefined,
  total: number | undefined,
): PersonCoverage | undefined {
  const loaded = useLoaded();
  const checks = useChecksNotRun();
  const grants = useGrantsCoverage(grantSourceIds(owned), [], "");
  if (owned === undefined || loaded === undefined || grants === undefined) return undefined;
  const identities = identitiesRead(loaded, owned);
  const allListed = (total ?? owned.length) <= owned.length;
  return {
    identities,
    findings: identities && allListed && allRun(owned, checks),
    privileged: identities && grants.read === "all",
    grantGap: grantGap(grants),
  };
}
