import { useCallback } from "react";

import type { IdentitySummary, Integration, SourceHealth } from "@/identities/queries";
import { layoutOf } from "@/identities/vocabulary";
import {
  type GrantGap,
  KINDS_WITHOUT_GRANTS,
  type Loaded,
  grantGaps,
  useLoaded,
} from "@/identity/grantCoverage";
import {
  type Aim,
  COVERAGE_NOT_LOADED,
  areaReason,
  readsUse,
  unknownUseReason,
  usageReadCompletely,
} from "@/identity/lastUse";
import type { Owner } from "@/identity/queries";
import { areasOf } from "@/sources/coverage";

/** A check that no finding can come from, because Ilune lacks what it looks at. */
export interface CheckNotRun {
  label: string;
  reason: string;
}

const USE = "Whether it was used in the last 90 days";
const PRIVILEGED = "Whether it is privileged and unused";
const THIRD_PARTY = "Whether it is a third-party app with privileged access";
const AIM = "To run this check";

const UNKNOWN: CheckNotRun[] = [{ label: "Which checks could run", reason: COVERAGE_NOT_LOADED }];

const join = (reasons: string[]) => [...new Set(reasons)].join(" ");

function gapReasons(gaps: GrantGap[]): string[] {
  return gaps.flatMap(({ integration, health, units }) => {
    const areas = areasOf(health, integration);
    return areas
      .filter((area) => units.includes(area.id))
      .map((area) => areaReason(area, areas, integration, AIM));
  });
}

interface Identity {
  summary: IdentitySummary;
  checks: Set<string>;
  /** Whether what Ilune read of its use is enough for the checks to judge it. */
  useJudged: boolean;
  /** Why the use checks could not judge it. Undefined if they could or no scan records use. */
  useGap: string | undefined;
  grantReasons: string[];
}

/** It is privileged and unused only if both hold, so either half being false settles it. */
function privilegedSettled({ summary, checks, useJudged, grantReasons }: Identity): boolean {
  if (checks.has("privileged_stale")) return true;
  if (useJudged && !checks.has("stale")) return true;
  return summary.grants.privileged === 0 && grantReasons.length === 0;
}

function privilegedCheck(identity: Identity): CheckNotRun[] {
  if (privilegedSettled(identity)) return [];
  const { summary, useGap, grantReasons } = identity;
  // A counted grant makes the use the open half. With the use judged, no finding came of the
  // count, so it may be from an area never read completely, which the checks leave out.
  const counted = summary.grants.privileged > 0 && useGap !== undefined;
  const reasons = [...(counted ? [] : grantReasons), ...(useGap === undefined ? [] : [useGap])];
  return reasons.length === 0 ? [] : [{ label: PRIVILEGED, reason: join(reasons) }];
}

function thirdPartyCheck({ summary, checks, grantReasons }: Identity): CheckNotRun[] {
  const open = summary.origin === "third_party" && !checks.has("external_privileged");
  if (!open || grantReasons.length === 0) return [];
  return [{ label: THIRD_PARTY, reason: join(grantReasons) }];
}

/**
 * A recent use and a stale finding stand by themselves. An older use from an area that was never
 * read completely is left out by the checks, so it settles nothing.
 */
function isUseJudged(
  summaries: IdentitySummary[],
  checks: Set<string>,
  health: SourceHealth,
  integration: Integration,
): boolean {
  if (checks.has("stale") || summaries.some((each) => each.use === "recent")) return true;
  const known = summaries.some((each) => each.usage.known);
  return known && usageReadCompletely(health, integration);
}

/** What the coverage says of an identity. Undefined if Ilune cannot tell. */
function describe(summaries: IdentitySummary[], loaded: Loaded) {
  const [summary] = summaries as [IdentitySummary];
  const source = loaded.sources.find((each) => each.id === summary.source_id);
  const health = loaded.health.find((each) => each.id === summary.source_id);
  const integration = loaded.integrations.find((each) => each.id === source?.integration);
  const own = summaries.map((each) => each.source_id);
  // A kind that holds no grants must not turn unknown over another source's grant areas.
  const gaps = KINDS_WITHOUT_GRANTS.has(summary.kind) ? [] : grantGaps(loaded, own, []);
  if (health === undefined || integration === undefined || gaps === undefined) return undefined;
  const checks = new Set(summaries.flatMap((each) => each.issues.checks));
  const reads = readsUse(summary.kind, integration);
  const useJudged = isUseJudged(summaries, checks, health, integration);
  const identity: Identity = {
    summary,
    checks,
    useJudged,
    useGap: reads && !useJudged ? unknownUseReason(health, integration, AIM) : undefined,
    grantReasons: gapReasons(gaps),
  };
  return { identity, reads };
}

export function accountUnreadReason(account: string, aim: Aim): string {
  return `Ilune did not read whether ${account} is enabled. ${aim}, grant User.Read.All.`;
}

/**
 * Whether an owner is a person from Entra ID whose account state no scan read. An owner that an
 * Operator assigned, or one in the people list, has no `ref_kind` and is always a person.
 */
export function isAccountUnread({
  key,
  ref_kind,
  account_state,
}: Pick<Owner, "key" | "account_state"> & Partial<Pick<Owner, "ref_kind">>): boolean {
  const human = ref_kind === undefined || ref_kind === "human";
  return human && account_state === undefined && key.startsWith("entra-object:");
}

/**
 * The owner check flags an identity whose human owners are all disabled or deleted. One enabled
 * owner settles it. Otherwise an owner without a state leaves it open. Only Entra ID says who is
 * a human owner and whether the account is enabled.
 */
function ownerCheck(summaries: IdentitySummary[]): CheckNotRun[] {
  const [summary] = summaries as [IdentitySummary];
  const flagged = summaries.some((each) => each.issues.checks.includes("owner_disabled"));
  if (flagged || !summary.kind.startsWith("entra.")) return [];
  const humans = summaries
    .flatMap((each) => each.owners)
    .filter((owner) => owner.ref_kind === "human");
  const enabled = humans.some((owner) => owner.account_state === "enabled");
  if (enabled || humans.every((owner) => owner.account_state !== undefined)) return [];
  const reason = accountUnreadReason("the owner's account", AIM);
  return [{ label: "Whether an owner's account is disabled", reason }];
}

function identityChecks(summaries: IdentitySummary[], loaded: Loaded): CheckNotRun[] {
  const described = describe(summaries, loaded);
  if (described === undefined) return UNKNOWN;
  const { identity, reads } = described;
  const { summary, useGap } = identity;
  const use = useGap === undefined ? [] : [{ label: USE, reason: useGap }];
  const own = [...use, ...ownerCheck(summaries)];
  if (KINDS_WITHOUT_GRANTS.has(summary.kind)) return own;
  return [...own, ...(reads ? privilegedCheck(identity) : []), ...thirdPartyCheck(identity)];
}

/** A record the latest scan did not verify had none of its checks run again. */
function unverifiedChecks(
  summary: IdentitySummary,
  loaded: Loaded,
  unit: string | undefined,
): CheckNotRun[] {
  const health = loaded.health.find((each) => each.id === summary.source_id);
  const integration = loaded.integrations.find((each) => each.id === health?.integration);
  const areas = areasOf(health, integration);
  const area = areas.find((each) => each.id === unit?.split("/")[0] && !each.read);
  const reason =
    area === undefined || integration === undefined
      ? "The last scan did not verify this record."
      : areaReason(area, areas, integration, AIM);
  return [{ label: "Whether anything changed since the last complete scan", reason }];
}

/**
 * The checks that did not run on an identity. The first summary is the one shown. `unit` is its
 * record's coverage unit, where the page knows it. An absent record is not checked at all.
 */
function checksNotRun(
  summaries: IdentitySummary[],
  loaded: Loaded | "failed",
  unit?: string,
): CheckNotRun[] {
  const [summary] = summaries;
  if (summary === undefined || !dependsOnCoverage(summary)) return [];
  if (loaded === "failed") return UNKNOWN;
  if (summary.unverified) return unverifiedChecks(summary, loaded, unit);
  return identityChecks(summaries, loaded);
}

/** A verified stored entry or resource has no check that the coverage decides. */
function dependsOnCoverage(summary: IdentitySummary): boolean {
  if (summary.presence === "absent") return false;
  return summary.unverified || layoutOf(summary.kind, summary.record_type) === "identity";
}

/** Undefined while the coverage loads. */
export function useChecksNotRun() {
  const loaded = useLoaded();
  return useCallback(
    (summaries: IdentitySummary[], unit?: string): CheckNotRun[] | undefined => {
      if (loaded !== undefined) return checksNotRun(summaries, loaded, unit);
      const [summary] = summaries;
      return summary !== undefined && dependsOnCoverage(summary) ? undefined : [];
    },
    [loaded],
  );
}
