import type { ReactNode } from "react";

import { daysAgo } from "@/identities/format";
import {
  type IdentitySummary,
  type Integration,
  type SourceHealth,
  useHealth,
  useIntegrations,
} from "@/identities/queries";
import { integrationOfKind, kindInSentence } from "@/identities/vocabulary";
import { type Area, areasOf } from "@/sources/coverage";
import { PERMISSION_NOTES, SIGN_IN_LICENCE, areaLabel, reasonText } from "@/sources/vocabulary";

export const COVERAGE_NOT_LOADED = "Ilune could not load which areas were read.";

/**
 * Entra ID records a sign-in for each service principal. No scan records one for these kinds,
 * whatever it is allowed to read.
 */
const KINDS_WITHOUT_USE = new Set([
  "entra.application",
  "entra.agent_blueprint",
  "entra.agent_user",
]);

/** Areas that read the use of credentials, which says nothing about the identity that holds them. */
const CREDENTIAL_USE_AREAS = new Set(["credential_activity", "token_usage"]);

/** Why a kind never has a last use, or undefined if a scan may record one. */
function kindWithoutUse(kind: string): string | undefined {
  if (!KINDS_WITHOUT_USE.has(kind)) return undefined;
  return `Ilune does not read last use for ${kindInSentence(kind)}s.`;
}

/**
 * The permissions of an area that no read area needs too. A permission that one area was read
 * with is granted, so it is not the missing one. If several are left, the scan does not say which
 * of them is missing.
 */
function missingPermissions(area: string, integration: Integration, read: Set<string>): string[] {
  const granted = new Set(
    integration.units.filter((unit) => read.has(unit.id)).flatMap((unit) => unit.permissions),
  );
  const needed = integration.units.find((unit) => unit.id === area)?.permissions ?? [];
  return needed.filter((permission) => !granted.has(permission));
}

/** What the reader wants: to see a fact, or to have a check run. Starts the advice. */
export type Aim = "To see this" | "To run this check";

function grant(permissions: string[], aim: Aim): string {
  const notes = permissions.flatMap((permission) => PERMISSION_NOTES[permission] ?? []);
  const names = permissions.join(" and ");
  const ask =
    permissions.length === 1
      ? `${aim}, grant ${names}.`
      : `${aim}, Ilune needs ${names}. Grant the ones that are missing.`;
  return [ask, ...notes].join(" ");
}

/** What the reader can do to have an unread area read, if a permission or licence decides it. */
function fixFor(
  unread: Area,
  areas: Area[],
  integration: Integration,
  aim: Aim,
): string | undefined {
  if (unread.reasons.includes("permission_missing")) {
    const read = new Set(areas.filter((area) => area.read).map((area) => area.id));
    const missing = missingPermissions(unread.id, integration, read);
    if (missing.length > 0) return grant(missing, aim);
  }
  if (!unread.reasons.includes("licence_required")) return undefined;
  return `${aim}, the tenant needs ${SIGN_IN_LICENCE}.`;
}

function notRead(name: string, reason: string | undefined): string {
  return reason === undefined
    ? `${name} was not read.`
    : `${name} was not read. ${reasonText(reason)}`;
}

/** Why an area was not read and what to do about it, from its coverage. */
export function areaReason(area: Area, areas: Area[], integration: Integration, aim: Aim): string {
  const name = areaLabel(integration.id, area.id);
  if (!area.covered) return `No scan has read ${name.toLowerCase()} yet.`;
  return fixFor(area, areas, integration, aim) ?? notRead(name, area.reasons[0]);
}

/** The areas that record the use of identities, not of the credentials they hold. */
function usageAreas(integration: Integration): Set<string> {
  return new Set(
    integration.units
      .filter((unit) => unit.produces.includes("usage") && !CREDENTIAL_USE_AREAS.has(unit.id))
      .map((unit) => unit.id),
  );
}

/** Whether a scan can record the use of this kind of identity. */
export function readsUse(kind: string, integration: Integration): boolean {
  return !KINDS_WITHOUT_USE.has(kind) && usageAreas(integration).size > 0;
}

function unreadUsageArea(areas: Area[], usage: Set<string>): Area | undefined {
  return areas.find((area) => usage.has(area.id) && !area.read);
}

/**
 * Whether every area that records the use of identities was read completely. The checks judge a
 * use only from such an area.
 */
export function usageReadCompletely(health: SourceHealth, integration: Integration): boolean {
  return unreadUsageArea(areasOf(health, integration), usageAreas(integration)) === undefined;
}

/**
 * Why a source's scans left an identity's last use unknown. It only says what the coverage and
 * the integration's areas show.
 */
export function unknownUseReason(
  health: SourceHealth,
  integration: Integration,
  aim: Aim = "To see this",
): string {
  const usage = usageAreas(integration);
  if (usage.size === 0) {
    return `Ilune does not read last use from ${integration.display_name}.`;
  }
  const areas = areasOf(health, integration);
  const unread = unreadUsageArea(areas, usage);
  if (unread === undefined) {
    return usage.has("sign_in_activity")
      ? "The sign-in report has no entry for it."
      : "The scan recorded no use for it.";
  }
  return areaReason(unread, areas, integration, aim);
}

/** Reads the coverage, so only a page whose reason depends on it asks for it. */
function CoverageReason({ summary }: { summary: IdentitySummary }) {
  const health = useHealth();
  const integrations = useIntegrations();
  if (health.isError || integrations.isError) return COVERAGE_NOT_LOADED;
  if (health.data === undefined || integrations.data === undefined) return null;
  const source = health.data.sources.find((each) => each.id === summary.source_id);
  const integration = integrations.data.find((each) => each.id === source?.integration);
  if (source === undefined || integration === undefined) return COVERAGE_NOT_LOADED;
  return unknownUseReason(source, integration);
}

export function lastUsedText(summary: IdentitySummary): string {
  if (!summary.usage.known) return "Unknown";
  const last = summary.usage.last_used_at;
  return last === undefined ? "No use in window" : daysAgo(last);
}

/** The reason under an unknown last use. */
export function lastUseNote(summary: IdentitySummary): ReactNode {
  if (summary.usage.known) return undefined;
  return kindWithoutUse(summary.kind) ?? <CoverageReason summary={summary} />;
}

/** The last use of a store or a stored entry. Azure reports none for either. */
export function entryUse(summary: IdentitySummary): string {
  if (summary.usage.known) return `last used: ${lastUsedText(summary)}`;
  return integrationOfKind(summary.kind) === "azure"
    ? "last use unknown: Ilune does not read it from Azure"
    : "last use unknown";
}
