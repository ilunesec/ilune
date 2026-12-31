import type { ReactNode } from "react";

import { daysAgo } from "@/identities/format";
import {
  type IdentitySummary,
  type Integration,
  type SourceHealth,
  useHealth,
  useIntegrations,
} from "@/identities/queries";
import {
  integrationLabel,
  integrationOfKind,
  kindInSentence,
  kindLabel,
} from "@/identities/vocabulary";
import { type Area, areasOf } from "@/sources/coverage";
import { PERMISSION_NOTES, areaLabel, reasonText } from "@/sources/vocabulary";

export const COVERAGE_NOT_LOADED = "Ilune could not load which areas were read.";

/**
 * No scan records a use for these kinds, whatever it is allowed to read. Entra ID records
 * sign-ins for service principals only, and the GitHub and GitLab usage areas record the use of
 * tokens, not of the identity.
 */
const KINDS_WITHOUT_USE = new Set([
  "entra.application",
  "entra.agent_blueprint",
  "entra.agent_user",
  "github.app_installation",
  "gitlab.machine_user",
]);

/** Why a kind never has a last use, or undefined if a scan may record one. */
function kindWithoutUse(kind: string): string | undefined {
  if (!KINDS_WITHOUT_USE.has(kind)) return undefined;
  // A kind without a plain name would read as its code.
  const kinds = kindLabel(kind) === kind ? "this kind of identity" : `${kindInSentence(kind)}s`;
  return `Ilune does not read last use for ${kinds}.`;
}

/**
 * The permissions of an area that no read area needs too. A permission that one area was read
 * with is granted, so it is not the missing one.
 */
function missingPermissions(area: string, integration: Integration, read: Set<string>): string[] {
  const granted = new Set(
    integration.units.filter((unit) => read.has(unit.id)).flatMap((unit) => unit.permissions),
  );
  const needed = integration.units.find((unit) => unit.id === area)?.permissions ?? [];
  return needed.filter((permission) => !granted.has(permission));
}

/** What the reader wants: to see a fact, or to have a check run. Starts the advice. */
type Aim = "To see this" | "To run this check";

function grant(permissions: string[], aim: Aim): string {
  const notes = permissions.flatMap((permission) => PERMISSION_NOTES[permission] ?? []);
  return [`${aim}, grant ${permissions.join(" and ")}.`, ...notes].join(" ");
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
  return `${aim}, the tenant needs Microsoft Entra ID P1 or P2.`;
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

/** The areas that record the use of identities. Credentials have an area of their own. */
function usageAreas(integration: Integration): Set<string> {
  return new Set(
    integration.units
      .filter((unit) => unit.produces.includes("usage") && unit.id !== "credential_activity")
      .map((unit) => unit.id),
  );
}

/** Whether a scan can record the use of this kind of identity. */
export function readsUse(kind: string, integration: Integration): boolean {
  return !KINDS_WITHOUT_USE.has(kind) && usageAreas(integration).size > 0;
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
    return `Ilune does not read last use from ${integrationLabel(integration.id)}.`;
  }
  const areas = areasOf(health, integration);
  const unread = areas.find((area) => usage.has(area.id) && !area.read);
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

/** For a store or a stored entry, whose use no integration reads. */
export function notReadFrom(summary: IdentitySummary): string {
  const source = integrationLabel(integrationOfKind(summary.kind));
  return `last use unknown: Ilune does not read it from ${source}`;
}
