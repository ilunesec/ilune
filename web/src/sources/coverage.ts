import type { components } from "@/api/schema";
import { PERMISSION_NOTES, RUN_STATES, areaList } from "@/sources/vocabulary";

type SourceHealth = components["schemas"]["SourceHealth"];
type Integration = components["schemas"]["Integration"];

/** The fields of a scan run that both the health and a report's coverage have. */
interface Run {
  state: string;
  finished_at?: string | undefined;
}

/** Only these run states say which areas were read. */
const FINISHED = new Set(["complete", "complete_with_warnings", "partial"]);

/** Whether the run finished in a state that says what it read. */
function isFinished(run: Run): boolean {
  return run.finished_at !== undefined && FINISHED.has(run.state);
}

export function hasFinished(health: SourceHealth | undefined): boolean {
  const run = health?.latest_run;
  return run !== undefined && isFinished(run);
}

/** Undefined unless the latest scan finished in a state that says what it read. */
export function finishedAt(health: SourceHealth | undefined): string | undefined {
  return hasFinished(health) ? health?.latest_run?.finished_at : undefined;
}

/** True if the latest scan left an area unread because the scanner could not sign in. */
export function signInFailing(health: SourceHealth): boolean {
  return health.units_not_complete.some((unit) => unit.reason === "sign_in_failed");
}

/** One area of a source as the control plane last saw it read (SourceHealth.areas). */
export interface Area {
  id: string;
  /** True if the last scan that covered the area read every instance of it completely. */
  read: boolean;
  /** True if any scan has covered it. An area never covered is not read yet. */
  covered: boolean;
  /**
   * Why it was not read, such as one reason for each Azure subscription. Empty if it was read,
   * was never covered or the scan gave no reason.
   */
  reasons: string[];
}

/**
 * The integration's areas, and any area a scan covered that is missing from that list, so none
 * is dropped. An area is read only if the control plane says a scan read it completely. That may
 * be an earlier scan than the latest.
 */
export function areasOf(
  health: SourceHealth | undefined,
  integration: Integration | undefined,
): Area[] {
  const covered = new Map((health?.areas ?? []).map((area) => [area.area, area]));
  const ids = new Set([...(integration?.units ?? []).map((unit) => unit.id), ...covered.keys()]);
  return [...ids].map((id) => {
    const area = covered.get(id);
    return area === undefined
      ? { id, read: false, covered: false, reasons: [] }
      : { id, read: area.read, covered: true, reasons: area.reasons };
  });
}

/** The Azure areas with one unit for each key vault, such as "secrets/kv-payments". */
const VAULT_AREAS = new Set(["secrets", "keys", "certificates"]);

const isKeyVaultArea = (integration: string, area: string) =>
  integration === "azure" && VAULT_AREAS.has(area);

/**
 * The permissions of an area that no read area needs too. A permission that one area was read
 * with is granted, so it is not the missing one. If several are left, the scan does not say which
 * of them is missing. A key vault area takes a role or an access policy, so reading one does not
 * show which of the two is granted.
 */
function missingPermissions(area: string, integration: Integration, read: Set<string>): string[] {
  const shown = integration.units.filter(
    (unit) => read.has(unit.id) && !isKeyVaultArea(integration.id, unit.id),
  );
  const granted = new Set(shown.flatMap((unit) => unit.permissions));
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

/** What to grant to have an unread area read, if a missing permission left it unread. */
export function permissionFix(
  unread: Area,
  areas: Area[],
  integration: Integration,
  aim: Aim,
): string | undefined {
  if (!unread.reasons.includes("permission_missing")) return undefined;
  const read = new Set(areas.filter((area) => area.read).map((area) => area.id));
  const missing = missingPermissions(unread.id, integration, read);
  if (missing.length === 0) return undefined;
  return isKeyVaultArea(integration.id, unread.id) ? either(missing, aim) : grant(missing, aim);
}

/** A key vault takes a role or an access policy, by how it is set up, and not both. */
function either(permissions: string[], aim: Aim): string {
  return `${aim}, Ilune needs ${permissions.join(" or ")}, depending on the key vault.`;
}

/** Reasons that a vault's role assignment or firewall can explain. */
const ACCESS_REASONS = new Set(["permission_missing", "unreachable"]);

/**
 * The key vaults that the latest scan did not read completely, and whether access to one of them
 * is worth checking.
 */
export function unreadVaults(health: SourceHealth): { names: string[]; checkAccess: boolean } {
  const names = new Set<string>();
  let checkAccess = false;
  for (const { unit, reason = "" } of health.units_not_complete) {
    const [area = "", vault] = unit.split("/");
    if (!isKeyVaultArea(health.integration, area) || vault === undefined) continue;
    names.add(vault);
    checkAccess ||= ACCESS_REASONS.has(reason);
  }
  return { names: [...names], checkAccess };
}

/** The record types whose expiry the credential checks read. */
const EXPIRING = new Set(["credential", "secret_entry"]);

type Unit = Integration["units"][number];

const holdsExpiring = (unit: Unit) => unit.produces.some((type) => EXPIRING.has(type));

/**
 * Whether an area reads grants. The integrations list gives the record types of an area but not
 * its relationships. So an area that produces only relationships reads grants. An area that also
 * produces identities, such as Entra ID applications, reads links like owners and federated
 * credentials.
 */
const holdsGrants = (unit: Unit) =>
  unit.produces.length > 0 && unit.produces.every((type) => type === "relationship");

/**
 * The integration's areas that hold such records and that no scan has read completely. Undefined
 * if Ilune does not know the integration's areas.
 */
function unreadAreasHolding(
  health: SourceHealth,
  integration: Integration | undefined,
  holds: (unit: Unit) => boolean,
): string[] | undefined {
  if (integration === undefined) return undefined;
  const read = new Set(health.areas.filter((area) => area.read).map((area) => area.area));
  const holding = integration.units.filter(holds);
  return [...new Set(holding.map((unit) => unit.id))].filter((id) => !read.has(id));
}

/**
 * The unread areas that hold credentials or secret-store entries. Counts may miss records from
 * them.
 */
export function unreadCredentialAreas(
  health: SourceHealth,
  integration: Integration | undefined,
): string[] | undefined {
  return unreadAreasHolding(health, integration, holdsExpiring);
}

/** The unread areas that read grants. An identity's access list may miss grants from them. */
export function unreadGrantAreas(
  health: SourceHealth,
  integration: Integration | undefined,
): string[] | undefined {
  return unreadAreasHolding(health, integration, holdsGrants);
}

/**
 * Says why the latest scan tells nothing about what it read, or undefined if it does. A scan
 * that failed or has not finished read nothing Ilune can count on.
 */
export function runGap(run: Run | undefined): string | undefined {
  if (run === undefined) return "not scanned yet";
  if (isFinished(run)) return undefined;
  return `latest scan ${(RUN_STATES[run.state]?.text ?? run.state).toLowerCase()}`;
}

/** The areas of held units such as "applications/tenant", each once. */
export function heldAreas(held: string[]): string[] {
  return [...new Set(held.map((unit) => unit.split("/")[0] ?? unit))];
}

/**
 * The deletion threshold held removals in these areas. What is gone from the source still shows
 * as present until a scan applies them.
 */
export function heldGap(integration: string, held: string[]): string | undefined {
  if (held.length === 0) return undefined;
  return `${areaList(integration, heldAreas(held))}: removals held by the deletion threshold`;
}

/** Joins the reasons into one line. Undefined if there are none. */
export function joinGaps(parts: (string | undefined)[]): string | undefined {
  const given = parts.filter((part) => part !== undefined);
  return given.length === 0 ? undefined : given.join("; ");
}
