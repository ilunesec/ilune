import { actorName } from "@/access/actors";
import type { AuditEvent } from "@/access/audit";
import type { User } from "@/access/queries";
import { ROLE_LABELS, type Role } from "@/access/roles";
import type { Me } from "@/api/client";

/**
 * The data used to name the people, tokens, sources and scanners in an event. Any list may not
 * have loaded yet.
 */
export interface Names {
  people: ReadonlyMap<string, User>;
  /** Names by ID. */
  tokens: ReadonlyMap<string, string>;
  sources: ReadonlyMap<string, string>;
  scanners: ReadonlyMap<string, string>;
  me: Me;
}

/** The list a name comes from, so that a cell can say it is loading or unknown. */
export type Source = "people" | "tokens" | "sources" | "scanners" | undefined;

/** What an event acted on. `source` is the list the name comes from. */
export interface Target {
  name: string;
  source: Source;
  /** Recorded in the event itself, such as a role change, so it shows while a list loads. */
  suffix: string;
}

/** What each action did, in words. An action Ilune adds later shows its own code instead. */
const ACTIONS: Readonly<Record<string, string>> = {
  "access.denied": "Made a request Ilune refused",
  "bootstrap.claimed": "Claimed the first Administrator account",
  "api_token.created": "Created an API token",
  "api_token.revoked": "Revoked a token",
  "api_token.expired_presented": "Used an expired token",
  "api_token.revoked_presented": "Used a revoked token",
  "scanner.added": "Added a scanner",
  "scanner.changed": "Changed a scanner",
  "scanner.retired": "Retired a scanner",
  "scanner.scans_requested": "Asked a scanner for scans",
  "scan.requested": "Requested a scan",
  "scan.request_cancelled": "Cancelled a scan request",
  // The scheduler only asks the scanners for a scan. A scanner starts it later.
  "scan.scheduled": "Requested a scheduled scan",
  "scan.uploaded": "Uploaded a scan",
  "source.created": "Added a source",
  "source.changed": "Changed a source",
  "source.deleted": "Deleted a source",
  "source.purge_requested": "Asked to purge a deleted source",
  "source.purged": "Purged a deleted source",
  "source.schedule_set": "Set a scan schedule",
  "report.downloaded": "Downloaded a report",
  "inventory.bulk_read": "Read the inventory in bulk",
  "owner.assigned": "Assigned an owner",
  "owner.removed": "Removed an owner",
  "user.role_set": "Changed a role",
  "user.role_removed": "Removed a role",
  "user.local_account_created": "Created a local account",
  "user.password_reset": "Reset a password",
  "user.mfa_reset": "Reset an authenticator",
  "user.disabled": "Disabled a local account",
  // Recorded only if Dex did not fully lock the account, so the text must not say it is locked.
  "user.locked": "Tried to lock a local account",
  "user.deleted": "Deleted a person",
  "user.renamed": "Changed their name",
  "user.password_changed": "Changed their password",
  "user.own_mfa_reset": "Reset their own authenticator",
  "signin.provider.created": "Added a sign-in provider",
  "signin.provider.updated": "Changed a sign-in provider",
  "signin.provider.deleted": "Removed a sign-in provider",
};

function text(event: AuditEvent, key: string): string | undefined {
  const value = event.detail[key];
  return typeof value === "string" && value !== "" ? value : undefined;
}

function roleLabel(value: string | undefined): string | undefined {
  return value !== undefined && value in ROLE_LABELS ? ROLE_LABELS[value as Role] : undefined;
}

/** A first role reads as given, not changed. */
export function whatOf(event: AuditEvent): string {
  if (event.action === "user.role_set" && text(event, "previous") === undefined) {
    return "Gave a role";
  }
  // A refused scheduled scan is one the scheduler did not start, for example because the source was
  // busy.
  if (event.action === "scan.scheduled" && event.outcome !== "succeeded") {
    return "Skipped a scheduled scan";
  }
  if (event.action === "api_token.created" && text(event, "scope") === "scanner") {
    return "Created a scanner token";
  }
  return ACTIONS[event.action] ?? event.action;
}

/** The list that names an actor or a target, if any. */
export function sourceOf(name: string): Source {
  if (name.startsWith("user:")) return "people";
  if (name.startsWith("api_token:")) return "tokens";
  return undefined;
}

/** Puts the actor into words. An empty actor reads as Unknown, never as blank. */
export function whoOf(actor: string, names: Names): string {
  if (actor === "") return "Unknown";
  if (actor.startsWith("api_token:")) {
    return names.tokens.get(actor.slice("api_token:".length)) ?? "A token not listed here";
  }
  if (actor.startsWith("system:")) return `Ilune (${actor.slice("system:".length)})`;
  return actorName(actor, names.people, names.me);
}

/** The role change shown after a person's name, with the earlier role. */
function suffixOf(event: AuditEvent): string {
  const previous = roleLabel(text(event, "previous"));
  if (event.action === "user.role_removed") {
    return previous === undefined ? "" : `: was ${previous}`;
  }
  if (event.action !== "user.role_set") return "";
  const next = roleLabel(text(event, "role"));
  if (next === undefined) return "";
  return previous === undefined ? `: ${next}` : `: ${previous} to ${next}`;
}

/** The target's name from the event itself, which needs no list. */
function namedIn(event: AuditEvent): string | undefined {
  // Only a scheduled scan records its source by name. Other events record the source's ID.
  return (
    text(event, "name") ?? (event.action === "scan.scheduled" ? text(event, "source") : undefined)
  );
}

/**
 * Looks up a name by ID. A name that is found is shown even if its list failed to load. A
 * missing one waits for the list, so a failed list reads as unknown and not as unlisted.
 */
function listed(
  list: { names: ReadonlyMap<string, string>; source: Source },
  id: string,
  what: string,
): Pick<Target, "name" | "source"> {
  const name = list.names.get(id);
  if (name !== undefined) return { name, source: undefined };
  return { name: `A ${what} not listed here`, source: list.source };
}

/** Names the target from a list, using the ID the event records. */
function fromList(event: AuditEvent, names: Names): Target | undefined {
  const { action, target } = event;
  const at = (found: Pick<Target, "name" | "source">): Target => ({
    ...found,
    suffix: suffixOf(event),
  });
  if (action.startsWith("user.") && target !== "") {
    return at({ name: whoOf(`user:${target}`, names), source: "people" });
  }
  if (action.startsWith("api_token.") && target !== "") {
    return at(listed({ names: names.tokens, source: "tokens" }, target, "token"));
  }
  if (action.startsWith("scanner.") && target !== "") {
    return at(listed({ names: names.scanners, source: "scanners" }, target, "scanner"));
  }
  const source = sourceIdOf(event);
  if (source === undefined) return undefined;
  return at(listed({ names: names.sources, source: "sources" }, source, "source"));
}

/** The ID of the source an event acted on, if the event records one. */
function sourceIdOf(event: AuditEvent): string | undefined {
  if (event.action === "scan.uploaded" || event.action === "scan.request_cancelled") {
    return text(event, "source");
  }
  const onSource = event.action.startsWith("source.") || event.action === "scan.requested";
  return onSource && event.target !== "" ? event.target : undefined;
}

/** Returns undefined if the event names no target. */
export function targetOf(event: AuditEvent, names: Names): Target | undefined {
  const named = namedIn(event);
  if (named !== undefined) return { name: named, source: undefined, suffix: suffixOf(event) };
  const found = fromList(event, names);
  if (found !== undefined) return found;
  if (event.action.startsWith("owner.")) {
    // The object and owner are recorded by their keys, which say more than the object's ID.
    const owner = text(event, "owner");
    const name = text(event, "object") ?? event.target;
    return { name, source: undefined, suffix: owner === undefined ? "" : `: ${owner}` };
  }
  return event.target === "" ? undefined : { name: event.target, source: undefined, suffix: "" };
}

/**
 * Extra text about how an event ended: the reason, and what Dex did not do. A refused request
 * records no reason. The role, the token's scope or a rule of the request handler may have
 * refused it, so the log does not guess.
 */
export function notesOf(event: AuditEvent): string[] {
  const notes = [text(event, "reason")];
  if (event.detail["password_locked"] === false) notes.push("Password not locked");
  if (event.detail["sessions_ended"] === false) notes.push("Open sessions not ended");
  return notes.filter((note) => note !== undefined);
}
