import type { Me } from "@/api/client";
import type { Person, User } from "@/access/queries";

/** Ilune records a person in this form: user:<issuer>#<subject>. */
function actorOf(person: Person): string {
  return `user:${personKey(person)}`;
}

/** Identifies a person by issuer and subject together. */
export function personKey(person: Person): string {
  return `${person.issuer}#${person.subject}`;
}

/** Indexes people by the actor string Ilune records, to look up names. */
export function byActor(users: readonly User[]): ReadonlyMap<string, User> {
  return new Map(users.map((user) => [actorOf(user), user]));
}

/** How a person signs in: with a local account or through a single sign-on provider. */
export function signsInWith(user: User): string {
  if (user.local) return "Local account";
  const provider = user.sign_in_provider?.name;
  return provider === undefined ? "Single sign-on" : `Single sign-on (${provider})`;
}

export function isMe(me: Me, person: Person): boolean {
  return me.kind === "user" && me.issuer === person.issuer && me.subject === person.subject;
}

/** Whether the actor string names the signed-in person. */
export function isMyActor(me: Me, actor: string): boolean {
  const { issuer, subject } = me;
  if (issuer === undefined || subject === undefined) return false;
  return actor === actorOf({ issuer, subject });
}

/** The prefixes of actors that are not people. */
const NOT_PEOPLE: readonly [string, string][] = [
  ["api_token:", "An API token"],
  ["system:", "Ilune"],
];

/**
 * Puts an actor string into words. A person who is not in the list was deleted or is past the
 * list's limit.
 */
export function actorName(actor: string, people: ReadonlyMap<string, User>, me: Me): string {
  if (actor === "bootstrap") return "Bootstrap claim";
  const other = NOT_PEOPLE.find(([prefix]) => actor.startsWith(prefix));
  if (other !== undefined) return other[1];
  if (!actor.startsWith("user:")) return actor;
  const person = people.get(actor);
  if (person === undefined) return "A person not listed here";
  return isMe(me, person) ? "You" : person.name;
}
