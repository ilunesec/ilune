/** The problems of the setup form's fields, which the page shows before it sends anything. */

export type Field = "name" | "clientId" | "tenantId" | "subscriptions";
export type Values = Record<Field, string>;

/** The names that a scanner's ilune.yaml takes as a source's key. */
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const GUID = /^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const EXAMPLE = "00000000-0000-0000-0000-000000000000";

export const isGuid = (value: string) => GUID.test(value);
export const isSourceName = (name: string) => NAME.test(name);

function nameProblem(name: string): string | undefined {
  if (name === "") return "Enter a source name.";
  if (isSourceName(name)) return undefined;
  return (
    "Use only letters, numbers, hyphens, dots and underscores, and start with a letter or a " +
    "number."
  );
}

function guidProblem(value: string, what: string, more = ""): string | undefined {
  if (value === "") return `Enter the ${what}.`;
  if (GUID.test(value)) return undefined;
  return `Enter a valid ${what}, such as ${EXAMPLE}.${more}`;
}

/** A comma-separated list of subscription IDs. It may be empty. */
function subscriptionsProblem(list: string): string | undefined {
  const items = list.split(",").map((item) => item.trim());
  if (items.every((item) => item === "" || GUID.test(item))) return undefined;
  return "Enter valid subscription IDs, separated by commas.";
}

/** The values are trimmed already. A field without a problem is left out. */
export function checkFields(values: Values): Partial<Values> {
  const found = {
    name: nameProblem(values.name),
    clientId: guidProblem(values.clientId, "application (client) ID"),
    tenantId: guidProblem(
      values.tenantId,
      "directory (tenant) ID",
      " A domain name is not accepted.",
    ),
    subscriptions: subscriptionsProblem(values.subscriptions),
  };
  return Object.fromEntries(Object.entries(found).filter(([, problem]) => problem !== undefined));
}
