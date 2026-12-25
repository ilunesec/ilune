import type { paths } from "@/api/schema";
import {
  CHECK_ORDER,
  type CheckId,
  OWNER_STATES,
  type OwnerState,
  RECORD_TYPES,
  type RecordType,
  USE_STATES,
  type UseState,
} from "@/identities/vocabulary";

export type ListQuery = NonNullable<paths["/identities"]["get"]["parameters"]["query"]>;
export type Sort = NonNullable<ListQuery["sort"]>;
export type Order = NonNullable<ListQuery["order"]>;
export type SeverityFilter = "high" | "medium" | "low" | "none";
export type Presence = "present" | "absent";

/** The list's filters. They have the API's names, so the URL carries them unchanged. */
export interface Filters {
  source_id: string[];
  record_type: RecordType[];
  severity: SeverityFilter[];
  check: CheckId[];
  owner_state: OwnerState[];
  use: UseState[];
  presence: Presence[];
  unverified: boolean;
  q: string;
  /** An identity or entry kind, such as entra.application. The API takes only one. */
  kind: string;
  /** A person's key. Only the records they own are listed. */
  owner: string;
}

const SORTS: readonly Sort[] = ["attention", "name", "source", "type", "owner", "last_used"];
const SEVERITIES: readonly SeverityFilter[] = ["high", "medium", "low", "none"];
const PRESENCES: readonly Presence[] = ["present", "absent"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The filters that can have several values, in the order the legend and sentence list them. */
const LIST_KEYS = [
  "source_id",
  "record_type",
  "severity",
  "check",
  "owner_state",
  "use",
  "presence",
] as const;
export type ListKey = (typeof LIST_KEYS)[number];

const ALLOWED: Record<ListKey, (value: string) => boolean> = {
  source_id: (value) => UUID.test(value),
  record_type: (value) => RECORD_TYPES.some(([id]) => id === value),
  severity: (value) => (SEVERITIES as readonly string[]).includes(value),
  check: (value) => (CHECK_ORDER as readonly string[]).includes(value),
  owner_state: (value) => OWNER_STATES.some(([id]) => id === value),
  use: (value) => USE_STATES.some(([id]) => id === value),
  presence: (value) => (PRESENCES as readonly string[]).includes(value),
};

/** Reads the filters from a URL, dropping values the API would refuse. */
export function readFilters(params: URLSearchParams): Filters {
  const list = <K extends ListKey>(key: K) =>
    [...new Set(params.getAll(key).filter(ALLOWED[key]))] as Filters[K];
  return {
    // The API takes at most 100 sources.
    source_id: list("source_id").slice(0, 100),
    record_type: list("record_type"),
    severity: list("severity"),
    check: list("check"),
    owner_state: list("owner_state"),
    use: list("use"),
    presence: list("presence"),
    unverified: params.get("unverified") === "true",
    q: (params.get("q") ?? "").slice(0, 200),
    kind: (params.get("kind") ?? "").slice(0, 200),
    owner: (params.get("owner") ?? "").slice(0, 1024),
  };
}

export interface Ordering {
  sort: Sort;
  order: Order;
}

/**
 * By default, attention puts the worst first and last use the newest first. The rest sort A to
 * Z.
 */
export function defaultOrder(sort: Sort): Order {
  return sort === "attention" || sort === "last_used" ? "desc" : "asc";
}

export function readOrdering(params: URLSearchParams): Ordering {
  const raw = params.get("sort");
  const sort = SORTS.find((candidate) => candidate === raw) ?? "attention";
  const order = params.get("order");
  return { sort, order: order === "asc" || order === "desc" ? order : defaultOrder(sort) };
}

/** Each of these filters holds one string. It goes into the URL only if set. */
const TEXT_KEYS = ["q", "kind", "owner"] as const;

/** Writes filters and ordering back to URL parameters, leaving defaults out. */
export function writeParams(filters: Filters, ordering: Ordering): URLSearchParams {
  const params = new URLSearchParams();
  for (const key of LIST_KEYS) for (const value of filters[key]) params.append(key, value);
  if (filters.unverified) params.set("unverified", "true");
  for (const key of TEXT_KEYS) if (filters[key] !== "") params.set(key, filters[key]);
  if (ordering.sort !== "attention") params.set("sort", ordering.sort);
  if (ordering.order !== defaultOrder(ordering.sort)) params.set("order", ordering.order);
  return params;
}

/** The API query for these filters. An empty list means no filter. */
export function toQuery(filters: Filters): ListQuery {
  const query: Record<string, unknown> = {};
  for (const key of LIST_KEYS) if (filters[key].length > 0) query[key] = filters[key];
  if (filters.unverified) query["unverified"] = true;
  if (filters.q.trim() !== "") query["q"] = filters.q.trim();
  if (filters.kind !== "") query["kind"] = filters.kind;
  if (filters.owner !== "") query["owner"] = filters.owner;
  return query as ListQuery;
}

export function toggle<K extends ListKey>(
  filters: Filters,
  key: K,
  value: Filters[K][number],
): Filters {
  const current = filters[key] as string[];
  const next = current.includes(value) ? current.filter((v) => v !== value) : [...current, value];
  return { ...filters, [key]: next };
}

export function hasFilters(filters: Filters): boolean {
  return (
    LIST_KEYS.some((key) => filters[key].length > 0) ||
    filters.unverified ||
    filters.q !== "" ||
    filters.kind !== "" ||
    filters.owner !== ""
  );
}

export const NO_FILTERS: Filters = readFilters(new URLSearchParams());
