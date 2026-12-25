import type { ReactNode } from "react";

/**
 * `bad` is red, for a high severity issue. `warn` is orange, for a medium one. Undefined means
 * nothing is flagged.
 */
export type Tone = "bad" | "warn" | undefined;

export interface GraphNode {
  id: string;
  /** What the node is, such as "Owner" or "Client secret". */
  kind: string;
  value: string;
  /** One more fact, such as an expiry date or the role that gives access. */
  sub?: string | undefined;
  tone?: Tone;
  /** For something missing or not recorded. The box has a dashed border. */
  dashed?: boolean | undefined;
  /** A short tag on the box, such as "Expired". */
  flag?: string | undefined;
  icon: ReactNode;
  /** What the details drawer shows when the node is selected. */
  details: ReactNode;
  /** A page to open for this node, such as an owned identity's own page. */
  href?: string | undefined;
}

/**
 * A titled group of boxes. `direction` says how they relate to the record in the middle:
 * - "in" boxes act on it, such as an owner, a credential or a grantee
 * - "out" boxes are what it acts on, such as its grants
 * - "none" boxes reach it only through links
 * Arrows run from who acts to what they act on.
 */
export interface GraphGroup {
  id: string;
  title: string;
  direction: "in" | "out" | "none";
  nodes: GraphNode[];
}

/** A wire between two boxes that are not the record, such as an identity and what it reaches. */
export interface GraphLink {
  from: string;
  to: string;
  tone?: Tone;
}

export interface Graph {
  self: GraphNode;
  /** Facts under the record's own box. */
  facts: { label: string; value: string }[];
  /** Columns from left to right. Each is the record's own column or a stack of groups. */
  columns: ("self" | GraphGroup[])[];
  links: GraphLink[];
}

/** Columns show this many nodes before "Show more". */
export const COLUMN_LIMIT = 5;

export function groupsOf(graph: Graph): GraphGroup[] {
  return graph.columns.flatMap((column) => (column === "self" ? [] : column));
}

/** The two ends of a wire to the record. The arrow always ends at what is acted on. */
export function wireEnds(group: GraphGroup, nodeId: string): [string, string] {
  return group.direction === "in" ? [nodeId, "self"] : ["self", nodeId];
}

/**
 * The boxes that light up when one node is traced: that node, the record and anything linked to
 * the node. Tracing the record lights everything.
 */
export function traced(graph: Graph, id: string): Set<string> {
  const on = new Set([id, "self"]);
  if (id === "self") {
    for (const group of groupsOf(graph)) for (const node of group.nodes) on.add(node.id);
    return on;
  }
  for (const link of graph.links) {
    if (link.from === id) on.add(link.to);
    if (link.to === id) on.add(link.from);
  }
  return on;
}
