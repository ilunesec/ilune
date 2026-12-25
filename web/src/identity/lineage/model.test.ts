import { describe, expect, it } from "vitest";

import { type Graph, type GraphGroup, traced, wireEnds } from "@/identity/lineage/model";

const node = (id: string) => ({ id, kind: "k", value: id, icon: null, details: null });
const group = (direction: "in" | "out" | "none", ids: string[]): GraphGroup => ({
  id: direction,
  title: direction,
  direction,
  nodes: ids.map(node),
});

describe("lineage wires", () => {
  it("points from who acts to what they act on", () => {
    expect(wireEnds(group("in", ["o0"]), "o0")).toEqual(["o0", "self"]);
    expect(wireEnds(group("out", ["g0"]), "g0")).toEqual(["self", "g0"]);
  });

  it("lights a linked node's partner as well", () => {
    const graph: Graph = {
      self: node("self"),
      facts: [],
      columns: ["self", [group("out", ["i0", "i1"])], [group("none", ["r0"])]],
      links: [{ from: "i1", to: "r0" }],
    };
    expect([...traced(graph, "r0")].toSorted()).toEqual(["i1", "r0", "self"]);
    expect([...traced(graph, "i0")].toSorted()).toEqual(["i0", "self"]);
  });

  it("lights a node with the record, and the record with every node", () => {
    const graph: Graph = {
      self: node("self"),
      facts: [],
      columns: [[group("in", ["o0", "c0"])], "self", [group("out", ["g0"])]],
      links: [],
    };
    expect([...traced(graph, "c0")].toSorted()).toEqual(["c0", "self"]);
    expect([...traced(graph, "self")].toSorted()).toEqual(["c0", "g0", "o0", "self"]);
  });
});
