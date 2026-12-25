import { describe, expect, it } from "vitest";

import { actorName, byActor } from "@/access/actors";

const me = { kind: "user" as const, name: "Grace", issuer: "https://i.test", subject: "grace" };
const people = byActor([
  { issuer: "https://i.test", subject: "grace", name: "Grace", local: false },
  { issuer: "https://i.test", subject: "tom", name: "Tom", local: true },
]);

describe("actorName", () => {
  it.each([
    ["bootstrap", "Bootstrap claim"],
    ["api_token:77777777-7777-4777-8777-777777777777", "An API token"],
    ["system:scheduler", "Ilune"],
    ["user:https://i.test#grace", "You"],
    ["user:https://i.test#tom", "Tom"],
    ["user:https://i.test#gone", "A person not listed here"],
    ["something-else", "something-else"],
  ])("names %s as %s", (actor, name) => {
    expect(actorName(actor, people, me)).toBe(name);
  });

  it("does not call another person You when an API token is signed in", () => {
    const token = { kind: "api_token" as const, name: "export", issuer: "https://i.test" };
    expect(actorName("user:https://i.test#grace", people, { ...token, subject: "grace" })).toBe(
      "Grace",
    );
  });
});
