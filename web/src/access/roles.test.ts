import { describe, expect, it } from "vitest";

import { type OperationId, type Role, allows } from "@/access/roles";

const CALLERS: [string, Role | undefined][] = [
  ["pending", undefined],
  ["viewer", "viewer"],
  ["operator", "operator"],
  ["administrator", "administrator"],
];

function whoMay(operation: OperationId): Record<string, boolean> {
  return Object.fromEntries(CALLERS.map(([name, role]) => [name, allows(role, operation)]));
}

describe("allows", () => {
  it.each<[OperationId, string[]]>([
    ["getMe", ["pending", "viewer", "operator", "administrator"]],
    ["claimBootstrap", ["pending", "viewer", "operator", "administrator"]],
    ["listIdentities", ["viewer", "operator", "administrator"]],
    ["requestScan", ["operator", "administrator"]],
    ["listUsers", ["administrator"]],
  ])("%s is open to %j", (operation, permitted) => {
    const expected = Object.fromEntries(CALLERS.map(([name]) => [name, permitted.includes(name)]));
    expect(whoMay(operation)).toEqual(expected);
  });
});
