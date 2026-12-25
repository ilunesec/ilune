import { describe, expect, it } from "vitest";

import { operationRoles, renderModule } from "./roles.ts";

const contract = (operation: Record<string, unknown>) => ({
  paths: { "/things": { parameters: [], get: operation } },
});

describe("operationRoles", () => {
  it("maps each operation to its least role", () => {
    const roles = operationRoles({
      paths: {
        "/me": { get: { operationId: "getMe", "x-ilune-role": "signed-in" } },
        "/users": {
          summary: "not an operation",
          get: { operationId: "listUsers", "x-ilune-role": "administrator" },
          post: { operationId: "createUser", "x-ilune-role": "administrator" },
        },
      },
    });
    expect(Object.fromEntries(roles)).toEqual({
      getMe: "signed-in",
      listUsers: "administrator",
      createUser: "administrator",
    });
  });

  it("refuses an operation without a role", () => {
    expect(() => operationRoles(contract({ operationId: "listThings" }))).toThrow(
      "GET /things (listThings) has no x-ilune-role",
    );
  });

  it("refuses a role it does not know", () => {
    expect(() =>
      operationRoles(contract({ operationId: "listThings", "x-ilune-role": "owner" })),
    ).toThrow("has no x-ilune-role");
  });

  it("refuses an operation without an ID", () => {
    expect(() => operationRoles(contract({ "x-ilune-role": "viewer" }))).toThrow(
      "GET /things has no operationId",
    );
  });

  it("refuses a document without paths", () => {
    expect(() => operationRoles({ openapi: "3.0.3" })).toThrow("no paths");
  });
});

describe("renderModule", () => {
  it("sorts operations so the output is stable", () => {
    const source = renderModule(
      new Map([
        ["listUsers", "administrator"],
        ["getMe", "signed-in"],
      ]),
    );
    expect(source.indexOf("getMe")).toBeLessThan(source.indexOf("listUsers"));
    expect(source).toContain('  listUsers: "administrator",');
  });
});
