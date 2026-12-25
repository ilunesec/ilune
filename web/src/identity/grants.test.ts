import { describe, expect, it } from "vitest";

import { grantName } from "@/identity/AccessTabs";

const rel = (attributes: Record<string, unknown>) => ({
  from: { key: "f" },
  to: { key: "t" },
  attributes,
});

describe("what a grant gives", () => {
  it("names a role, a delegated grant's scopes, or a policy's permissions for the entry's kind", () => {
    expect(grantName(rel({ grant: { key: "r", display_name: "Reader" } }))).toBe("Reader");
    expect(grantName(rel({ scopes: ["Mail.Read", "User.Read"] }))).toBe(
      "Delegated: Mail.Read User.Read",
    );
    const policy = rel({
      grant_kind: "policy",
      secret_permissions: ["list"],
      key_permissions: ["unwrapkey"],
    });
    expect(grantName(policy, "azure.key_vault_secret")).toBe("Access policy: secrets list");
    expect(grantName(policy, "azure.key_vault_key")).toBe("Access policy: keys unwrapkey");
  });
});
