import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { GrantsTab, privilegeOf } from "@/identity/AccessTabs";
import type { ApiRecord } from "@/identity/queries";

const grant = (key: string, role: string, attributes: Record<string, unknown>): ApiRecord =>
  ({
    object_id: "aaaaaaaa-0000-4000-8000-000000000001",
    source_id: "11111111-1111-4111-8111-111111111111",
    unit: "role_assignments/s",
    presence: "present",
    unverified: false,
    version: 1,
    last_seen_at: "2026-11-03T08:00:00Z",
    type: "relationship",
    key,
    kind: "has_permission",
    content: {
      from: { key: "entra-object:t/a" },
      to: { key: "azure-resource:/subscriptions/s", display_name: "Production" },
      attributes: {
        grant:
          role === ""
            ? { key: `azure-role:${key}` }
            : { key: `azure-role:${key}`, display_name: role },
        ...attributes,
      },
    },
  }) as unknown as ApiRecord;

describe("a grant's privilege", () => {
  it("is privileged or standard only when the integration determined it", () => {
    expect(privilegeOf({ privileged: true })).toBe("Privileged");
    expect(privilegeOf({ privileged: false })).toBe("Standard");
    expect(privilegeOf({})).toBe("Not computed");
    expect(privilegeOf({ privileged: "true" })).toBe("Not computed");
  });

  it("shows a grant whose role was not read as not computed, not as standard", () => {
    render(
      <GrantsTab
        grants={[
          grant("owner", "Owner", { privileged: true }),
          grant("reader", "Reader", { privileged: false }),
          grant("unread", "", {}),
        ]}
        coverage={{ read: "all" }}
      />,
    );
    expect(screen.getByRole("row", { name: /Owner/ })).toHaveTextContent("Privileged");
    expect(screen.getByRole("row", { name: /Reader/ })).toHaveTextContent("Standard");
    const unread = screen.getByRole("row", { name: /azure-role:unread/ });
    expect(unread).toHaveTextContent("Not computed");
    expect(unread).not.toHaveTextContent("Standard");
  });
});
