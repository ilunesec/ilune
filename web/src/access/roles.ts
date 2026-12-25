import { operationRoles } from "@/api/roles.gen";
import type { components } from "@/api/schema";

export type Role = components["schemas"]["Role"];
export type OperationId = keyof typeof operationRoles;

const RANK = { "signed-in": 0, viewer: 1, operator: 2, administrator: 3 } as const;

/** From least to most. */
export const ROLES: readonly Role[] = ["viewer", "operator", "administrator"];

/** Whether role `a` reaches further than role `b`. */
export function outranks(a: Role, b: Role): boolean {
  return RANK[a] > RANK[b];
}

export const ROLE_LABELS: Record<Role, string> = {
  viewer: "Viewer",
  operator: "Operator",
  administrator: "Administrator",
};

/**
 * Whether a role may call an operation, based on the lowest role the operation allows
 * (`x-ilune-role`). Without a role, which means pending, only operations for any signed-in user
 * pass. The control plane enforces the same rule. This only hides what would fail.
 */
export function allows(role: Role | undefined, operation: OperationId): boolean {
  const have = role === undefined ? RANK["signed-in"] : RANK[role];
  return have >= RANK[operationRoles[operation]];
}
