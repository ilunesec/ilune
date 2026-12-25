import { type ReactNode, createContext, use } from "react";

import type { Me } from "@/api/client";
import { type OperationId, allows } from "@/access/roles";

const AccessContext = createContext<Me | undefined>(undefined);

export function AccessProvider({ me, children }: { me: Me; children: ReactNode }) {
  return <AccessContext value={me}>{children}</AccessContext>;
}

/** The signed-in caller, from GET /me. */
export function useMe(): Me {
  const me = use(AccessContext);
  if (me === undefined) throw new Error("useMe needs an AccessProvider above it");
  return me;
}

/** Use this to hide what the signed-in role may not do. */
export function useCan(): (operation: OperationId) => boolean {
  const me = useMe();
  return (operation) => allows(me.role, operation);
}
