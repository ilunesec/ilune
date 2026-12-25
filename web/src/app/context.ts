import { createContext, use } from "react";

import type { Api } from "@/api/client";
import type { Session } from "@/auth/session";
import type { AppConfig } from "@/config";

export interface Services {
  config: AppConfig;
  session: Session;
  api: Api;
}

export const ServicesContext = createContext<Services | undefined>(undefined);

/** The deployment's settings, the sign-in session and the API client. */
export function useServices(): Services {
  const services = use(ServicesContext);
  if (services === undefined) throw new Error("useServices needs a ServicesContext above it");
  return services;
}
