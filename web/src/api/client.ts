import createClient, { type Middleware } from "openapi-fetch";

import type { components, paths } from "@/api/schema";

export type Api = ReturnType<typeof createClient<paths>>;
export type Me = components["schemas"]["Me"];
export type Problem = components["schemas"]["Problem"];

export interface ApiOptions {
  /** The control plane's address. Empty means this origin. */
  apiBase: string;
  /** The bearer token, or undefined when signed out. */
  token: () => Promise<string | undefined>;
  /** Called when the control plane refuses the token. */
  onUnauthorized: () => void;
  fetch?: typeof fetch;
}

/** A typed client for the control plane's API (api/openapi.yaml). */
export function createApi(options: ApiOptions): Api {
  const auth: Middleware = {
    async onRequest({ request }) {
      const token = await options.token();
      if (token !== undefined) request.headers.set("Authorization", `Bearer ${token}`);
      return request;
    },
    onResponse({ response }) {
      if (response.status === 401) options.onUnauthorized();
      return response;
    },
  };
  // An empty apiBase means this origin. Resolve it here, so every request has a full URL.
  const base = options.apiBase === "" ? window.location.origin : options.apiBase;
  const client = createClient<paths>({
    baseUrl: `${base}/api/v1`,
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
  });
  client.use(auth);
  return client;
}

/** An error response from the control plane, with its problem details (RFC 9457). */
export class ApiError extends Error {
  override name = "ApiError";

  constructor(
    readonly status: number,
    readonly problem: Partial<Problem> | undefined,
  ) {
    super(problem?.detail ?? problem?.title ?? `The control plane answered ${status}.`);
  }
}

/**
 * Returns a response's data, or undefined for 204 No Content. Throws an ApiError with the
 * control plane's problem if the request failed.
 */
export function unwrap<T>(result: { data?: T; error?: unknown; response: Response }): T {
  if (!result.response.ok) {
    const error = result.error;
    const problem =
      typeof error === "object" && error !== null ? (error as Partial<Problem>) : undefined;
    throw new ApiError(result.response.status, problem);
  }
  return result.data as T;
}

/**
 * True if there is nothing at the address of a page about one record. A 404 means no record has
 * the ID, and a 400 means the address holds no ID.
 */
export function isMissing(error: Error): boolean {
  return error instanceof ApiError && (error.status === 404 || error.status === 400);
}
