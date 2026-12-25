import { QueryClient } from "@tanstack/react-query";

import { ApiError } from "@/api/client";

/** Retries a failed request once. A refusal (4xx) is not retried, because a retry cannot fix it. */
export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: (failures, error) =>
          !(error instanceof ApiError && error.status < 500) && failures < 1,
      },
    },
  });
}
