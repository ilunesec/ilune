import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { ApiError, type Me, type Problem } from "@/api/client";
import { useServices } from "@/app/context";
import { capitalise } from "@/identities/format";

/** A refused change to your own account. `retryAfter` says how long to wait, if the answer said. */
class SelfServiceError extends ApiError {
  constructor(
    status: number,
    problem: Partial<Problem> | undefined,
    /** Retry-After in seconds. Undefined if absent or unreadable across origins. */
    readonly retryAfter: number | undefined,
  ) {
    super(status, problem);
  }
}

type Answer<T> = { data?: T; error?: unknown; response: Response };

/** Returns a response's data. For a refusal it throws, keeping the Retry-After. */
function answerOf<T>(result: Answer<T>): T {
  if (result.response.ok) return result.data as T;
  const error = result.error;
  const problem =
    typeof error === "object" && error !== null ? (error as Partial<Problem>) : undefined;
  const seconds = Number(result.response.headers.get("Retry-After") ?? Number.NaN);
  const retryAfter = Number.isFinite(seconds) && seconds >= 0 ? seconds : undefined;
  throw new SelfServiceError(result.response.status, problem, retryAfter);
}

/**
 * How the person signs in decides what they can change here. A local account changes its own
 * name, password and authenticator. For everyone else the single sign-on provider manages them.
 * The control plane leaves out `local` if it does not say, and then nothing is offered.
 */
export type SignIn =
  | { kind: "local" }
  | { kind: "provider"; provider: string }
  | { kind: "unknown" };

export function signInOf(me: Me): SignIn {
  if (me.local === true) return { kind: "local" };
  if (me.local === undefined) return { kind: "unknown" };
  const provider = me.sign_in_provider;
  // Treat a blank name as missing, so no sentence names an empty provider.
  const named = provider?.name?.trim() || provider?.id;
  return { kind: "provider", provider: named || "your single sign-on provider" };
}

function waitWords(error: SelfServiceError): string {
  const seconds = error.retryAfter;
  if (seconds === undefined) return capitalise(error.message);
  if (seconds < 60) return "Ilune is busy with another password check. Try again in a moment.";
  const minutes = Math.ceil(seconds / 60);
  return `Too many wrong passwords. Try again in ${minutes} ${minutes === 1 ? "minute" : "minutes"}.`;
}

/**
 * Puts a failed change into words for the person. `refused` is for a change that did not happen.
 * If the answer was not a refusal, the change may have happened, so `unknown` is used.
 */
export function refusalWords(error: Error, refused: string, unknown: string): string {
  if (error instanceof SelfServiceError && error.status === 429) return waitWords(error);
  if (error instanceof ApiError && error.status < 500) {
    return `${refused}: ${error.message}`;
  }
  return `${unknown} (${error.message})`;
}

export type CallState = "idle" | "pending" | "done" | "failed";

/**
 * Runs one account change at a time and keeps only its outcome. A query mutation would keep what
 * was sent. This keeps none of it, so no password stays in React state or a query cache.
 */
export function useAccountCall() {
  const [state, setState] = useState<CallState>("idle");
  const [error, setError] = useState<Error>();
  const run = async (call: () => Promise<void>) => {
    setState("pending");
    setError(undefined);
    try {
      await call();
      setState("done");
    } catch (caught) {
      const failure = caught instanceof Error ? caught : new Error(String(caught));
      setError(failure);
      setState("failed");
    }
  };
  const reset = () => {
    setState("idle");
    setError(undefined);
  };
  return { state, error, run, reset };
}

export function useSelfService() {
  const { api } = useServices();
  const client = useQueryClient();
  return {
    rename: async (name: string) => {
      const me = answerOf(await api.PATCH("/me", { body: { name } }));
      // A GET /me already in progress would finish later and bring the old name back.
      await client.cancelQueries({ queryKey: ["me"] });
      client.setQueryData<Me>(["me"], me);
    },
    changePassword: async (current: string, next: string) => {
      answerOf(
        await api.POST("/me/password", {
          body: { current_password: current, new_password: next },
        }),
      );
    },
    resetAuthenticator: async (current: string) => {
      answerOf(await api.POST("/me/mfa-reset", { body: { current_password: current } }));
    },
  };
}
