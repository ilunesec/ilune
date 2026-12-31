/** What the page may say about a new scanner, from what the control plane has shown so far. */
import type { components } from "@/api/schema";
import type { Scanner } from "@/sources/queries";

export type Run = components["schemas"]["Run"];
type SignInResult = components["schemas"]["SignInResult"];

export type Outcome =
  | { kind: "waiting" }
  | { kind: "testing" }
  | { kind: "missing" }
  | { kind: "failed"; result: Exclude<SignInResult, "signed_in"> }
  | { kind: "signed_in"; running?: boolean }
  | { kind: "done"; run: Run }
  | { kind: "incomplete"; run: Run };

const COMPLETE = new Set<Run["state"]>(["complete", "complete_with_warnings"]);

export const isComplete = (run: Run) => COMPLETE.has(run.state);

/** Both times are the control plane's, so this does not depend on the browser's clock. */
const notBefore = (time: string, since: string | undefined) =>
  since !== undefined && Date.parse(time) >= Date.parse(since);

/**
 * The runs that can be this scanner's, newest first. For a new scanner, those that the control
 * plane received since it was created. For one that exists, those newer than `after`, the newest
 * run when it took the source.
 */
export function ownRuns(runs: Run[], scanner: Scanner | undefined, after: string | undefined) {
  if (after === undefined)
    return runs.filter((run) => notBefore(run.created_at, scanner?.created_at));
  const known = runs.findIndex((run) => run.id === after);
  return known === -1 ? runs : runs.slice(0, known);
}

export interface Seen {
  scanner: Scanner;
  source: string;
  /** The runs that can be this scanner's, newest first. */
  runs: Run[];
  /** Whether only an upload tells Ilune about the scanner, as from a pipeline. */
  pipeline: boolean;
  /** Whether another scanner reads the source too, so its runs may not be this scanner's. */
  shared: boolean;
  /** Whether the scanner was running before it took this source. */
  existing: boolean;
}

/** This scanner's sign-in result, if it says more than a run would. */
function fromSignIn({ scanner, source, pipeline, shared }: Seen): Outcome | undefined {
  const entry = scanner.sources.find((one) => one.id === source);
  // Ilune keeps the result when the scanner's file no longer has the source.
  const signIn = entry?.state === "configured" ? entry.sign_in : undefined;
  if (signIn === undefined || !notBefore(signIn.checked_at, scanner.created_at)) return undefined;
  if (signIn.result !== "signed_in") return { kind: "failed", result: signIn.result };
  // A pipeline's sign-in arrives with its upload, so its run says more.
  return pipeline && !shared ? undefined : { kind: "signed_in" };
}

/** What the scanner itself showed, without a run. */
function fromScanner(seen: Seen): Outcome {
  const signedIn = fromSignIn(seen);
  if (signedIn !== undefined) return signedIn;
  const { scanner, source, pipeline, existing } = seen;
  if (pipeline || scanner.last_contact_at === undefined) return { kind: "waiting" };
  const entry = scanner.sources.find((one) => one.id === source);
  if (entry?.state === "configured") return { kind: "testing" };
  // Until it restarts, a scanner that was running still has its old file.
  return { kind: existing ? "waiting" : "missing" };
}

export function outcomeOf(seen: Seen): Outcome {
  const run = seen.shared ? undefined : seen.runs[0];
  if (run !== undefined && isComplete(run)) return { kind: "done", run };
  const own = fromScanner(seen);
  // The reason it could not sign in says more than the scan that failed for it.
  if (own.kind === "failed" || run === undefined) return own;
  if (run.state !== "running") return { kind: "incomplete", run };
  // Ilune is still reading the upload, which can yet report that the sign-in failed.
  return own.kind === "signed_in" ? { kind: "signed_in", running: true } : own;
}

/** The areas a run did not read completely, with the key vaults or subscriptions of each. */
export function unread(run: Run) {
  const gaps = new Map<
    string,
    {
      area: string;
      reason: string | undefined;
      cause: Run["coverage"][number]["cause"];
      of: string[];
    }
  >();
  for (const { unit, status, reason, cause } of run.coverage) {
    if (status === "complete") continue;
    const [area = unit, ...instance] = unit.split("/");
    const key = [area, reason, cause].join(" ");
    const gap = gaps.get(key) ?? { area, reason, cause, of: [] };
    const name = instance.join("/");
    if (name !== "" && name !== "tenant") gap.of.push(name);
    gaps.set(key, gap);
  }
  return [...gaps.values()];
}
