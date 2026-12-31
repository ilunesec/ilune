import { type ReactNode, useEffect, useState } from "react";
import { Link } from "react-router";

import type { components } from "@/api/schema";
import { useIntegrations } from "@/identities/queries";
import { integrationLabel } from "@/identities/vocabulary";
import { Command } from "@/setup/Command";
import { SCRIPT } from "@/setup/DockerSteps";
import type { Method } from "@/setup/credential";
import { type Place, certificateName, entryKey } from "@/setup/file";
import { type Outcome, type Run, isComplete, outcomeOf, ownRuns, unread } from "@/setup/outcome";
import { RUN, Service, save } from "@/setup/ServerSteps";
import { CheckIcon } from "@/shell/icons";
import { type Scanner, useLatestRuns, useScannerEntry, useScanners } from "@/sources/queries";
import { SIGN_IN_LICENCE, areaLabel, reasonText, scheduleLabel } from "@/sources/vocabulary";

type Source = components["schemas"]["Source"];

/** How long a sign-in test may take before the page says that it is not confirmed. */
const TEST_MS = 5 * 60_000;

/** True once the caller has been on the page that long. */
function useOverdue(): boolean {
  const [overdue, setOverdue] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setOverdue(true), TEST_MS);
    return () => clearTimeout(timer);
  }, []);
  return overdue;
}

export interface Watched {
  source: Source;
  scanner: Scanner | undefined;
  place: Place;
  /** Whether another scanner reads the source already. */
  shared: boolean;
  /** For a scanner that exists: the source's newest run when it took the source. */
  after: string | undefined;
}

/**
 * The runs that can be this scanner's result, or undefined until they are read. Another
 * scanner's runs say nothing about this one, so those of a shared source are not read.
 */
function useOwnRuns({ source, scanner, shared, after }: Watched) {
  const own = (runs: Run[]) => ownRuns(runs, scanner, after);
  const done = (runs: Run[]) => {
    const [run] = own(runs);
    return run !== undefined && isComplete(run);
  };
  const wanted = scanner !== undefined && !shared;
  const runs = useLatestRuns(source.id, wanted, done);
  return {
    list: wanted ? runs.data && own(runs.data) : [],
    finished: wanted && done(runs.data ?? []),
    error: wanted && runs.data === undefined ? runs.error : null,
  };
}

/** Watches what the scanner shows. Undefined until there is a scanner and its runs are read. */
export function useOutcome(watched: Watched) {
  const { source, scanner, place, shared, after } = watched;
  const { list, finished, error } = useOwnRuns(watched);
  const outcome =
    scanner === undefined || list === undefined
      ? undefined
      : outcomeOf({
          scanner,
          source: source.id,
          runs: list,
          pipeline: place === "ci",
          shared,
          existing: after !== undefined,
        });
  // The page says no more about a shared source than that the sign-in works.
  const settled = finished || (shared && outcome?.kind === "signed_in");
  useScanners({ watching: scanner !== undefined && !settled });
  return { outcome, error };
}

/** Whether the sign-in worked or a scan ran, so that the steps are no longer needed. */
export const isPast = (outcome: Outcome | undefined) =>
  outcome !== undefined && ["signed_in", "done", "incomplete"].includes(outcome.kind);

interface StatusProps extends Watched {
  scanner: Scanner;
  outcome: Outcome;
  method: Method;
}

const COMPOSE = "docker compose -f deploy/compose.yaml";

/** A result. Only its title is announced when it changes, not the commands below it. */
function Notice(props: { title: string; tone?: "warn" | "good"; children: ReactNode }) {
  return (
    <div className={props.tone === undefined ? "note" : `note ${props.tone}`}>
      <output>
        {props.tone === "good" ? <CheckIcon className="mark" /> : null}
        <strong>{props.title}</strong>
      </output>
      {props.children}
    </div>
  );
}

/** The name that the person knows the source's kind by. */
export function useProduct(integration: string): string {
  const found = useIntegrations().data?.find((one) => one.id === integration);
  return found?.display_name ?? integrationLabel(integration);
}

function whereToCheck(place: Place, existing: boolean): string {
  if (place === "docker") {
    return "On the Ilune server, run this command in the folder that you installed Ilune from.";
  }
  return existing
    ? "On the server that runs the scanner, run these commands in the folder of its scanner.env. " +
        "As a service, that is /etc/ilune, and you need administrator rights."
    : "On the server that runs the scanner, run these commands.";
}

/** How to read the whole error, which a scanner never sends to Ilune. */
function FullError(props: { source: Source; place: Place; existing: boolean }) {
  const { source, place, existing } = props;
  const entry = useScannerEntry(place === "ci" ? undefined : source.id, undefined);
  const key = entry.data === undefined ? "<source>" : entryKey(entry.data.entry);
  const check =
    place === "docker"
      ? `${COMPOSE} -f deploy/compose.build.yaml --profile scanner run --rm --no-deps ` +
        `ilune-scanner \\\n  check --config /etc/ilune/ilune.yaml --source ${key}`
      : `${existing ? "" : "cd ~/ilune-scanner\n"}set -a; . ./scanner.env; set +a\n` +
        `ilune check --config ilune.yaml --source ${key}`;
  return (
    <details>
      <summary>See the full error</summary>
      {place === "ci" ? (
        <p>Check the pipeline job log for errors.</p>
      ) : (
        <>
          <p>{whereToCheck(place, existing)}</p>
          <Command text={check} />
        </>
      )}
    </details>
  );
}

/** Asks again for a client secret that was wrong, and restarts the scanner. */
function NewSecret(props: { place: Place; variable: string; existing: boolean }) {
  const { place, variable, existing } = props;
  if (place === "docker") {
    return (
      <>
        <p>
          On the Ilune server, run this command in the folder that you installed Ilune from. It asks
          for the client secret, and then restarts the scanner.
        </p>
        <Command text={`${SCRIPT} --replace ${variable}`} />
      </>
    );
  }
  const replace = `sed -i '/^${variable}=/d' scanner.env\n${save("Client secret", variable)}`;
  return (
    <>
      <p>
        {existing
          ? "To enter a new client secret, run these commands in the folder of its scanner.env. " +
            "As a service, that is /etc/ilune, and you need administrator rights."
          : "To enter a new client secret, run these commands:"}
      </p>
      <Command text={existing ? replace : `cd ~/ilune-scanner\n${replace}`} />
      <Restart place={place} existing={existing} />
    </>
  );
}

/** What to do after a fix. */
function Restart({ place, existing = false }: { place: Place; existing?: boolean }) {
  if (place === "ci") return <p>Then run the pipeline again.</p>;
  if (place === "server") {
    return (
      <>
        <p>Then restart the scanner:</p>
        <Command text={RUN} />
        {existing ? (
          <>
            <p>If it runs as a service, run:</p>
            <Command text="sudo systemctl restart ilune-scanner" />
          </>
        ) : null}
      </>
    );
  }
  return (
    <>
      <p>
        Then restart the scanner. On the Ilune server, run this command in the folder that you
        installed Ilune from.
      </p>
      <Command text={SCRIPT} />
    </>
  );
}

const CHECK: Record<Method, string> = {
  client_secret:
    "Verify the application (client) ID, the directory (tenant) ID and the client secret. Use " +
    "the secret's Value, not the Secret ID.",
  client_certificate:
    "Verify the application (client) ID and the directory (tenant) ID. Verify that the " +
    "certificate is uploaded to the app registration.",
  workload_identity:
    "Verify the application (client) ID and the directory (tenant) ID. Verify that the issuer " +
    "and subject identifier of the federated credential match the pipeline.",
};

/** One message for each sign-in result that is not a success. */
function failureText(props: StatusProps, result: string, product: string) {
  const azure = props.source.integration === "azure";
  if (result === "unreachable") {
    const api = azure ? "management.azure.com" : "graph.microsoft.com";
    return {
      title: `The scanner could not reach ${product}`,
      text:
        "Verify that the scanner's network allows HTTPS connections to " +
        `login.microsoftonline.com and ${api}.`,
    };
  }
  if (result === "setup_failed") {
    const needed =
      props.method === "client_secret"
        ? "the client secret is set"
        : "the certificate file is in place";
    return {
      title: "The scanner's configuration is not complete",
      text:
        props.method === "workload_identity"
          ? "Verify that ilune.yaml is unchanged."
          : `Verify that ilune.yaml is unchanged and that ${needed}.`,
    };
  }
  return { title: `The scanner could not sign in to ${product}`, text: CHECK[props.method] };
}

function Failure(props: StatusProps & { result: string }) {
  const { source, place, result } = props;
  const product = useProduct(source.integration);
  const entry = useScannerEntry(source.id, props.method);
  const { title, text } = failureText(props, result, product);
  const variable = result === "sign_in_failed" && place !== "ci" ? entry.data?.secret_env : "";
  return (
    <>
      <Notice title={title} tone="warn">
        <p>{text}</p>
      </Notice>
      {variable ? (
        <NewSecret place={place} variable={variable} existing={props.after !== undefined} />
      ) : (
        <Restart place={place} existing={props.after !== undefined} />
      )}
      <FullError source={source} place={place} existing={props.after !== undefined} />
    </>
  );
}

/** Where the scanner says why it has not started or connected. */
function NoResult({ place }: { place: Place }) {
  return (
    <details>
      <summary>If no result appears</summary>
      {place === "ci" ? <p>Check the pipeline job log for errors.</p> : null}
      {place === "server" ? (
        <p>
          Check the output of <code>ilune run</code> for errors.
        </p>
      ) : null}
      {place === "docker" ? (
        <>
          <p>
            Check the scanner log for errors. On the Ilune server, run this command in the folder
            that you installed Ilune from.
          </p>
          <Command text={`${COMPOSE} logs ilune-scanner`} />
        </>
      ) : null}
    </details>
  );
}

/** Ilune refuses the scans of a disabled source, also one that a pipeline uploads. */
const DISABLED =
  "This source is disabled, so Ilune does not scan it. You can enable it on its page.";

/** What follows a sign-in that works: a source may be read already, or have no schedule. */
function afterSignIn({ source, shared }: Watched): string {
  if (!source.enabled) return DISABLED;
  if (source.schedule?.enabled === false) {
    return "This source has no scheduled scans. You can request one on its page.";
  }
  if (shared) return "The scanner then takes part in the source's next scheduled scan.";
  return "The first scan then starts by itself.";
}

/** What to start so that a result can come, and what follows. */
function waitingFor(props: StatusProps): { title: string; text: string } {
  if (props.place === "ci") {
    return {
      title: "Waiting for the pipeline to run",
      text:
        "Run the pipeline to test the connection. The result appears here when the scan is " +
        "uploaded.",
    };
  }
  const existing = props.after !== undefined;
  const start = existing ? "Restart" : "Start";
  return {
    title: existing
      ? `Waiting for ${props.scanner.name} to restart`
      : "Waiting for the scanner to start",
    text:
      `${start} the scanner to test the connection. The result appears here. ` + afterSignIn(props),
  };
}

function Waiting(props: StatusProps) {
  const { title, text } = waitingFor(props);
  return (
    <>
      <Notice title={title}>
        <p>{text}</p>
      </Notice>
      <NoResult place={props.place} />
    </>
  );
}

/** Connected, but with no sign-in result: still testing, or not confirmed after 5 minutes. */
function Testing(props: StatusProps) {
  const { source, place } = props;
  const overdue = useOverdue();
  if (!overdue) {
    return (
      <Notice title="The scanner is connected. Testing the sign-in">
        <p>This can take up to 5 minutes. {afterSignIn(props)}</p>
      </Notice>
    );
  }
  const grant =
    source.integration === "azure" ? "the Reader role is assigned" : "admin consent is granted";
  return (
    <>
      <Notice title="The sign-in is not confirmed" tone="warn">
        <p>
          The scanner is connected, but could not confirm the sign-in. Verify that {grant}, and then
          restart the scanner.
        </p>
      </Notice>
      <Restart place={place} existing={props.after !== undefined} />
      <FullError source={source} place={place} existing={props.after !== undefined} />
    </>
  );
}

function Missing({ source, place }: StatusProps) {
  return (
    <>
      <Notice title="The scanner's file does not have this source" tone="warn">
        <p>
          The scanner is connected, but its ilune.yaml does not name {source.name}. Verify that it
          has the file from this page.
        </p>
      </Notice>
      <Restart place={place} />
    </>
  );
}

function whyNotRead(gap: ReturnType<typeof unread>[number], integration: string): string {
  if (gap.reason === undefined) return "No reason was given.";
  // Only the reports of Entra ID need a licence.
  if (gap.reason === "licence_required" && integration === "entra") {
    return `It requires ${SIGN_IN_LICENCE}.`;
  }
  return reasonText(gap.reason, gap.cause);
}

/** What a run did not read, and why. */
function NotRead({ run, integration }: { run: Run; integration: string }) {
  const gaps = unread(run);
  if (gaps.length === 0) return null;
  const vaults = gaps.some((gap) => ["secrets", "keys", "certificates"].includes(gap.area));
  return (
    <>
      <p>Not read:</p>
      <ul className="asks">
        {gaps.map((gap) => (
          <li key={[gap.area, gap.reason, gap.cause].join(" ")}>
            <strong>{areaLabel(integration, gap.area)}</strong>
            {gap.of.length === 0 ? "" : ` in ${gap.of.join(", ")}`}. {whyNotRead(gap, integration)}
          </li>
        ))}
      </ul>
      {integration === "azure" && vaults ? (
        <p>
          For a key vault, verify that the application has access to it and that its firewall allows
          the scanner.
        </p>
      ) : null}
    </>
  );
}

function nextScan({ source, place }: StatusProps): string {
  if (!source.enabled) return DISABLED;
  if (place === "ci") return "Ilune scans this source each time the pipeline runs.";
  if (source.schedule?.enabled !== true) return "This source has no scheduled scans.";
  return `Ilune scans this source ${scheduleLabel(source.schedule.interval_hours).toLowerCase()}.`;
}

function Done(props: StatusProps & { run: Run }) {
  const { source, run } = props;
  return (
    <Notice title="The first scan is complete" tone="good">
      <p>{nextScan(props)}</p>
      <NotRead run={run} integration={source.integration} />
      <p>
        <Link className="btn primary" to={`/identities?source_id=${source.id}`}>
          View identities
        </Link>
      </p>
    </Notice>
  );
}

const ENDED: Partial<Record<Run["state"], string>> = {
  failed: "The first scan failed",
  cancelled: "The first scan was cancelled",
};

function Incomplete(props: StatusProps & { run: Run }) {
  const { source, run, place } = props;
  return (
    <Notice title={ENDED[run.state] ?? "The first scan is not complete"} tone="warn">
      <NotRead run={run} integration={source.integration} />
      <p>
        <Link to={`/runs/${run.id}`}>See the scan&apos;s details</Link>. After you fix the cause,{" "}
        {place === "ci" ? (
          "run the pipeline again."
        ) : (
          <>
            request a scan on the page of <Link to={`/sources/${source.id}`}>{source.name}</Link>.
          </>
        )}
      </p>
    </Notice>
  );
}

/** The sign-in worked. The scan is running, or starts when the scanner picks up Ilune's request. */
function SignedIn(props: StatusProps) {
  const { source, scanner, shared } = props;
  const pickedUp = scanner.scan_requests.some(
    (request) => request.source_id === source.id && request.in_progress === true,
  );
  const running = props.outcome.kind === "signed_in" && props.outcome.running === true;
  const next = running || (!shared && pickedUp) ? "The first scan is running." : afterSignIn(props);
  return (
    <Notice title={`Signed in to ${source.name}`} tone="good">
      <p>{shared ? next : `${next} You can leave this page.`}</p>
    </Notice>
  );
}

function Result(props: StatusProps) {
  const { outcome } = props;
  switch (outcome.kind) {
    case "waiting":
      return <Waiting {...props} />;
    case "testing":
      return <Testing {...props} />;
    case "missing":
      return <Missing {...props} />;
    case "failed":
      return <Failure {...props} result={outcome.result} />;
    case "signed_in":
      return <SignedIn {...props} />;
    case "done":
      return <Done {...props} run={outcome.run} />;
    default:
      return <Incomplete {...props} run={outcome.run} />;
  }
}

/** How to keep a scanner running once it works in a terminal. */
function KeepRunning({ source, method }: StatusProps) {
  const certificate = method === "client_certificate" ? certificateName(source.name) : undefined;
  return (
    <>
      <h2>Run the scanner as a service</h2>
      <p>
        If the scanner runs in a terminal, it stops when you close the terminal or restart the
        server, and scheduled scans stop too.
      </p>
      <Service certificate={certificate} />
    </>
  );
}

/** What the scanner has shown, and on another server, how to keep it running. */
export function Status(props: StatusProps) {
  return (
    <>
      <Result {...props} />
      {isPast(props.outcome) && props.place === "server" && props.after === undefined ? (
        <KeepRunning {...props} />
      ) : null}
    </>
  );
}
