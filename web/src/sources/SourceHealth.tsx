import type { ReactNode } from "react";

import type { components } from "@/api/schema";
import { formatDate } from "@/identities/format";
import {
  areasOf,
  hasFinished,
  heldAreas,
  unreadCredentialAreas,
  unreadVaults,
} from "@/sources/coverage";
import { AreaGap, type Load, StateLabel } from "@/sources/parts";
import { type Source, useRequestScan } from "@/sources/queries";
import { RUN_STATES, areaList, areaLabel, reasonParts } from "@/sources/vocabulary";

type SourceHealth = components["schemas"]["SourceHealth"];
type Integration = components["schemas"]["Integration"];

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="perm">
      <span>{label}</span>
      <span>{children}</span>
    </div>
  );
}

/** Takes the place of a block whose health has not loaded, and says what is missing. */
function NotLoaded({ load }: { load: Load }) {
  return (
    <p className="muted">
      {load === "loading" ? "Loading…" : "Unknown: Ilune could not load the latest scans of it."}
    </p>
  );
}

function ProblemRow({ health }: { health: SourceHealth }) {
  if (health.latest_run === undefined) {
    return (
      <Row label="Latest scan attempt">
        <span className="muted">Not scanned yet</span>
      </Row>
    );
  }
  // A failed run is still a failure without problem text.
  if (health.problem === undefined && health.latest_run.state !== "failed") {
    return (
      <Row label="Latest scan attempt">
        <NoProblem health={health} />
      </Row>
    );
  }
  return (
    <>
      <Row label="Latest scan attempt">
        <StateLabel tone="bad">Failed</StateLabel>
      </Row>
      <FailureNote health={health} />
    </>
  );
}

/** The distinct reasons and causes for the areas the latest scan did not read. */
function areaNotes(health: SourceHealth): { why: string; fix?: string }[] {
  const notes = new Map<string, { why: string; fix?: string }>();
  for (const unit of health.units_not_complete) {
    if (unit.reason === undefined) continue;
    const note = reasonParts(unit.reason, unit.cause);
    notes.set(note.why, note);
  }
  return [...notes.values()];
}

/**
 * Says why the latest scan failed. If the scanner reported no problem but the unread areas give
 * reasons, it shows those, because the scanner's configuration is then not what to check.
 * Otherwise it shows the problem, if any, and points at the configuration.
 */
function FailureNote({ health }: { health: SourceHealth }) {
  const notes = health.problem === undefined ? areaNotes(health) : [];
  if (notes.length > 0) {
    return notes.map(({ why, fix }) => (
      <p key={why} className="row-note">
        {why}
        {fix === undefined ? null : <span className="muted fix">{fix}</span>}
      </p>
    ));
  }
  return (
    <p className="row-note">
      {health.problem ?? "The scanner gave no reason."}
      <span className="muted fix">
        Check the scanner&apos;s <code>ilune.yaml</code> and its environment, then scan again.
      </span>
    </p>
  );
}

/**
 * Only a finished scan has said it met no problem. A scan in progress or cancelled shows its
 * state instead.
 */
function NoProblem({ health }: { health: SourceHealth }) {
  if (hasFinished(health)) return <StateLabel tone="ok">No problem reported</StateLabel>;
  const run = health.latest_run?.state ?? "";
  const state = RUN_STATES[run] ?? { text: run, tone: "run" as const };
  return <StateLabel tone={state.tone}>{state.text}</StateLabel>;
}

/**
 * Says why the credential counts may miss records. Undefined if every area with credentials has
 * been read completely.
 */
function credentialGap(integrationId: string, unread: string[] | undefined): string | undefined {
  if (unread === undefined) return "Ilune does not know which areas of this source hold them.";
  if (unread.length === 0) return undefined;
  return `Areas not read: ${areaList(integrationId, unread)}.`;
}

/**
 * The open findings for expired and expiring credentials. They count only what scans read, so
 * zero means none only once every area with credentials has been read completely.
 */
function CredentialsRow(props: {
  health: SourceHealth;
  integration: Integration | undefined;
  integrationLoad: Load;
}) {
  const { health } = props;
  const label = "Credentials it reported";
  if (health.latest_run === undefined) {
    return (
      <Row label={label}>
        <span className="muted">Not scanned yet</span>
      </Row>
    );
  }
  if (props.integration === undefined && props.integrationLoad === "loading") {
    return (
      <Row label={label}>
        <span className="muted">Loading…</span>
      </Row>
    );
  }
  const gap = credentialGap(health.integration, unreadCredentialAreas(health, props.integration));
  return (
    <>
      <Row label={label}>
        <CredentialCounts health={health} known={gap === undefined} />
      </Row>
      {gap === undefined ? null : <p className="muted row-note">{gap}</p>}
    </>
  );
}

function CredentialCounts({ health, known }: { health: SourceHealth; known: boolean }) {
  const expired = health.expired_credentials;
  const expiring = health.expiring_credentials;
  if (expired === 0 && expiring === 0) {
    return known ? "None expired or expiring" : <span className="muted">Unknown</span>;
  }
  return (
    <span>
      <ExpiryCounts expired={expired} expiring={expiring} />
      {known ? null : <span className="muted"> (may not be accurate)</span>}
    </span>
  );
}

function ExpiryCounts({ expired, expiring }: { expired: number; expiring: number }) {
  return (
    <>
      {expired > 0 ? <span className="owner-bad">{expired} expired</span> : null}
      {expired > 0 && expiring > 0 ? " · " : null}
      {expiring > 0 ? <span className="owner-warn">{expiring} expiring within 30 days</span> : null}
    </>
  );
}

/**
 * Requests a scan that applies the held change. The API refuses another scan of the source while
 * one is requested, so the button waits until that request closes, however it ends.
 */
function OverrideAction(props: { source: Source; openRequests: Set<string> }) {
  const { source, openRequests } = props;
  const request = useRequestScan();
  const requestOpen = openRequests.size > 0;
  // Only a request made here applies the change. Any other open request blocks it.
  const mine = (request.data ?? []).some((opened) => openRequests.has(opened.id));
  return (
    <div className="inline">
      <button
        type="button"
        className="btn primary"
        disabled={request.isPending || requestOpen}
        onClick={() => request.mutate({ id: source.id, override: true })}
      >
        Scan and apply anyway
      </button>
      <span className="muted" aria-live="polite">
        {overrideNote(mine, requestOpen)}
      </span>
      {request.isError ? (
        <p className="form-error" role="alert">
          Not requested: {request.error.message}
        </p>
      ) : null}
    </div>
  );
}

/** Says that the request made here is open, or that another one blocks it. */
function overrideNote(requested: boolean, requestOpen: boolean): string | null {
  if (requested) {
    return "Scan requested, applying the change. Each scanner picks it up at its next check-in.";
  }
  return requestOpen ? "A scan is already requested. Cancel it to request this one." : null;
}

/**
 * What reconciliation applied. Only a finished scan can apply anything, and only to complete
 * areas.
 */
function applied(health: SourceHealth): ReactNode {
  const run = health.latest_run;
  if (run === undefined) return <span className="muted">Not scanned yet</span>;
  if (RUN_STATES[run.state]?.tone === "run") {
    return <span className="muted">Not applied yet: the latest scan has not finished</span>;
  }
  if (!hasFinished(health)) {
    return <span className="muted">Not applied: the latest scan did not finish</span>;
  }
  if (run.state === "partial") return "Applied to the areas the latest scan read completely";
  return "Applied at the latest scan";
}

function ReconciliationRow(props: {
  health: SourceHealth;
  source: Source;
  canScan: boolean;
  openRequests: Set<string>;
}) {
  const held = heldAreas(props.health.held_units);
  if (held.length === 0) {
    return <Row label="Reconciliation">{applied(props.health)}</Row>;
  }
  return (
    <>
      <Row label="Reconciliation">
        <StateLabel tone="warn">Held</StateLabel>
      </Row>
      {props.canScan ? (
        <div className="note warn">
          <strong>
            Records in {areaList(props.source.integration, held)} were not marked absent.
          </strong>{" "}
          A scan did not see more of them than the deletion threshold allows, so Ilune kept them as
          they were. If they really were removed, scan again and apply the change.
          <OverrideAction source={props.source} openRequests={props.openRequests} />
        </div>
      ) : (
        <p className="muted row-note">
          Records in {areaList(props.source.integration, held)} were not marked absent: the deletion
          threshold held them.
        </p>
      )}
    </>
  );
}

export function HealthBlock(props: {
  source: Source;
  health: SourceHealth | undefined;
  load: Load;
  integration: Integration | undefined;
  integrationLoad: Load;
  canScan: boolean;
  /** The IDs of the source's open scan requests. */
  openRequests: Set<string>;
}) {
  const { health } = props;
  return (
    <section className="block">
      <h2>Health</h2>
      {health === undefined ? (
        <NotLoaded load={props.load} />
      ) : (
        <>
          <ProblemRow health={health} />
          <CredentialsRow
            health={health}
            integration={props.integration}
            integrationLoad={props.integrationLoad}
          />
          <ReconciliationRow
            health={health}
            source={props.source}
            canScan={props.canScan}
            openRequests={props.openRequests}
          />
        </>
      )}
    </section>
  );
}

function AreaState({
  read,
  covered,
  readAt,
}: {
  read: boolean;
  covered: boolean;
  readAt: string | undefined;
}) {
  if (read) {
    return (
      <span>
        <StateLabel tone="ok">Read</StateLabel>
        {readAt === undefined ? null : <span className="muted"> {formatDate(readAt)}</span>}
      </span>
    );
  }
  if (!covered) return <span className="muted">Not read yet</span>;
  return <StateLabel tone="bad">Not read</StateLabel>;
}

/** An area covers every key vault, so the vaults that were not read are named beside it. */
function UnreadVaults({ health }: { health: SourceHealth }) {
  const { names, checkAccess } = unreadVaults(health);
  if (names.length === 0) return null;
  return (
    <>
      <p>Key vaults that were not read: {names.join(", ")}.</p>
      {checkAccess ? (
        <p className="muted">
          Verify that the application has access to these key vaults and that their firewalls allow
          the scanner.
        </p>
      ) : null}
    </>
  );
}

function AreasList(props: {
  source: Source;
  health: SourceHealth;
  integration: Integration | undefined;
}) {
  const areas = areasOf(props.health, props.integration);
  if (areas.length === 0) {
    return <p className="muted">No scan has read an area of this source yet.</p>;
  }
  const readAt = new Map(props.health.areas.map((area) => [area.area, area.read_at]));
  const gaps = areas.filter((area) => area.covered && !area.read);
  return (
    <>
      {areas.map((area) => (
        <div key={area.id} className="perm">
          <span>{areaLabel(props.source.integration, area.id)}</span>
          <AreaState read={area.read} covered={area.covered} readAt={readAt.get(area.id)} />
        </div>
      ))}
      {gaps.length > 0 ? (
        <div className="area-gaps">
          {gaps.map((area) => (
            <AreaGap
              key={area.id}
              area={area}
              areas={areas}
              integrationId={props.source.integration}
              integration={props.integration}
            />
          ))}
        </div>
      ) : null}
      <UnreadVaults health={props.health} />
    </>
  );
}

/** Says when the integration's list of areas is missing, so only areas a scan covered are shown. */
function MissingAreas({ load, known }: { load: Load; known: boolean }) {
  if (load === "failed") {
    return (
      <p className="problem" role="alert">
        Ilune could not load the integration&apos;s areas, so areas no scan has covered are not
        listed. Try again in a moment.
      </p>
    );
  }
  if (load !== "ready" || known) return null;
  return (
    <p className="muted">
      Ilune does not know this integration&apos;s areas, so only the areas a scan has covered are
      listed.
    </p>
  );
}

export function AreasBlock(props: {
  source: Source;
  health: SourceHealth | undefined;
  load: Load;
  integration: Integration | undefined;
  integrationLoad: Load;
}) {
  return (
    <section className="block">
      <h2>Areas</h2>
      <MissingAreas load={props.integrationLoad} known={props.integration !== undefined} />
      {props.health === undefined ? (
        <NotLoaded load={props.load} />
      ) : (
        <AreasList source={props.source} health={props.health} integration={props.integration} />
      )}
    </section>
  );
}
