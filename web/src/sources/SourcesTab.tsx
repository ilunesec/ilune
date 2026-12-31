import { Link } from "react-router";

import { useCan } from "@/access/access";
import type { components } from "@/api/schema";
import { plural } from "@/identities/format";
import { useSheets } from "@/identities/queries";
import { integrationLabel } from "@/identities/vocabulary";
import { SourceMark } from "@/shell/SourceMark";
import { areasOf, signInFailing } from "@/sources/coverage";
import { DeletedSources } from "@/sources/DeletedSources";
import {
  AreaGap,
  EndDateCell,
  LatestScanCell,
  type Listing,
  type Load,
  Loaded,
  ScannersCell,
  StateLabel,
  listingsBySource,
  loadOf,
} from "@/sources/parts";
import { type Scanner, type Source, useScanners } from "@/sources/queries";
import { scheduleLabel } from "@/sources/vocabulary";

type SourceHealth = components["schemas"]["SourceHealth"];
type Integration = components["schemas"]["Integration"];

/** Says which data failed to load, which explains the Unknown cells. */
function LoadProblem(props: { scanners: Load; health: Load; integrations: Load }) {
  const { scanners, health } = props;
  const failed = [
    ...(props.integrations === "failed" ? ["the integrations"] : []),
    ...(scanners === "failed" ? ["the scanners"] : []),
    ...(health === "failed" ? ["the latest scans"] : []),
  ];
  if (failed.length === 0) return null;
  return (
    <p className="problem" role="alert">
      Ilune could not load {failed.join(" or ")}, so those columns say Unknown. Try again in a
      moment.
    </p>
  );
}

function AreasCell(props: {
  health: SourceHealth | undefined;
  integration: Integration | undefined;
  integrationId: string;
}) {
  const areas = areasOf(props.health, props.integration);
  const unread = areas.filter((area) => !area.read);
  if (areas.length > 0 && areas.every((area) => !area.covered)) {
    return <span className="muted">Not read yet</span>;
  }
  // Without the integration's list of areas, Ilune cannot say every area was read.
  if (unread.length === 0 && props.integration === undefined) {
    return <span className="muted">Unknown</span>;
  }
  if (unread.length === 0) {
    return <span className="muted">None. All {plural(areas.length, "area")} read.</span>;
  }
  return unread.map((area) => (
    <AreaGap
      key={area.id}
      area={area}
      areas={areas}
      integrationId={props.integrationId}
      integration={props.integration}
    />
  ));
}

/**
 * When the deletion threshold holds removals, records that are gone from the source still show
 * as present, whatever the scan's state. The source's page says which areas and how to apply the
 * removals.
 */
function HeldCell({ health }: { health: SourceHealth | undefined }) {
  if (health === undefined || health.held_units.length === 0) return null;
  return (
    <div>
      <StateLabel tone="warn">Reconciliation held</StateLabel>
    </div>
  );
}

/** The latest scan could not sign in to the source. Scanning again may not fix that. */
function SignInCell({ health }: { health: SourceHealth | undefined }) {
  if (health === undefined || !signInFailing(health)) return null;
  return (
    <div>
      <StateLabel tone="bad">Sign-in failing</StateLabel>
    </div>
  );
}

function SourceRow(props: {
  source: Source;
  listings: Listing[];
  scannersLoad: Load;
  health: SourceHealth | undefined;
  healthLoad: Load;
  integration: Integration | undefined;
  editable: boolean;
}) {
  const { source } = props;
  const schedule = source.schedule;
  return (
    <tr className={source.enabled ? undefined : "absent"}>
      <td>
        <span className="src">
          <SourceMark integration={source.integration} className="mark" />
          <Link to={`/sources/${source.id}`}>
            <strong>{source.name}</strong>
          </Link>
        </span>
        {source.enabled ? null : <div className="muted">Disabled: not refreshing</div>}
      </td>
      <td>{props.integration?.display_name ?? integrationLabel(source.integration)}</td>
      <td>
        <Loaded load={props.scannersLoad}>
          <ScannersCell listings={props.listings} />
        </Loaded>
      </td>
      <td>
        <Loaded load={props.healthLoad}>
          <LatestScanCell health={props.health} />
          <SignInCell health={props.health} />
          <HeldCell health={props.health} />
        </Loaded>
      </td>
      <td>
        <Loaded load={props.healthLoad}>
          <AreasCell
            health={props.health}
            integration={props.integration}
            integrationId={source.integration}
          />
        </Loaded>
      </td>
      <td>
        {schedule?.enabled === true ? (
          scheduleLabel(schedule.interval_hours)
        ) : (
          <span className="muted">Off</span>
        )}
      </td>
      <td>
        <EndDateCell source={source} editable={props.editable} />
      </td>
    </tr>
  );
}

function UnlistedNote({ names }: { names: string[] }) {
  if (names.length === 0) return null;
  const one = names.length === 1;
  return (
    <p className="note warn">
      {one ? "1 source is" : `${names.length} sources are`} on no scanner&apos;s list, so nothing
      may scan {one ? "it" : "them"}: <strong>{names.join(", ")}</strong>. Add{" "}
      {one ? "it to a scanner, then paste its" : "each to a scanner, then paste its"} entry into
      that scanner&apos;s <code>ilune.yaml</code>.
    </p>
  );
}

function SourcesTable(props: {
  sources: Source[];
  scanners: Scanner[] | undefined;
  scannersLoad: Load;
  integrations: Integration[] | undefined;
  health: SourceHealth[] | undefined;
  healthLoad: Load;
  integrationsLoad: Load;
  editable: boolean;
  /** Only people who can change a scanner's list are asked to by the note. */
  canChangeScanners: boolean;
}) {
  const listings = listingsBySource(props.scanners ?? []);
  const healthOf = new Map((props.health ?? []).map((entry) => [entry.id, entry]));
  const integrationOf = new Map((props.integrations ?? []).map((entry) => [entry.id, entry]));
  // Until the scanners load, Ilune cannot say a source is on no list.
  const unlisted =
    props.scanners === undefined
      ? []
      : props.sources.filter((source) => !listings.has(source.id)).map((source) => source.name);
  return (
    <>
      {props.canChangeScanners ? <UnlistedNote names={unlisted} /> : null}
      <LoadProblem
        scanners={props.scannersLoad}
        health={props.healthLoad}
        integrations={props.integrationsLoad}
      />
      <div className="dt-wrap">
        <table className="dt sources">
          <thead>
            <tr>
              <th className="caps">Name</th>
              <th className="caps">Integration</th>
              <th className="caps">Scanners</th>
              <th className="caps">Latest scan</th>
              <th className="caps">Areas not read</th>
              <th className="caps">Schedule</th>
              <th className="caps">End date</th>
            </tr>
          </thead>
          <tbody>
            {props.sources.map((source) => (
              <SourceRow
                key={source.id}
                source={source}
                listings={listings.get(source.id) ?? []}
                scannersLoad={props.scannersLoad}
                health={healthOf.get(source.id)}
                healthLoad={rowLoad(props.healthLoad, healthOf.has(source.id))}
                integration={integrationOf.get(source.integration)}
                editable={props.editable}
              />
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

/**
 * A source missing from the loaded health is unknown, never "never scanned", because the two
 * lists may be read moments apart.
 */
function rowLoad(load: Load, listed: boolean): Load {
  return load === "ready" && !listed ? "failed" : load;
}

function NoSources({ canSetUp }: { canSetUp: boolean }) {
  return (
    <div className="note">
      <strong>No sources yet.</strong>
      <p>
        A source is a system that Ilune reads, such as an identity provider, a cloud platform or a
        secret store.
        {canSetUp
          ? " Set one up to see its service accounts, keys and secrets, and which of them need " +
            "attention."
          : null}
      </p>
      {canSetUp ? (
        <p>
          <Link className="btn primary" to="/sources/new">
            Set up a new source
          </Link>
        </p>
      ) : null}
    </div>
  );
}

/**
 * The sources that are not deleted, with who may scan each, what its latest scan read and when
 * scans end.
 */
export function SourcesTab() {
  const can = useCan();
  const { sources, integrations, health } = useSheets();
  const scanners = useScanners();
  if (sources.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not load the sources: {sources.error.message} Try again in a moment.
      </p>
    );
  }
  if (sources.isPending) return <p className="nogap">Loading sources…</p>;
  return (
    <>
      {sources.data.length === 0 ? (
        <NoSources canSetUp={can("createSource")} />
      ) : (
        <SourcesTable
          sources={sources.data}
          scanners={scanners.data}
          scannersLoad={loadOf(scanners)}
          healthLoad={loadOf(health)}
          integrationsLoad={loadOf(integrations)}
          integrations={integrations.data}
          health={health.data?.sources}
          editable={can("updateSource")}
          canChangeScanners={can("updateScanner")}
        />
      )}
      {sources.data.length === 0 ? null : (
        <p className="muted fineprint">
          Set an end date when you know a system will be retired. After it, Ilune stops requesting
          and expecting its scans; its inventory and history stay until an Administrator deletes the
          source. When several scanners may scan a source, each is listed.
        </p>
      )}
      {can("purgeSource") ? <DeletedSources /> : null}
    </>
  );
}
