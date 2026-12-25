import { useState } from "react";
import { Link } from "react-router";

import type { components } from "@/api/schema";
import { plural } from "@/identities/format";
import { type Loadable, Panel, Tile, Unloaded, identitiesLink } from "@/overview/panels";
import { initials, personPath } from "@/people/PeoplePage";

type Breakdown = components["schemas"]["IdentityBreakdown"];

/** Says how many of the counted records come from areas not read completely, if any. */
function UnverifiedNote(props: { count: number; what: [string, string]; linked: boolean }) {
  if (props.count === 0) return null;
  const counted = plural(props.count, props.what[0], props.what[1]);
  return (
    <p className="tnote">
      Of these,{" "}
      {props.linked ? <Link to={identitiesLink({ unverified: "true" })}>{counted}</Link> : counted}{" "}
      {props.count === 1 ? "comes" : "come"} from an area the latest scan did not read completely,
      so the source may now hold more or less.
    </p>
  );
}

/** How present identities sign in: with a stored secret, federation, both or the platform. */
export function StoredSecretsPanel({ breakdown }: { breakdown: Loadable<Breakdown> }) {
  const counts = breakdown.data?.authentication;
  return (
    <Panel span={4} title="Stored secrets">
      <Unloaded query={breakdown} what="how the identities sign in" />
      {counts === undefined ? null : (
        <>
          <div className="tiles t2">
            {/* A secret alone can leak, so it warns. Federated and platform sign-in store no
                secret. */}
            <Tile count={counts.stored_only} label="Stored secret only" tone="me" />
            <Tile count={counts.stored_and_federated} label="Secret and federated" />
            <Tile count={counts.federated_only} label="Federated only" tone="ok" />
            <Tile count={counts.platform_managed} label="Managed by the platform" tone="ok" />
          </div>
          {counts.none_recorded === 0 ? null : (
            <p className="tnote">
              {plural(counts.none_recorded, "more identity has", "more identities have")} no
              credential recorded: they may have none, sign in with their application's, or come
              from a source that does not report credentials.
            </p>
          )}
          <UnverifiedNote
            count={counts.unverified}
            what={["identity", "identities"]}
            linked={true}
          />
        </>
      )}
    </Panel>
  );
}

type AgeMode = "credential" | "identity";

interface AgeBar {
  label: string;
  count: number;
  tone: "unknown" | "good" | "warn" | "bad" | "plain";
}

function credentialBars(ages: Breakdown["credential_age"]): AgeBar[] {
  return [
    { label: "Unknown", count: ages.unknown, tone: "unknown" },
    { label: "Under 90 days", count: ages.under_90_days, tone: "good" },
    { label: "90 days to 1 year", count: ages.from_90_days_to_1_year, tone: "warn" },
    { label: "Over 1 year", count: ages.over_1_year, tone: "bad" },
  ];
}

function identityBars(ages: Breakdown["identity_age"]): AgeBar[] {
  return [
    { label: "Unknown", count: ages.unknown, tone: "unknown" },
    { label: "Under 90 days", count: ages.under_90_days, tone: "plain" },
    { label: "90 days to 1 year", count: ages.from_90_days_to_1_year, tone: "plain" },
    { label: "1 to 3 years", count: ages.from_1_to_3_years, tone: "plain" },
    { label: "Over 3 years", count: ages.over_3_years, tone: "plain" },
  ];
}

/**
 * One column per age, scaled to the tallest. It is a list, so each column reads as its label and
 * count.
 */
function AgeBars({ bars, label }: { bars: AgeBar[]; label: string }) {
  const max = Math.max(1, ...bars.map((bar) => bar.count));
  return (
    <ul className="agebars" aria-label={label}>
      {bars.map((bar) => (
        <li key={bar.label} className={bar.tone}>
          <span className="visually-hidden">{bar.label}: </span>
          <b>{bar.count.toLocaleString("en-GB")}</b>
          <span className="col" aria-hidden="true">
            <i
              style={{ height: bar.count === 0 ? 0 : `${Math.max(2, (bar.count / max) * 100)}%` }}
            />
          </span>
          <span className="al" aria-hidden="true">
            {bar.label}
          </span>
        </li>
      ))}
    </ul>
  );
}

const AGE_MODES: readonly [AgeMode, string][] = [
  ["credential", "Credential age"],
  ["identity", "Identity age"],
];

function AgeBody({ mode, breakdown }: { mode: AgeMode; breakdown: Breakdown }) {
  if (mode === "credential") {
    const ages = breakdown.credential_age;
    const bars = credentialBars(ages);
    if (bars.every((bar) => bar.count === 0)) return <p className="muted">No credentials yet.</p>;
    return (
      <>
        <AgeBars bars={bars} label="Credentials by age" />
        <p className="tnote">
          Stored secrets, keys, certificates and tokens, by when they were created, or became valid
          where the source does not say: rotating one creates a new one. Federated credentials store
          nothing, so they have no age. Unknown: the source said neither.
        </p>
        <UnverifiedNote
          count={ages.unverified}
          what={["credential", "credentials"]}
          linked={false}
        />
      </>
    );
  }
  const ages = breakdown.identity_age;
  const bars = identityBars(ages);
  if (bars.every((bar) => bar.count === 0)) return <p className="muted">No identities yet.</p>;
  return (
    <>
      <AgeBars bars={bars} label="Identities by age" />
      <p className="tnote">
        When the source created each identity. Unknown: the source did not say.
      </p>
      <UnverifiedNote count={ages.unverified} what={["identity", "identities"]} linked={true} />
    </>
  );
}

/** How long ago credentials and identities were created. Unknown dates are shown apart. */
export function AgePanel({ breakdown }: { breakdown: Loadable<Breakdown> }) {
  const [mode, setMode] = useState<AgeMode>("credential");
  return (
    <Panel span={4} title="Age">
      <fieldset className="seg-tabs">
        <legend className="visually-hidden">Show</legend>
        {AGE_MODES.map(([id, label]) => (
          <button key={id} type="button" aria-pressed={mode === id} onClick={() => setMode(id)}>
            {label}
          </button>
        ))}
      </fieldset>
      <Unloaded query={breakdown} what="how old the credentials and identities are" />
      {breakdown.data === undefined ? null : <AgeBody mode={mode} breakdown={breakdown.data} />}
    </Panel>
  );
}

type Owner = Breakdown["top_owners"][number];

/** One row per person. Bars are scaled to the person who owns the most. */
function OwnerRows({ owners }: { owners: Owner[] }) {
  if (owners.length === 0) {
    return <p className="muted">No source names a person as an owner yet.</p>;
  }
  const max = Math.max(1, ...owners.map((owner) => owner.owns.identities));
  return owners.map((owner) => {
    const count = owner.owns.identities;
    return (
      <div className="orow" key={owner.key}>
        <span className="av" aria-hidden="true">
          {initials(owner.display_name || owner.key)}
        </span>
        <Link className="hn" to={personPath(owner.key)}>
          {owner.display_name || owner.key}
        </Link>
        <span className="cbar" aria-hidden="true">
          <i style={{ width: `${Math.max(2, (count / max) * 100)}%` }} />
        </span>
        <b>
          {count.toLocaleString("en-GB")}
          <span className="visually-hidden">{count === 1 ? " identity" : " identities"}</span>
        </b>
      </div>
    );
  });
}

/** The people who own the most present identities, most first. */
export function TopOwnersPanel({ breakdown }: { breakdown: Loadable<Breakdown> }) {
  const owners = breakdown.data?.top_owners;
  return (
    <Panel span={5} title="Top owners" more={{ to: "/identities/people", text: "People" }}>
      <Unloaded query={breakdown} what="who owns the most identities" />
      {owners === undefined ? null : <OwnerRows owners={owners} />}
    </Panel>
  );
}
