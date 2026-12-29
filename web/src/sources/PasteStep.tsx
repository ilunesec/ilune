import { useState } from "react";

import type { components } from "@/api/schema";
import { CopyButton } from "@/identity/parts";
import { type Source, useScannerEntry } from "@/sources/queries";
import { PERMISSION_NOTES, areaList } from "@/sources/vocabulary";

type Integration = components["schemas"]["Integration"];

/**
 * A permission or set of permissions, with every area it reads. It is required if any of those
 * areas is.
 */
interface Grant {
  permissions: string;
  required: boolean;
  areas: string[];
}

function grantsOf(integration: Integration): Grant[] {
  const grants = new Map<string, Grant>();
  const entra = integration.id === "entra";
  for (const unit of integration.units) {
    if (unit.permissions.length === 0) continue;
    // Entra's required areas already need it, so it is not one more thing to grant.
    const own =
      entra && !unit.required
        ? unit.permissions.filter((permission) => permission !== "Application.Read.All")
        : unit.permissions;
    const permissions = own.join(", ");
    const grant = grants.get(permissions) ?? { permissions, required: false, areas: [] };
    grant.required ||= unit.required;
    grant.areas.push(unit.id);
    grants.set(permissions, grant);
  }
  // It adds detail to owners and reads no area of its own, so /integrations never names it.
  if (entra) {
    const permissions = "User.ReadBasic.All";
    grants.set(permissions, { permissions, required: false, areas: [] });
  }
  return [...grants.values()].toSorted((a, b) => Number(b.required) - Number(a.required));
}

function Permissions({ integration }: { integration: Integration }) {
  return (
    <div className="perms">
      {grantsOf(integration).map((grant) => (
        <div key={grant.permissions} className="perm">
          <strong>{grant.permissions}</strong>
          <span className="muted">{grant.required ? "Required" : "Optional"}</span>
          <small>
            {[areaList(integration.id, grant.areas), PERMISSION_NOTES[grant.permissions]]
              .filter(Boolean)
              .join(". ")}
          </small>
        </div>
      ))}
    </div>
  );
}

/**
 * The entry to copy. While the entry for another type is being written, or if that failed, the
 * one shown is for the previous type. It then says so and offers no Copy.
 */
function EntryCode(props: { entry: string; waitingFor: string | undefined; stale: boolean }) {
  const current = props.waitingFor === undefined && !props.stale;
  return (
    <>
      {props.waitingFor === undefined ? null : (
        <p className="nogap">
          <output>
            Writing the entry for {props.waitingFor}; the one below is the previous type&apos;s.
          </output>
        </p>
      )}
      <div className="code" aria-busy={props.waitingFor !== undefined}>
        <pre>{props.entry}</pre>
        {current ? <CopyButton value={props.entry} /> : null}
      </div>
    </>
  );
}

function EntryBlock({ source }: { source: Source }) {
  const [asked, setAsked] = useState<string | undefined>(undefined);
  // The type shown when another was asked for. If the new type fails, the cached entry for this one
  // stays on screen with the picker.
  const [shown, setShown] = useState<string | undefined>(undefined);
  const entry = useScannerEntry(source.id, asked);
  const fallback = useScannerEntry(source.id, shown);
  const data = entry.data ?? fallback.data;
  const ask = (type: string) => {
    if (entry.isSuccess && !entry.isPlaceholderData) setShown(asked);
    setAsked(type);
  };
  if (data === undefined) {
    return entry.isError ? (
      <p className="problem" role="alert">
        Ilune could not write the entry: {entry.error.message}
      </p>
    ) : (
      <p className="nogap">Writing the entry…</p>
    );
  }
  return (
    <>
      <label className="form credential-type">
        Credential type
        <small>How the scanner signs in. The recommended type needs no stored secret.</small>
        <select
          value={asked ?? data.credential_type}
          onChange={(event) => ask(event.currentTarget.value)}
        >
          {data.credential_types.map((type) => (
            <option key={type} value={type}>
              {type}
            </option>
          ))}
        </select>
      </label>
      {entry.isError ? (
        <p className="problem" role="alert">
          Ilune could not write the entry for {asked}: {entry.error.message}
          {" The entry below is still the previous type's."}
        </p>
      ) : null}
      <EntryCode
        entry={data.entry}
        waitingFor={entry.isPlaceholderData ? asked : undefined}
        stale={entry.isError}
      />
      <p className="muted nogap">
        Replace each value in angle brackets, such as <code>&lt;application (client) ID&gt;</code>,
        then run <code>ilune validate</code> on the scanner: it warns about any you missed. A
        scanner running <code>ilune run</code> picks the source up at its next check-in.
      </p>
    </>
  );
}

export function PasteStep(props: {
  integration: Integration | undefined;
  created: Source | undefined;
}) {
  const { integration, created } = props;
  return (
    <li>
      <h2>Give the scanner access and paste its entry</h2>
      {integration === undefined ? (
        <p className="muted">Choose a source first.</p>
      ) : (
        <>
          <p className="nogap">
            Give the scanner&apos;s identity these read-only permissions in{" "}
            {integration.display_name}:
          </p>
          <Permissions integration={integration} />
          {created === undefined ? (
            <p className="muted">Create the source to get its entry for the scanner.</p>
          ) : (
            <>
              <p className="nogap">
                Add this entry under <code>sources:</code> in the scanner&apos;s{" "}
                <code>ilune.yaml</code>. It names where the credential comes from, never the
                credential itself.
              </p>
              <EntryBlock source={created} />
            </>
          )}
        </>
      )}
    </li>
  );
}
