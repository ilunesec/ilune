import { useState } from "react";
import { Link, useLocation, useParams } from "react-router";

import type { components } from "@/api/schema";
import { useUpdateScanner } from "@/scans/queries";
import { draftOf, settingsOf } from "@/scans/ScannerForm";
import { SetupPage } from "@/setup/SetupPage";
import { EntryBlock } from "@/sources/PasteStep";
import { type Scanner, useScanners, useSource } from "@/sources/queries";

type Source = components["schemas"]["Source"];

/** What the setup form hands over. The control plane stores neither. */
export interface ConnectState {
  method: string;
  clientId: string;
}

function Picker({ source, scanners }: { source: Source; scanners: Scanner[] }) {
  const [picked, setPicked] = useState("");
  const update = useUpdateScanner(picked);
  const scanner = scanners.find((one) => one.id === picked);
  const draft = scanner === undefined ? undefined : draftOf(scanner);
  // Undefined for a scanner without an environment, which the API requires to save one.
  const settings =
    draft === undefined
      ? undefined
      : settingsOf({ ...draft, sources: [...new Set([...draft.sources, source.id])] });
  return (
    <div className="form">
      <label>
        Scanner that scans it
        <small>
          Ilune adds the source to this scanner&apos;s list, so its uploads of the source are
          accepted.
        </small>
        <select
          value={picked}
          disabled={update.isPending}
          onChange={(event) => {
            update.reset();
            setPicked(event.currentTarget.value);
          }}
        >
          <option value="" disabled>
            Choose a scanner
          </option>
          {scanners.map((one) => (
            <option key={one.id} value={one.id}>
              {one.name}
            </option>
          ))}
        </select>
      </label>
      <span className="inline">
        <button
          type="button"
          className="btn primary"
          disabled={settings === undefined || update.isPending}
          onClick={() => settings !== undefined && update.mutate(settings)}
        >
          Add to the scanner&apos;s list
        </button>
      </span>
      {scanner !== undefined && settings === undefined ? (
        <p className="note">
          Choose this scanner&apos;s environment on{" "}
          <Link to={`/scanners/${scanner.id}`}>its page</Link> first.
        </p>
      ) : null}
      {update.isSuccess ? (
        <p className="note">
          {source.name} is on {update.data.name}&apos;s list. It shows as configured once that
          scanner checks in with the entry below in its file.
        </p>
      ) : null}
      {update.isError ? (
        <p className="form-error" role="alert">
          Not added: {update.error.message}
        </p>
      ) : null}
    </div>
  );
}

function ScannerChoice({ source }: { source: Source }) {
  const scanners = useScanners();
  if (scanners.data === undefined) {
    return scanners.isError ? (
      <p className="problem" role="alert">
        Ilune could not load the scanners: {scanners.error.message}
      </p>
    ) : (
      <p className="nogap">Loading scanners…</p>
    );
  }
  const active = scanners.data.filter((scanner) => scanner.retired_at === undefined);
  if (active.length > 0) return <Picker source={source} scanners={active} />;
  return (
    <p className="note">
      <strong>No scanner yet.</strong> Nothing may scan {source.name} until a scanner&apos;s list
      holds it. <Link to="/scans?add=scanner">Add a scanner</Link>
    </p>
  );
}

function Connect({ id }: { id: string }) {
  const source = useSource(id);
  const state = useLocation().state as ConnectState | null;
  if (source.data === undefined) {
    return source.isError ? (
      <p className="problem" role="alert">
        Ilune could not load the source: {source.error.message}
      </p>
    ) : (
      <p className="nogap">Loading the source…</p>
    );
  }
  return (
    <>
      <ScannerChoice source={source.data} />
      <p>
        Add this entry under <code>sources:</code> in the scanner&apos;s <code>ilune.yaml</code>. It
        names where the credential comes from, never the credential itself.
      </p>
      <EntryBlock source={source.data} credentialType={state?.method} clientId={state?.clientId} />
    </>
  );
}

/** Connects a scanner to a source that was just set up. */
export function ConnectPage() {
  const { id = "" } = useParams();
  return (
    <SetupPage title="Connect a scanner">
      <Connect key={id} id={id} />
    </SetupPage>
  );
}
