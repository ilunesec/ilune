import { Link, useLocation } from "react-router";

import type { components } from "@/api/schema";
import { useUpdateScanner } from "@/scans/queries";
import { draftOf, settingsOf } from "@/scans/ScannerForm";
import type { ConnectState } from "@/setup/ConnectPage";
import { EntryBlock } from "@/setup/EntryBlock";
import type { Scanner } from "@/sources/queries";

type Source = components["schemas"]["Source"];

/** Puts the source on a scanner's list, and shows the entry to add to that scanner's file. */
export function AddToScanner({ source, scanner }: { source: Source; scanner: Scanner }) {
  const state = useLocation().state as ConnectState | null;
  const update = useUpdateScanner(scanner.id);
  const draft = draftOf(scanner);
  // Undefined for a scanner without an environment, which the API requires to save one.
  const settings = settingsOf({ ...draft, sources: [...new Set([...draft.sources, source.id])] });
  return (
    <>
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
      {settings === undefined ? (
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
      <p>
        Add this entry under <code>sources:</code> in the scanner&apos;s <code>ilune.yaml</code>. It
        names where the credential comes from, never the credential itself.
      </p>
      <EntryBlock source={source} credentialType={state?.method} clientId={state?.clientId} />
    </>
  );
}
