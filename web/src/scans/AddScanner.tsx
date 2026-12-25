import { type FormEvent, useState } from "react";
import { Link } from "react-router";

import { useServices } from "@/app/context";
import { CopyButton } from "@/identity/parts";
import { ScannerFields, draftOf, missing, settingsOf } from "@/scans/ScannerForm";
import { ShownOnce, TokenDaysField } from "@/scans/ShownOnce";
import { useAddScanner } from "@/scans/queries";

/**
 * The start of the scanner's ilune.yaml. The token always comes from a variable, never from the
 * file.
 */
function configFor(origin: string): string {
  return [
    "server:",
    `  url: "${origin}"`,
    '  token: "${ILUNE_TOKEN}"',
    "sources:",
    "  # One entry for each source you allowed, as its integration's page in the",
    "  # Ilune documentation shows. Ilune shows a source as configured in this",
    "  # scanner after the scanner's next check-in.",
  ].join("\n");
}

function NextSteps() {
  // The control plane's address, worked out the same way as in the API client.
  const { apiBase } = useServices().config;
  const config = configFor(apiBase === "" ? window.location.origin : apiBase);
  return (
    <>
      <p className="sub-h caps">
        Its configuration, <code>ilune.yaml</code>
      </p>
      <div className="code">
        <pre>{config}</pre>
        <CopyButton value={config} />
      </div>
      <p className="muted nogap">
        Beside the control plane, run <code>ilune run</code>, which checks in every 30 seconds and
        runs requested and scheduled scans. In a pipeline, run <code>ilune scan --upload</code> on
        the pipeline&apos;s schedule. Its last contact shows here after its first check-in.
      </p>
    </>
  );
}

/**
 * The panel on the Scanners tab that adds a scanner. It takes the settings, then shows the token
 * once. Closing the panel or pressing Done drops the response that contains the token.
 */
export function AddScanner({ onClose }: { onClose: () => void }) {
  const [draft, setDraft] = useState(draftOf);
  const [days, setDays] = useState(90);
  const add = useAddScanner();
  const close = () => {
    add.reset();
    onClose();
  };
  if (add.data !== undefined) {
    return (
      <section className="add-scn" aria-label="Add a scanner">
        <p className="sub-h caps">Scanner {add.data.scanner.name} added</p>
        <ShownOnce token={add.data.token} onDone={close}>
          <NextSteps />
        </ShownOnce>
      </section>
    );
  }
  const settings = settingsOf(draft);
  const ready = settings !== undefined;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (settings !== undefined) add.mutate({ ...settings, expires_in_days: days });
  };
  return (
    <form className="add-scn" aria-label="Add a scanner" onSubmit={submit}>
      <p className="sub-h caps">Add a scanner</p>
      <p className="intro">
        A scanner is an <code>ilune</code> command that runs where it can reach its sources, such as
        a CI job or a server in another network. Ilune knows it by its token, so each scanner gets
        its own.
      </p>
      <ScannerFields draft={draft} locked={add.isPending} onChange={setDraft} focus>
        <TokenDaysField days={days} locked={add.isPending} onChange={setDays} />
      </ScannerFields>
      <p className="muted fineprint">
        <strong>Source not in Ilune yet?</strong> Leave it out here. After creating the scanner,{" "}
        <Link to="/sources/new">add the source</Link> and choose this scanner.
      </p>
      <div className="inline actions">
        <button type="submit" className="btn primary" disabled={!ready || add.isPending}>
          {add.isPending ? "Creating…" : "Create scanner and token"}
        </button>
        <button type="button" className="btn" disabled={add.isPending} onClick={close}>
          Cancel
        </button>
        {ready ? null : <span className="muted">{missing(draft)}</span>}
      </div>
      {add.isError ? (
        <p className="form-error" role="alert">
          Not added: {add.error.message}
        </p>
      ) : null}
    </form>
  );
}
