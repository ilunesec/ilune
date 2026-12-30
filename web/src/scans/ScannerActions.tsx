import { type FormEvent, useState } from "react";

import { ScannerFields, draftOf, missing, settingsOf } from "@/scans/ScannerForm";
import { ShownOnce, TokenDaysField } from "@/scans/ShownOnce";
import { useReplaceScannerToken, useRetireScanner, useUpdateScanner } from "@/scans/queries";
import { formatDateTime } from "@/sources/parts";
import type { Scanner } from "@/sources/queries";
import { DAY_MS } from "@/identities/format";

/** The panel open under the scanner's heading, if any. */
export type Asking = { panel: "edit"; allow?: string } | { panel: "token" | "retire" } | undefined;

/** What the signed-in role may do to the scanner. */
type Rights = { edit: boolean; token: boolean; retire: boolean };

/**
 * The heading's actions. Each opens a panel below the heading. They hide while a panel is open,
 * so another panel cannot replace it and lose a token not yet copied. A retired scanner has
 * none.
 */
export function HeadActions(props: {
  scanner: Scanner;
  can: Rights;
  open: boolean;
  onAsk: (asking: Asking) => void;
}) {
  if (props.open || props.scanner.retired_at !== undefined) return null;
  const { can } = props;
  return (
    <>
      {can.edit ? (
        <button type="button" className="btn" onClick={() => props.onAsk({ panel: "edit" })}>
          Edit
        </button>
      ) : null}
      {can.token ? (
        <button type="button" className="btn" onClick={() => props.onAsk({ panel: "token" })}>
          Replace token
        </button>
      ) : null}
      {can.retire ? (
        <button
          type="button"
          className="btn danger"
          onClick={() => props.onAsk({ panel: "retire" })}
        >
          Retire
        </button>
      ) : null}
    </>
  );
}

/** The form to edit the scanner's settings. A source to allow starts ticked. */
function EditPanel(props: { scanner: Scanner; allow: string | undefined; onClose: () => void }) {
  const { scanner } = props;
  const [draft, setDraft] = useState(() => {
    const own = draftOf(scanner);
    const allow = props.allow;
    if (allow === undefined || own.sources.includes(allow)) return own;
    return { ...own, sources: [...own.sources, allow] };
  });
  const update = useUpdateScanner(scanner.id);
  const settings = settingsOf(draft);
  const ready = settings !== undefined;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (settings !== undefined) update.mutate(settings, { onSuccess: props.onClose });
  };
  return (
    <form className="add-scn" aria-label={`Edit ${scanner.name}`} onSubmit={submit}>
      <p className="sub-h caps">Edit {scanner.name}</p>
      <ScannerFields
        draft={draft}
        listed={scanner.sources}
        locked={update.isPending}
        onChange={setDraft}
      />
      <p className="muted fineprint">
        Taking a source off the list cancels the scans requested of this scanner for it.
      </p>
      <div className="inline actions">
        <button type="submit" className="btn primary" disabled={!ready || update.isPending}>
          {update.isPending ? "Saving…" : "Save"}
        </button>
        <button type="button" className="btn" disabled={update.isPending} onClick={props.onClose}>
          Cancel
        </button>
        {ready ? null : <span className="muted">{missing(draft)}</span>}
      </div>
      {update.isError ? (
        <p className="form-error" role="alert">
          Not saved: {update.error.message}
        </p>
      ) : null}
    </form>
  );
}

/**
 * When the scanner's earlier tokens stop working: when the newest of them expires, or a day
 * after the new one was made, whichever is first. Undefined if it had no usable token.
 */
function earlierUntil(earlier: string | undefined, created: string): string | undefined {
  // The page may have last seen a token that has expired since. It is not a usable one.
  if (earlier === undefined || Date.parse(earlier) <= Date.parse(created)) return undefined;
  return new Date(Math.min(Date.parse(earlier), Date.parse(created) + DAY_MS)).toISOString();
}

function earlierText(name: string, until: string | undefined, stopped: boolean): string {
  if (stopped) return `The earlier tokens of ${name} no longer work.`;
  if (until === undefined) return `${name} had no usable token, so this one is its only one.`;
  return `The earlier tokens of ${name} stop working by ${formatDateTime(until)}.`;
}

/**
 * Replaces the token. The new one is shown once. The earlier ones keep working for a day at most,
 * or stop at once if the old one has leaked.
 */
function TokenPanel({ scanner, onClose }: { scanner: Scanner; onClose: () => void }) {
  const [days, setDays] = useState(90);
  // The newest usable token's expiry at the time the new one was requested. The page then reloads.
  const [earlier, setEarlier] = useState<string | undefined>(undefined);
  const [leaked, setLeaked] = useState(false);
  const replace = useReplaceScannerToken(scanner.id);
  const close = () => {
    replace.reset();
    onClose();
  };
  if (replace.data !== undefined) {
    return (
      <section className="add-scn" aria-label="Replace the token">
        <ShownOnce token={replace.data} onDone={close}>
          <p className="nogap">
            {earlierText(scanner.name, earlierUntil(earlier, replace.data.created_at), leaked)}
          </p>
        </ShownOnce>
      </section>
    );
  }
  return (
    <section className="add-scn" aria-label="Replace the token">
      <p className="sub-h caps">Replace the token</p>
      <p className="intro">
        Ilune creates a new token and shows it once.
        {leaked
          ? null
          : " The current one keeps working for 24 hours at most, so you can update the scanner's" +
            " secret without a refused upload."}
      </p>
      <div className="form form-row">
        <TokenDaysField days={days} locked={replace.isPending} onChange={setDays} />
      </div>
      <label className="inline">
        <input
          type="checkbox"
          checked={leaked}
          disabled={replace.isPending}
          onChange={(event) => setLeaked(event.currentTarget.checked)}
        />{" "}
        The old token has leaked. Stop it now.
      </label>
      {leaked ? (
        <p className="muted fineprint">
          A running upload stops, and the scanner fails until it has the new token.
        </p>
      ) : null}
      <div className="inline actions">
        <button
          type="button"
          className="btn primary"
          disabled={replace.isPending}
          onClick={() => {
            setEarlier(scanner.token_expires_at);
            replace.mutate({ days, leaked });
          }}
        >
          {replace.isPending ? "Creating…" : "Create new token"}
        </button>
        <button type="button" className="btn" disabled={replace.isPending} onClick={close}>
          Cancel
        </button>
      </div>
      {replace.isError ? (
        <p className="form-error" role="alert">
          No token created: {replace.error.message}
        </p>
      ) : null}
    </section>
  );
}

function RetirePanel({ scanner, onClose }: { scanner: Scanner; onClose: () => void }) {
  const retire = useRetireScanner(scanner.id);
  return (
    <div className="note warn confirm-panel">
      <span>
        <strong>Retire {scanner.name}?</strong> Its tokens stop working at once, the scans waiting
        for it are cancelled, and nothing it sends is imported. Its runs stay, and its sources keep
        their inventory. A retired scanner cannot be brought back.
      </span>
      <div className="inline">
        <button
          type="button"
          className="btn danger"
          disabled={retire.isPending}
          onClick={() => retire.mutate(undefined, { onSuccess: onClose })}
        >
          Retire scanner
        </button>
        <button type="button" className="btn" disabled={retire.isPending} onClick={onClose}>
          Cancel
        </button>
      </div>
      {retire.isError ? (
        <p className="form-error" role="alert">
          Not retired: {retire.error.message}
        </p>
      ) : null}
    </div>
  );
}

export function ActionPanel(props: { asking: Asking; scanner: Scanner; onClose: () => void }) {
  const { asking, scanner, onClose } = props;
  if (asking === undefined || scanner.retired_at !== undefined) return null;
  if (asking.panel === "edit") {
    return <EditPanel scanner={scanner} allow={asking.allow} onClose={onClose} />;
  }
  if (asking.panel === "token") return <TokenPanel scanner={scanner} onClose={onClose} />;
  return <RetirePanel scanner={scanner} onClose={onClose} />;
}
