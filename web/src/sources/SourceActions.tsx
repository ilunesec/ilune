import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { plural } from "@/identities/format";
import { type Source, useDeleteSource, useSetEnabled } from "@/sources/queries";

/** The confirmation the page shows, if any. */
export type Asking = "disable" | "delete" | undefined;

/** Says that a disabled source is not refreshing. Whoever may change it gets Enable. */
export function DisabledNote({ source, canEnable }: { source: Source; canEnable: boolean }) {
  const setEnabled = useSetEnabled(source.id);
  return (
    <div className="note warn source-state">
      <strong>Disabled.</strong> Ilune requests no scans of this source and its inventory is shown
      as not refreshing. Its identities and history stay.
      {canEnable ? (
        <>
          {" "}
          <button
            type="button"
            className="linkbtn"
            disabled={setEnabled.isPending}
            onClick={() => setEnabled.mutate({ source, enabled: true })}
          >
            Enable it
          </button>
        </>
      ) : null}
      {setEnabled.isError ? (
        <p className="form-error" role="alert">
          Not enabled: {setEnabled.error.message}
        </p>
      ) : null}
    </div>
  );
}

/** A link to connect the source's first scanner, or one more. */
function ConnectLink({ id, another }: { id: string; another: boolean }) {
  return (
    <Link className="btn" to={`/sources/${id}/connect${another ? "?another" : ""}`}>
      {another ? "Connect another scanner" : "Connect a scanner"}
    </Link>
  );
}

export function HeadActions(props: {
  source: Source;
  canDisable: boolean;
  canDelete: boolean;
  onAsk: (asking: Asking) => void;
  /** Undefined until the scanners are known, or for a role that cannot add one. */
  scanned: boolean | undefined;
}) {
  const disable = props.canDisable && props.source.enabled;
  if ([disable, props.canDelete, props.scanned !== undefined].every((shown) => !shown)) {
    return null;
  }
  return (
    <div className="head-actions">
      {props.scanned === undefined ? null : (
        <ConnectLink id={props.source.id} another={props.scanned} />
      )}
      {disable ? (
        <button type="button" className="btn" onClick={() => props.onAsk("disable")}>
          Disable
        </button>
      ) : null}
      {props.canDelete ? (
        <button type="button" className="btn danger" onClick={() => props.onAsk("delete")}>
          Delete
        </button>
      ) : null}
    </div>
  );
}

function ConfirmDisable({ source, onClose }: { source: Source; onClose: () => void }) {
  const setEnabled = useSetEnabled(source.id);
  return (
    <div className="note warn confirm-panel">
      <strong>Disable {source.name}?</strong> Ilune stops requesting scans of it and cancels its
      open scan requests. Its identities stay, shown as not refreshing. You can enable it again at
      any time.
      <div className="inline">
        <button
          type="button"
          className="btn danger"
          disabled={setEnabled.isPending}
          onClick={() => setEnabled.mutate({ source, enabled: false }, { onSuccess: onClose })}
        >
          Disable source
        </button>
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
      </div>
      {setEnabled.isError ? (
        <p className="form-error" role="alert">
          Not disabled: {setEnabled.error.message}
        </p>
      ) : null}
    </div>
  );
}

function ConfirmDelete(props: {
  source: Source;
  identities: number | undefined;
  onClose: () => void;
}) {
  const { source } = props;
  const [typed, setTyped] = useState("");
  const remove = useDeleteSource();
  const navigate = useNavigate();
  const held =
    props.identities === undefined
      ? "identities"
      : plural(props.identities, "identity", "identities");
  const confirm = () => {
    // Leave as soon as the source is deleted, before the reloads show the page without it.
    remove.mutate(source.id, { onSuccess: () => void navigate("/sources") });
  };
  return (
    <div className="note warn confirm-panel">
      <strong>Delete {source.name}?</strong> Its {held}, their history and its runs disappear from
      every page at once, and its open scan requests are cancelled. An Administrator can purge them
      for good afterwards; until then they are kept, hidden.
      <label className="form confirm-name">
        <span>
          Type <code>{source.name}</code> to confirm
        </span>
        <input
          value={typed}
          autoComplete="off"
          spellCheck={false}
          onChange={(event) => setTyped(event.currentTarget.value)}
        />
      </label>
      <div className="inline">
        <button
          type="button"
          className="btn danger"
          disabled={typed !== source.name || remove.isPending}
          onClick={confirm}
        >
          Delete source
        </button>
        <button type="button" className="btn" disabled={remove.isPending} onClick={props.onClose}>
          Cancel
        </button>
      </div>
      {remove.isError ? (
        <p className="form-error" role="alert">
          Not deleted: {remove.error.message}
        </p>
      ) : null}
    </div>
  );
}

export function ConfirmPanel(props: {
  asking: Asking;
  source: Source;
  identities: number | undefined;
  onClose: () => void;
}) {
  if (props.asking === "disable") {
    return <ConfirmDisable source={props.source} onClose={props.onClose} />;
  }
  if (props.asking === "delete") {
    return (
      <ConfirmDelete source={props.source} identities={props.identities} onClose={props.onClose} />
    );
  }
  return null;
}
