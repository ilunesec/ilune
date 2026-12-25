import { useState } from "react";

import { formatDate } from "@/identities/format";
import { SourceMark } from "@/shell/SourceMark";
import { type Source, useDeletedSources, usePurgeSource } from "@/sources/queries";

/** Purge asks for confirmation inline and says what is removed for good. */
function PurgeAction({ source, onRefresh }: { source: Source; onRefresh: () => void }) {
  const [asking, setAsking] = useState(false);
  const purge = usePurgeSource();
  // The server finishes the purge later. The page never refreshes itself, so it offers Refresh.
  if (source.purge_requested_at !== undefined) {
    return (
      <span className="inline">
        <span className="muted">Purging in the background</span>
        <button type="button" className="linkbtn" onClick={onRefresh}>
          Refresh
        </button>
      </span>
    );
  }
  if (!asking) {
    return (
      <button type="button" className="linkbtn danger" onClick={() => setAsking(true)}>
        Purge permanently
      </button>
    );
  }
  return (
    <span className="confirm-inline">
      <span>
        <strong>Purge {source.name}?</strong> Its identities, history and runs leave the database
        for good. This cannot be undone.
      </span>
      <span className="inline">
        <button
          type="button"
          className="btn danger"
          disabled={purge.isPending}
          onClick={() => purge.mutate(source.id)}
        >
          Purge
        </button>
        <button type="button" className="btn" onClick={() => setAsking(false)}>
          Cancel
        </button>
      </span>
      {purge.isError ? (
        <span className="form-error" role="alert">
          Not purged: {purge.error.message}
        </span>
      ) : null}
    </span>
  );
}

/** Deleted sources that an Administrator can purge. Ilune hides them everywhere else. */
export function DeletedSources() {
  const deleted = useDeletedSources();
  if (deleted.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not load the deleted sources: {deleted.error.message}
      </p>
    );
  }
  if (deleted.isPending) return <p className="nogap">Loading deleted sources…</p>;
  const list = deleted.data;
  if (list.length === 0) return null;
  return (
    <section className="block deleted-sources">
      <h2>Deleted sources</h2>
      <p className="muted">
        Their identities, history and runs are hidden from every page. Purging removes them from the
        database for good, and the audit log records it.
      </p>
      {list.map((source) => (
        <div key={source.id} className="perm">
          <span className="src">
            <SourceMark integration={source.integration} className="mark" />
            <strong>{source.name}</strong>
            <span className="muted">
              {" "}
              deleted
              {source.deleted_at === undefined ? "" : ` on ${formatDate(source.deleted_at)}`}
              {source.deleted_by === undefined ? "" : ` by ${source.deleted_by}`}
            </span>
          </span>
          <PurgeAction source={source} onRefresh={() => void deleted.refetch()} />
        </div>
      ))}
    </section>
  );
}
