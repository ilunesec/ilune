import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";

import { useCan } from "@/access/access";
import { unwrap } from "@/api/client";
import { useServices } from "@/app/context";
import type { Owner } from "@/identity/queries";
import { usePeople } from "@/people/queries";

/** Reloads everything that shows the object's owners or depends on them. */
function useRefreshOwners(objectId: string) {
  const client = useQueryClient();
  return () =>
    Promise.all(
      [
        ["owners", objectId],
        ["identity", objectId],
        ["identities"],
        ["identity-facets"],
        ["people"],
      ].map((queryKey) => client.invalidateQueries({ queryKey })),
    );
}

function useOwnerChanges(objectId: string) {
  const { api } = useServices();
  const refresh = useRefreshOwners(objectId);
  const assign = useMutation({
    mutationFn: async (key: string) =>
      unwrap(
        await api.POST("/objects/{id}/owners", {
          params: { path: { id: objectId } },
          body: { key },
        }),
      ),
    onSuccess: refresh,
  });
  const remove = useMutation({
    mutationFn: async (key: string) =>
      unwrap(
        await api.DELETE("/objects/{id}/owners", {
          params: { path: { id: objectId }, query: { key } },
        }),
      ),
    onSuccess: refresh,
  });
  return { assign, remove };
}

/** Removes an owner assigned in Ilune. Owners from a source are changed in that source. */
export function RemoveOwner(props: { objectId: string; owner: Owner }) {
  const can = useCan();
  const { remove } = useOwnerChanges(props.objectId);
  if (props.owner.method !== "manual" || !can("removeOwner")) return null;
  return (
    <>
      <button
        type="button"
        className="linkbtn"
        disabled={remove.isPending}
        onClick={() => remove.mutate(props.owner.key)}
      >
        {remove.isPending ? "Removing…" : "Remove"}
      </button>
      {remove.isError ? (
        <span className="problem" role="alert">
          {" "}
          Ilune could not remove this owner: {remove.error.message}
        </span>
      ) : null}
    </>
  );
}

function Choices(props: {
  q: string;
  taken: Set<string>;
  onPick: (key: string) => void;
  busy: boolean;
}) {
  const people = usePeople(props.q);
  // An owner whose account is gone is the problem being fixed, so do not offer such accounts.
  const choices = (people.data ?? [])
    .filter((person) => !props.taken.has(person.key))
    .filter((person) => person.account_state !== "disabled" && person.account_state !== "deleted")
    .slice(0, 8);
  // Hide the results of an earlier search until this one answers, so nobody is assigned by mistake.
  if (people.isPending || people.isPlaceholderData) return <p className="nogap">Loading people…</p>;
  if (people.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not load people: {people.error.message} Try again in a moment.
      </p>
    );
  }
  // The text above the list says how to add someone who is missing. Current owners and inactive
  // accounts are left out, so a search can match people and still offer nobody.
  if (choices.length === 0) {
    return (
      <p className="nogap">
        {props.q.trim() === ""
          ? "Ilune has no one you can assign."
          : "No one you can assign matches your search."}
      </p>
    );
  }
  return (
    <ul className="choices">
      {choices.map((person) => (
        <li key={person.key}>
          <span>
            {person.display_name}
            <span className="sub">{person.contact}</span>
          </span>
          <button
            type="button"
            className="btn"
            disabled={props.busy}
            onClick={() => props.onPick(person.key)}
          >
            Assign
          </button>
        </li>
      ))}
    </ul>
  );
}

/** Assigns an owner from the people Ilune has seen in the sources. */
export function OwnerPicker(props: { objectId: string; owners: Owner[] }) {
  const can = useCan();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const scopeId = useId();
  const { assign } = useOwnerChanges(props.objectId);
  if (!can("assignOwner")) return null;
  if (!open) {
    return (
      <p className="nogap">
        <button type="button" className="btn" onClick={() => setOpen(true)}>
          {props.owners.length === 0 ? "Assign an owner" : "Add an owner"}
        </button>
      </p>
    );
  }
  return (
    <fieldset className="picker">
      <legend className="visually-hidden">Assign an owner</legend>
      <label className="search">
        <input
          type="search"
          placeholder="Search people your sources name as owners or sponsors"
          aria-label="Search people to assign"
          aria-describedby={scopeId}
          value={q}
          maxLength={200}
          onChange={(event) => setQ(event.currentTarget.value)}
        />
      </label>
      {/* Say this before any search. People expect to find anyone, but an owner must be an
          account a source knows, so that Ilune can tell when it is disabled or deleted. */}
      <p id={scopeId} className="muted nogap">
        Ilune lists the people with an active account that your sources name as an owner or sponsor.
        To assign someone else, first name them as an owner in a source that records owners, such as
        Microsoft Entra ID. Ilune lists them after its next scan. The owner you assign is kept in
        Ilune, beside any owners the source records, and the source is not changed.
      </p>
      <Choices
        q={q}
        taken={new Set(props.owners.map((owner) => owner.key))}
        busy={assign.isPending}
        onPick={(key) => assign.mutate(key, { onSuccess: () => setOpen(false) })}
      />
      {assign.isError ? (
        <p className="problem" role="alert">
          Ilune could not assign that owner: {assign.error.message}
        </p>
      ) : null}
      <button type="button" className="linkbtn" onClick={() => setOpen(false)}>
        Cancel
      </button>
    </fieldset>
  );
}
