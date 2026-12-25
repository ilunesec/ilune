import { type FormEvent, use, useState } from "react";

import {
  type Draft,
  KINDS,
  type Kind,
  LIMIT_FIELD,
  draftOf,
  emptyDraft,
  limitIsNotIssuer,
  missing,
  settingsOf,
} from "@/access/providerDraft";
import {
  NoticeContext,
  type ProviderSettings,
  type SignInProvider,
  failureText,
  isGone,
  useAddProvider,
  useUpdateProvider,
} from "@/access/signin";
import { CopyButton } from "@/identity/parts";
import { SourceMark } from "@/shell/SourceMark";

/** What the form tells the tab after a save. `added` is true for a new provider. */
export type Saved = { name: string; added: boolean };

function KindPicker(props: { kind: Kind; locked: boolean; onPick: (kind: Kind) => void }) {
  return (
    <fieldset className="pick-grid kinds">
      <legend className="visually-hidden">Type of provider</legend>
      {KINDS.map(({ kind, label }) => (
        <button
          key={kind}
          type="button"
          className="pick"
          aria-pressed={props.kind === kind}
          disabled={props.locked}
          onClick={() => props.onPick(kind)}
        >
          <SourceMark integration={kind} className="mark" />
          <span>{label}</span>
        </button>
      ))}
    </fieldset>
  );
}

export function RedirectUri({ uri }: { uri: string }) {
  return (
    <div className="redirect-uri">
      <p className="sub-h">
        Redirect URI. Register this in the provider as the application&apos;s redirect (reply) URI.
      </p>
      <div className="code">
        <pre>{uri}</pre>
        <CopyButton value={uri} />
      </div>
    </div>
  );
}

function secretHelp(kind: Kind, saved: SignInProvider | undefined): string {
  const lead = limitIsNotIssuer(kind)
    ? "Required. "
    : "Optional: leave it empty for a public client, which signs in with PKCE alone. ";
  const keeps = saved !== undefined && saved.has_secret !== false;
  const start = keeps ? "Leave it empty to keep the secret Dex holds. " : lead;
  return (
    `${start}Ilune passes the secret to its sign-in service and does not keep it. You can ` +
    "replace it later, but not view it."
  );
}

/**
 * The help text that says which edits need the client secret again. Dex sends the secret to the
 * issuer, so the form asks for it before it can go to another issuer, tenant or app.
 */
function secretAgain(provider: SignInProvider, kind: Kind): string {
  if (provider.has_secret === false) return "This provider has no client secret.";
  if (kind === "entra") {
    return (
      "Changing the tenant ID or client ID needs the client secret again; changing only the " +
      "button text does not."
    );
  }
  if (limitIsNotIssuer(kind)) {
    const limit = LIMIT_FIELD[kind].noun;
    return (
      `Changing the client ID needs the client secret again; changing only the button text or ` +
      `the ${limit} does not.`
    );
  }
  return (
    "Changing the issuer URL or client ID needs the client secret again; changing only the " +
    "button text does not."
  );
}

function Fields(props: {
  draft: Draft;
  saved: SignInProvider | undefined;
  locked: boolean;
  onChange: (draft: Draft) => void;
}) {
  const { draft, locked, onChange } = props;
  const limit = LIMIT_FIELD[draft.kind];
  return (
    <div className="form provider-fields">
      <label>
        Button text
        <small>Shown on the sign-in page, for example &quot;Contoso staff&quot;.</small>
        <input
          id="provider-name"
          value={draft.name}
          maxLength={64}
          autoComplete="off"
          placeholder="Contoso staff"
          disabled={locked}
          onChange={(event) => onChange({ ...draft, name: event.currentTarget.value })}
        />
      </label>
      <label>
        {limit.label}
        <small>{limit.help}</small>
        <input
          value={draft.limit}
          autoComplete="off"
          placeholder={limit.placeholder}
          disabled={locked}
          onChange={(event) => onChange({ ...draft, limit: event.currentTarget.value })}
        />
      </label>
      <label>
        Client ID
        <small>
          {draft.kind === "entra"
            ? "Application (client) ID of the app registration."
            : "The application's client ID."}
        </small>
        <input
          value={draft.clientId}
          autoComplete="off"
          disabled={locked}
          onChange={(event) => onChange({ ...draft, clientId: event.currentTarget.value })}
        />
      </label>
      <label>
        Client secret
        <small>{secretHelp(draft.kind, props.saved)}</small>
        <input
          type="password"
          value={draft.secret}
          autoComplete="off"
          disabled={locked}
          onChange={(event) => onChange({ ...draft, secret: event.currentTarget.value })}
        />
      </label>
    </div>
  );
}

/** Says why a save did not succeed. */
function saveFailure(error: Error, editing: boolean): string {
  if (!editing) {
    return failureText(error, {
      refused: "Not added",
      unsure:
        "Ilune could not tell whether the provider was added; check the list above before " +
        "trying again.",
    });
  }
  return failureText(error, {
    refused: "Not saved",
    unsure:
      "Ilune could not tell whether the changes were saved; check the list above before trying " +
      "again.",
  });
}

/**
 * Adds a provider or saves changes to one. The request that contained the secret is reset when
 * it ends, so the page does not keep the secret. A failed save keeps only the reason. If someone
 * else removed the provider being edited, a note appears above the list and the form returns to
 * Add.
 */
function useSave(
  editing: SignInProvider | undefined,
  then: { onSaved: (saved: Saved) => void; onGone: () => void },
) {
  const add = useAddProvider();
  const update = useUpdateProvider();
  const notice = use(NoticeContext);
  const [refused, setRefused] = useState<string | undefined>(undefined);
  const failed = (error: Error) => {
    if (editing === undefined || !isGone(error)) {
      setRefused(saveFailure(error, editing !== undefined));
      return;
    }
    notice(`${editing.name} no longer exists, so the changes were not saved.`);
    then.onGone();
  };
  const handlers = {
    onSuccess: (provider: SignInProvider) =>
      then.onSaved({ name: provider.name, added: editing === undefined }),
    onError: failed,
    onSettled: () => {
      add.reset();
      update.reset();
    },
  };
  const save = (body: ProviderSettings) => {
    setRefused(undefined);
    if (editing === undefined) add.mutate(body, handlers);
    else update.mutate({ id: editing.id, body }, handlers);
  };
  return { save, pending: add.isPending || update.isPending, refused };
}

function submitLabel(editing: boolean, pending: boolean): string {
  if (editing) return pending ? "Saving…" : "Save changes";
  return pending ? "Adding…" : "Add provider";
}

function Actions(props: {
  editing: boolean;
  blocked: string | undefined;
  pending: boolean;
  onCancel: () => void;
}) {
  return (
    <div className="inline actions">
      <button
        type="submit"
        className="btn primary"
        disabled={props.blocked !== undefined || props.pending}
      >
        {submitLabel(props.editing, props.pending)}
      </button>
      {props.editing ? (
        <button type="button" className="btn" disabled={props.pending} onClick={props.onCancel}>
          Cancel
        </button>
      ) : null}
      <span className="muted" aria-live="polite">
        {props.blocked}
      </span>
    </div>
  );
}

/**
 * The form that adds or edits a sign-in provider. The secret is sent once. The form and the
 * request then drop it, whether the save succeeds or not.
 */
export function ProviderForm(props: {
  editing: SignInProvider | undefined;
  redirectUri: string | undefined;
  onSaved: (saved: Saved) => void;
  onGone: () => void;
  onCancel: () => void;
}) {
  const { editing } = props;
  const [draft, setDraft] = useState<Draft>(() =>
    editing === undefined ? emptyDraft("entra") : draftOf(editing),
  );
  const { save, pending, refused } = useSave(editing, {
    onSaved: (saved) => {
      setDraft(emptyDraft("entra"));
      props.onSaved(saved);
    },
    onGone: props.onGone,
  });
  const blocked = missing(draft, editing);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (blocked !== undefined || pending) return;
    save(settingsOf(draft));
    // Clear the secret as soon as it is sent. After a refusal the person types it again.
    setDraft({ ...draft, secret: "" });
  };
  return (
    <form
      className="provider-form"
      aria-label={editing === undefined ? "Add a sign-in provider" : `Edit ${editing.name}`}
      onSubmit={submit}
    >
      {editing === undefined ? (
        <KindPicker
          kind={draft.kind}
          locked={pending}
          onPick={(kind) => setDraft({ ...emptyDraft(kind), name: draft.name })}
        />
      ) : (
        <p className="muted">{secretAgain(editing, draft.kind)}</p>
      )}
      {props.redirectUri === undefined ? null : <RedirectUri uri={props.redirectUri} />}
      <Fields draft={draft} saved={editing} locked={pending} onChange={setDraft} />
      <p className="muted fineprint">
        Each provider page in the documentation lists the steps to register Ilune with it.
      </p>
      <Actions
        editing={editing !== undefined}
        blocked={blocked}
        pending={pending}
        onCancel={props.onCancel}
      />
      {refused === undefined ? null : (
        <p className="form-error" role="alert">
          {refused}
        </p>
      )}
    </form>
  );
}
