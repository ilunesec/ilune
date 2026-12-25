import { type ReactNode, use, useEffect, useRef, useState } from "react";

import { ProviderForm, RedirectUri, type Saved } from "@/access/ProviderForm";
import { ReplaceSecret } from "@/access/ReplaceSecret";
import { markOf } from "@/access/providerDraft";
import {
  NoticeContext,
  type SignInProvider,
  failureText,
  isGone,
  useRemoveProvider,
  useSignInProviders,
} from "@/access/signin";
import { plural } from "@/identities/format";
import { SourceMark } from "@/shell/SourceMark";
import { RefreshButton, RefreshProblem, isStale } from "@/sources/parts";

const TYPE_LABELS: Record<SignInProvider["type"], string> = {
  local: "Ilune (local accounts)",
  entra: "Microsoft Entra ID",
  google: "Google Workspace",
  github: "GitHub",
  oidc: "OpenID Connect",
  other: "Set in Dex's own file",
};

/**
 * Puts a limit on who can sign in into words. A limit that the API leaves out or sends empty
 * reads as not recorded, never as no limit.
 */
function limit(items: string[] | string | undefined, lead: string, what: string): string {
  const list = (typeof items === "string" ? [items] : (items ?? [])).filter((item) => item !== "");
  return list.length === 0 ? `${what} not recorded` : `${lead} ${list.join(", ")}`;
}

/** Says who can sign in through each type of provider. */
const LIMITED_TO: Record<SignInProvider["type"], (provider: SignInProvider) => string> = {
  local: () => "Accounts you create on the Users tab",
  entra: (provider) => limit(provider.tenant_id, "Accounts in tenant", "Tenant"),
  google: (provider) => limit(provider.hosted_domains, "Accounts in", "Workspace domains"),
  github: (provider) => limit(provider.orgs, "Members of", "Organizations"),
  oidc: () => "Whoever the provider lets sign in to the app",
  other: () => "As Dex's own file sets it",
};

/**
 * Says whether local accounts need a one-time code at sign-in. Returns an empty string if the
 * control plane does not say.
 */
function totpNote(provider: SignInProvider, totpRequired: boolean | undefined): string {
  if (provider.type !== "local" || totpRequired === undefined) return "";
  return totpRequired
    ? " · authenticator app required at sign-in"
    : " · authenticator app not required at sign-in";
}

/**
 * The line under a provider's name. It identifies the provider's app and never shows its secret.
 */
function detailOf(provider: SignInProvider): string | undefined {
  if (provider.type === "local") return "Built in. Manage them on the Users tab.";
  if (provider.read_only) return "Configured in Dex's own file; change it there.";
  const parts = [
    provider.client_id === undefined ? undefined : `Client ID ${provider.client_id}`,
    provider.type === "oidc" ? provider.issuer : undefined,
    provider.has_secret === false ? "No client secret (public client)" : undefined,
  ];
  return parts.filter((part) => part !== undefined).join(" · ");
}

/** Each action button has an ID, so focus can return to it when a panel closes. */
const editId = (provider: SignInProvider) => `edit-${provider.id}`;
const askId = (provider: SignInProvider, asking: Asking) => `${asking}-${provider.id}`;

/**
 * Moves focus after the next frame is drawn. If the element is not there, such as an Edit button
 * hidden by an open panel, focus goes to the list's heading so that it is not lost.
 */
function focusLater(id: string) {
  requestAnimationFrame(() => {
    const target = document.getElementById(id) ?? document.getElementById("methods-h");
    target?.focus();
  });
}

type Asking = "secret" | "remove";

function removedNote(name: string): ReactNode {
  return (
    <>
      <strong>{name} removed.</strong> The people who signed in with it keep their roles.
    </>
  );
}

function RemoveFailed({ error }: { error: Error }) {
  return (
    <p className="form-error" role="alert">
      {failureText(error, {
        refused: "Not removed",
        unsure:
          "Ilune could not tell whether the provider was removed; the list reloads to show it.",
      })}
    </p>
  );
}

function RemovePanel(props: {
  provider: SignInProvider;
  onRemoved: () => void;
  onClose: () => void;
}) {
  const { provider } = props;
  const remove = useRemoveProvider();
  const notice = use(NoticeContext);
  // The Remove button that opened the panel is gone, so focus the safe choice, Cancel.
  const cancel = useRef<HTMLButtonElement>(null);
  useEffect(() => cancel.current?.focus(), []);
  const removed = (text: ReactNode) => {
    notice(text);
    props.onRemoved();
  };
  const confirm = () => {
    notice(undefined);
    remove.mutate(provider.id, {
      onSuccess: () => removed(removedNote(provider.name)),
      onError: (error) => {
        if (isGone(error)) removed(`${provider.name} was already removed. The list reloads.`);
      },
    });
  };
  return (
    <div className="note warn confirm-panel">
      <span>
        <strong>Remove {provider.name}?</strong>{" "}
        {plural(provider.people, "person signs", "people sign")} in this way. They keep their roles
        but cannot sign in until another method is set up for them. Their open sessions end where
        Dex allows it, and otherwise when they expire.
      </span>
      <div className="inline">
        <button type="button" className="btn danger" disabled={remove.isPending} onClick={confirm}>
          {remove.isPending ? "Removing…" : "Remove"}
        </button>
        <button
          ref={cancel}
          type="button"
          className="btn"
          disabled={remove.isPending}
          onClick={props.onClose}
        >
          Cancel
        </button>
      </div>
      {remove.isError && !isGone(remove.error) ? <RemoveFailed error={remove.error} /> : null}
    </div>
  );
}

function ProviderActions(props: {
  provider: SignInProvider;
  onEdit: () => void;
  onAsk: (asking: Asking) => void;
}) {
  const { provider } = props;
  return (
    <span className="row-actions">
      <button
        id={editId(provider)}
        type="button"
        className="linkbtn"
        aria-label={`Edit ${provider.name}`}
        onClick={props.onEdit}
      >
        Edit
      </button>
      {/* A public client has no secret to replace. Edit adds one. */}
      {provider.has_secret === false ? null : (
        <button
          id={askId(provider, "secret")}
          type="button"
          className="linkbtn"
          aria-label={`Replace the client secret of ${provider.name}`}
          onClick={() => props.onAsk("secret")}
        >
          Replace secret
        </button>
      )}
      <button
        id={askId(provider, "remove")}
        type="button"
        className="linkbtn danger"
        aria-label={`Remove ${provider.name}`}
        onClick={() => props.onAsk("remove")}
      >
        Remove
      </button>
    </span>
  );
}

function AskPanel(props: {
  provider: SignInProvider;
  asking: Asking;
  onDone: (back: boolean) => void;
}) {
  const { provider } = props;
  if (props.asking === "secret") {
    return (
      <ReplaceSecret
        provider={provider}
        onClose={() => props.onDone(true)}
        onGone={() => props.onDone(false)}
      />
    );
  }
  return (
    <RemovePanel
      provider={provider}
      onRemoved={() => props.onDone(false)}
      onClose={() => props.onDone(true)}
    />
  );
}

/**
 * Warns that Dex still has the callback address from an earlier Ilune address. Sign-in through
 * this provider fails until the current callback is registered at the provider and the provider
 * is saved again in Ilune.
 */
function StaleCallback(props: { provider: SignInProvider; redirectUri: string | undefined }) {
  const { provider } = props;
  const saved = provider.stale_redirect_uri;
  return (
    <div className="note warn stale-callback">
      <p>
        <strong>Sign-in with {provider.name} fails until you register the new redirect URI.</strong>{" "}
        {saved === undefined || saved === "" ? (
          "Dex holds no redirect URI for it."
        ) : (
          <>
            Dex still holds the redirect URI it was saved with, <code>{saved}</code>, from an
            earlier address of Ilune.
          </>
        )}{" "}
        Register the redirect URI below with the provider, then select Edit and Save changes.
      </p>
      {props.redirectUri === undefined ? null : <RedirectUri uri={props.redirectUri} />}
    </div>
  );
}

function ProviderRow(props: {
  provider: SignInProvider;
  redirectUri: string | undefined;
  totpRequired: boolean | undefined;
  onEdit: () => void;
}) {
  const { provider } = props;
  const [asking, setAsking] = useState<Asking | undefined>(undefined);
  // Move focus back to the button that opened the panel. If the row may be gone, move it to the
  // heading.
  const done = (back: boolean) => {
    const opened = asking;
    setAsking(undefined);
    focusLater(back && opened !== undefined ? askId(provider, opened) : "methods-h");
  };
  return (
    <>
      <tr>
        <td>
          <span className="src">
            {provider.type === "local" ? null : (
              <SourceMark integration={markOf(provider)} className="mark" />
            )}
            <strong>{provider.name}</strong>
          </span>
          <div className="muted">{detailOf(provider)}</div>
        </td>
        <td>{TYPE_LABELS[provider.type]}</td>
        <td>
          {LIMITED_TO[provider.type](provider)}
          {totpNote(provider, props.totpRequired)}
        </td>
        <td className="r">{provider.people}</td>
        <td className="r">
          {provider.read_only || asking !== undefined ? null : (
            <ProviderActions provider={provider} onEdit={props.onEdit} onAsk={setAsking} />
          )}
        </td>
      </tr>
      {provider.stale_redirect_uri === undefined ? null : (
        <tr className="expand">
          <td colSpan={5}>
            <StaleCallback provider={provider} redirectUri={props.redirectUri} />
          </td>
        </tr>
      )}
      {asking === undefined ? null : (
        <tr className="expand">
          <td colSpan={5}>
            <AskPanel provider={provider} asking={asking} onDone={done} />
          </td>
        </tr>
      )}
    </>
  );
}

function ProviderTable(props: {
  providers: SignInProvider[];
  redirectUri: string | undefined;
  totpRequired: boolean | undefined;
  onEdit: (id: string) => void;
}) {
  if (props.providers.length === 0) return <p className="note">No sign-in methods yet.</p>;
  return (
    <div className="dt-wrap">
      <table className="dt users providers">
        <thead>
          <tr>
            <th className="caps">Method</th>
            <th className="caps">Type</th>
            <th className="caps">Limited to</th>
            <th className="caps r">People</th>
            <th>
              <span className="visually-hidden">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {props.providers.map((provider) => (
            <ProviderRow
              key={provider.id}
              provider={provider}
              redirectUri={props.redirectUri}
              totpRequired={props.totpRequired}
              onEdit={() => props.onEdit(provider.id)}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function savedNote(saved: Saved): ReactNode {
  if (!saved.added) {
    return (
      <>
        <strong>{saved.name} saved.</strong> The sign-in page shows the change at once.
      </>
    );
  }
  return (
    <>
      <strong>{saved.name} added.</strong> People can now choose &quot;{saved.name}&quot; on the
      sign-in page. Sign in with it once in a private window to check it.
    </>
  );
}

/** The list of sign-in methods, with the Add or Edit form below it. */
function Managed(props: {
  providers: SignInProvider[];
  redirectUri: string | undefined;
  totpRequired: boolean | undefined;
}) {
  const [editingId, setEditingId] = useState<string | undefined>(undefined);
  const [notice, setNotice] = useState<ReactNode>(undefined);
  const editing = props.providers.find((provider) => provider.id === editingId);
  const edit = (id: string) => {
    setNotice(undefined);
    setEditingId(id);
    focusLater("provider-name");
  };
  const cancel = () => {
    if (editing !== undefined) focusLater(editId(editing));
    setEditingId(undefined);
  };
  return (
    <NoticeContext value={setNotice}>
      {/* Mounted while empty, so screen readers announce the note when it appears. */}
      <div aria-live="polite">{notice === undefined ? null : <p className="note">{notice}</p>}</div>
      <section className="block" aria-labelledby="methods-h">
        <h2 id="methods-h" tabIndex={-1}>
          Sign-in methods
        </h2>
        <ProviderTable
          providers={props.providers}
          redirectUri={props.redirectUri}
          totpRequired={props.totpRequired}
          onEdit={edit}
        />
        <p className="muted fineprint">
          People who sign in for the first time, by any method, wait on the Users tab until you give
          them a role.
        </p>
      </section>
      <section className="block" aria-labelledby="provider-h">
        <h2 id="provider-h">
          {editing === undefined ? "Add a sign-in provider" : `Edit ${editing.name}`}
        </h2>
        <p>
          Let people sign in with your organization&apos;s accounts. Register Ilune as an
          application in the provider first, then enter its details here.
        </p>
        <ProviderForm
          key={editing?.id ?? "new"}
          editing={editing}
          redirectUri={props.redirectUri}
          onSaved={(done) => {
            setNotice(savedNote(done));
            // The form moves back to Add, so focus returns to the row that was edited.
            if (editing !== undefined) focusLater(editId(editing));
            setEditingId(undefined);
          }}
          onGone={() => {
            setEditingId(undefined);
            focusLater("methods-h");
          }}
          onCancel={cancel}
        />
      </section>
    </NoticeContext>
  );
}

function SignInBody({ query }: { query: ReturnType<typeof useSignInProviders> }) {
  if (query.data === undefined) {
    if (query.isError) {
      return (
        <p className="problem" role="alert">
          Ilune could not load the sign-in methods: {query.error.message} Try again in a moment.
        </p>
      );
    }
    return <p className="nogap">Loading sign-in methods…</p>;
  }
  if (!query.data.managed) {
    return (
      <p className="note">
        <strong>Sign-in is managed outside Ilune.</strong> This control plane trusts an identity
        provider directly, so people sign in, and are added, in that provider.
      </p>
    );
  }
  return (
    <Managed
      providers={query.data.providers}
      redirectUri={query.data.redirect_uri}
      totpRequired={query.data.totp_required}
    />
  );
}

/**
 * The Sign-in tab: how people sign in, and a form to add a provider. `what` is the sentence that
 * explains the tab.
 */
export function SignInTab({ what }: { what: string }) {
  const providers = useSignInProviders();
  return (
    <>
      <div className="tab-tools">
        <p className="tab-what">{what}</p>
        <RefreshButton queries={[providers]} />
      </div>
      <RefreshProblem stale={isStale(providers) ? ["the sign-in methods"] : []} />
      <SignInBody query={providers} />
    </>
  );
}
