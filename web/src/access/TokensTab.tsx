import { createContext, type ReactNode, use, useEffect, useRef, useState } from "react";
import { Link } from "react-router";

import { useCan, useMe } from "@/access/access";
import { ApiError } from "@/api/client";
import { actorName, byActor, isMyActor } from "@/access/actors";
import { type User, useUsers } from "@/access/queries";
import { ROLE_LABELS } from "@/access/roles";
import { type APIToken, useRevokeToken, useTokens } from "@/access/tokens";
import { daysAgo, daysUntil, formatDate, inDays, plural } from "@/identities/format";
import {
  EXPIRING_DAYS,
  type Load,
  Loaded,
  RefreshButton,
  RefreshProblem,
  StateLabel,
  isStale,
  loadOf,
} from "@/sources/parts";

/**
 * Names the person who created each token. It is undefined for a list of the caller's own
 * tokens.
 */
type Creators =
  | { people: ReadonlyMap<string, User>; load: Load; query: ReturnType<typeof useUsers> }
  | undefined;

function TypeCell({ token }: { token: APIToken }) {
  if (token.scope === "scanner") {
    return (
      <>
        Scanner token
        {token.scanner_id === undefined ? null : (
          <div>
            <Link to={`/scanners/${token.scanner_id}`}>Its scanner</Link>
          </div>
        )}
      </>
    );
  }
  return <>API token, {ROLE_LABELS[token.role]} access</>;
}

function ExpiresCell({ token }: { token: APIToken }) {
  const days = daysUntil(token.expires_at);
  if (days < 0) return <span className="muted">Expired {formatDate(token.expires_at)}</span>;
  const on = formatDate(token.expires_at);
  if (token.revoked_at !== undefined || days > EXPIRING_DAYS) return on;
  return (
    <>
      <StateLabel tone="warn">{on}</StateLabel>
      <div className="muted">{inDays(days)}</div>
    </>
  );
}

/**
 * Says why a revoke failed. A refusal (4xx other than 404) changed nothing. After any other
 * failure the token may have been revoked. The list reloads in every case.
 */
function RevokeFailed({ error }: { error: Error }) {
  const refused = error instanceof ApiError && error.status < 500;
  return (
    <p className="form-error" role="alert">
      {refused
        ? `Not revoked: ${error.message}`
        : "Ilune could not tell whether the token was revoked; the list reloads to show it. " +
          `(${error.message})`}
    </p>
  );
}

/** A 404 means the token was already revoked, or the caller may not revoke it. */
function isGone(error: Error): boolean {
  return error instanceof ApiError && error.status === 404;
}

/** The note shown above the list when a revoke finds the token gone. */
const GONE =
  "That token is already revoked, or is not one you can revoke. The list reloads to show its " +
  "state.";

/** Lets a row leave a note above the list, because the note must stay when the row is gone. */
const NoticeContext = createContext<(text: string | undefined) => void>(() => undefined);

function RevokePanel(props: {
  token: APIToken;
  onRevoked: () => void;
  onGone: () => void;
  onClose: () => void;
}) {
  const { token, onClose } = props;
  const revoke = useRevokeToken();
  const notice = use(NoticeContext);
  // The Revoke button that opened the panel is gone, so focus the safe choice, Cancel.
  const cancel = useRef<HTMLButtonElement>(null);
  useEffect(() => cancel.current?.focus(), []);
  return (
    <div className="note warn confirm-panel">
      <span>
        <strong>Revoke {token.name}?</strong> Anything that uses it is refused from now on, and it
        cannot be brought back.
        {token.scope === "scanner"
          ? " If it is its scanner's last usable token, the scanner is retired and the scans " +
            "waiting for it are cancelled."
          : null}
      </span>
      <div className="inline">
        <button
          type="button"
          className="btn danger"
          disabled={revoke.isPending}
          onClick={() => {
            // Clear the note from an earlier revoke.
            notice(undefined);
            revoke.mutate(token.id, {
              onSuccess: props.onRevoked,
              onError: (error) => {
                if (isGone(error)) props.onGone();
              },
            });
          }}
        >
          Revoke
        </button>
        <button
          ref={cancel}
          type="button"
          className="btn"
          disabled={revoke.isPending}
          onClick={onClose}
        >
          Cancel
        </button>
      </div>
      {revoke.isError && !isGone(revoke.error) ? <RevokeFailed error={revoke.error} /> : null}
    </div>
  );
}

function CreatorCell({ token, creators }: { token: APIToken; creators: Creators }) {
  const me = useMe();
  if (creators === undefined) return null;
  return (
    <td>
      <Loaded load={creators.load}>{actorName(token.created_by, creators.people, me)}</Loaded>
    </td>
  );
}

/** The ID of a row's Revoke button, so focus can return to it after Cancel. */
function revokeId(token: APIToken): string {
  return `revoke-${token.id}`;
}

function RevokeCell(props: { token: APIToken; revoking: boolean; onRevoke: () => void }) {
  const { token } = props;
  if (token.revoked_at !== undefined) {
    return <span className="muted">Revoked {formatDate(token.revoked_at)}</span>;
  }
  // An expired token no longer works, so there is nothing to revoke.
  if (props.revoking || daysUntil(token.expires_at) < 0) return null;
  return (
    <button
      id={revokeId(token)}
      type="button"
      className="linkbtn danger"
      aria-label={`Revoke ${token.name}`}
      onClick={props.onRevoke}
    >
      Revoke
    </button>
  );
}

function TokenRow({ token, creators }: { token: APIToken; creators: Creators }) {
  const [revoking, setRevoking] = useState(false);
  const revoked = token.revoked_at !== undefined;
  const notice = use(NoticeContext);
  // The row's Revoke button is gone after a revoke, so move focus to the list's heading.
  const afterRevoke = () => {
    setRevoking(false);
    requestAnimationFrame(() => document.getElementById("tokens-h")?.focus());
  };
  // The reload may move the token's row to the revoked list, so put the reason above the list and
  // move focus to the heading.
  const gone = () => {
    notice(GONE);
    afterRevoke();
  };
  const cancelled = () => {
    setRevoking(false);
    // Move focus back to the row's Revoke button after it appears again, so keyboard users keep
    // their place.
    requestAnimationFrame(() => document.getElementById(revokeId(token))?.focus());
  };
  return (
    <>
      <tr className={revoked ? "absent" : undefined}>
        <td>
          <strong>{token.name}</strong>
        </td>
        <td>
          <TypeCell token={token} />
        </td>
        <CreatorCell token={token} creators={creators} />
        <td>{formatDate(token.created_at)}</td>
        <td>
          <ExpiresCell token={token} />
        </td>
        <td>
          {token.last_used_at === undefined ? (
            <span className="muted">Never used</span>
          ) : (
            daysAgo(token.last_used_at)
          )}
        </td>
        <td className="r">
          <RevokeCell token={token} revoking={revoking} onRevoke={() => setRevoking(true)} />
        </td>
      </tr>
      {revoking && !revoked ? (
        <tr className="expand">
          <td colSpan={creators === undefined ? 6 : 7}>
            <RevokePanel token={token} onRevoked={afterRevoke} onGone={gone} onClose={cancelled} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

function TokenTable({ tokens, creators }: { tokens: APIToken[]; creators: Creators }) {
  return (
    <div className="dt-wrap">
      <table className="dt users tokens">
        <thead>
          <tr>
            <th className="caps">Name</th>
            <th className="caps">Type</th>
            {creators === undefined ? null : <th className="caps">Created by</th>}
            <th className="caps">Created</th>
            <th className="caps">Expires</th>
            <th className="caps">Last used</th>
            <th>
              <span className="visually-hidden">Revoke</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {tokens.map((token) => (
            <TokenRow key={token.id} token={token} creators={creators} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Tokens(props: {
  query: ReturnType<typeof useTokens>;
  shown: APIToken[] | undefined;
  creators: Creators;
}) {
  const { query, shown } = props;
  if (shown === undefined) {
    if (query.isError) {
      return (
        <p className="problem" role="alert">
          Ilune could not load the tokens: {query.error.message} Try again in a moment.
        </p>
      );
    }
    return <p className="nogap">Loading tokens…</p>;
  }
  return <TokenLists tokens={shown} creators={props.creators} />;
}

function usable(token: APIToken): boolean {
  return token.revoked_at === undefined && daysUntil(token.expires_at) >= 0;
}

/** Revoked and expired tokens are kept as a record, hidden behind a toggle. */
function TokenLists({ tokens, creators }: { tokens: APIToken[]; creators: Creators }) {
  const [showSpent, setShowSpent] = useState(false);
  const live = tokens.filter(usable);
  const spent = tokens.filter((token) => !usable(token));
  return (
    <>
      {live.length === 0 ? (
        <p className="note">No usable tokens.</p>
      ) : (
        <TokenTable tokens={live} creators={creators} />
      )}
      {spent.length === 0 ? null : (
        <p className="spent-toggle">
          <button
            type="button"
            className="linkbtn"
            aria-expanded={showSpent}
            onClick={() => setShowSpent(!showSpent)}
          >
            {showSpent ? "Hide" : "Show"} {plural(spent.length, "revoked or expired token")}
          </button>
        </p>
      )}
      {showSpent && spent.length > 0 ? <TokenTable tokens={spent} creators={creators} /> : null}
    </>
  );
}

/** Refresh also reloads the people, which names the creators. */
function ListTools(props: {
  what: string;
  tokens: ReturnType<typeof useTokens>;
  creators: Creators;
}) {
  const { tokens, creators } = props;
  const people = creators?.query;
  return (
    <>
      <div className="tab-tools">
        <p className="tab-what">{props.what}</p>
        <RefreshButton queries={people === undefined ? [tokens] : [tokens, people]} />
      </div>
      <RefreshProblem
        stale={[
          ...(isStale(tokens) ? ["the tokens"] : []),
          ...(people !== undefined && isStale(people) ? ["the people"] : []),
        ]}
      />
    </>
  );
}

/** The list of tokens, or why there is none to show yet. */
function TokenList(props: Parameters<typeof Tokens>[0]) {
  return (
    <>
      <Tokens {...props} />
      <p className="muted fineprint">
        Ilune never shows a token&apos;s value again after creating it.
      </p>
    </>
  );
}

/**
 * A section of tokens under `heading`. It holds the note that a revoke leaves behind. `above` goes
 * before the section.
 */
function TokenSection(props: { heading: string; above?: ReactNode; children: ReactNode }) {
  const [notice, setNotice] = useState<string | undefined>(undefined);
  return (
    <NoticeContext value={setNotice}>
      {props.above}
      {/* Mounted while empty, so screen readers announce the note when it appears. */}
      <div aria-live="polite">{notice === undefined ? null : <p className="note">{notice}</p>}</div>
      <section className="block" aria-labelledby="tokens-h">
        <h2 id="tokens-h" tabIndex={-1}>
          {props.heading}
        </h2>
        {props.children}
      </section>
    </NoticeContext>
  );
}

/**
 * The caller's own tokens, for Settings. The list is filtered here because an Administrator is
 * sent everyone's. Someone who has none and may not create one gets one line that says so.
 */
export function OwnTokens() {
  const me = useMe();
  const can = useCan();
  const tokens = useTokens();
  const shown = tokens.data?.filter((token) => isMyActor(me, token.created_by));
  const cannotCreate = !can("createToken");
  const needsRole = "Creating API tokens needs the Operator role.";
  const what =
    "Tokens you created: API tokens call Ilune's API with the role shown, and scanner tokens " +
    "only report and upload for one scanner.";
  return (
    <TokenSection heading="Your tokens">
      {cannotCreate && shown?.length === 0 ? (
        <p className="muted settings-text">You have no tokens. {needsRole}</p>
      ) : (
        <>
          <ListTools what={what} tokens={tokens} creators={undefined} />
          <TokenList query={tokens} shown={shown} creators={undefined} />
          {cannotCreate ? <p className="muted settings-text">{needsRole}</p> : null}
        </>
      )}
    </TokenSection>
  );
}

/** The Tokens tab of User management: everyone's tokens, for an Administrator. */
export function TokensTab({ what }: { what: string }) {
  const tokens = useTokens();
  const users = useUsers();
  const creators = { people: byActor(users.data ?? []), load: loadOf(users), query: users };
  return (
    <TokenSection
      heading="Every token"
      above={<ListTools what={what} tokens={tokens} creators={creators} />}
    >
      <TokenList query={tokens} shown={tokens.data} creators={creators} />
    </TokenSection>
  );
}
