import { type FormEvent, useEffect, useRef, useState } from "react";
import { useLocation, useSearchParams } from "react-router";

import type { components } from "@/api/schema";
import { CopyButton } from "@/identity/parts";
import { type useAddScanner, useReplaceScannerToken } from "@/scans/queries";
import { draftOf, settingsOf } from "@/scans/ScannerForm";
import { formatDateTime } from "@/sources/parts";
import type { Scanner } from "@/sources/queries";
import { ENVIRONMENTS } from "@/sources/vocabulary";

type Source = components["schemas"]["Source"];
type CreatedToken = components["schemas"]["CreatedAPIToken"];
type Environment = (typeof ENVIRONMENTS)[number];

/** The longest a new token may last, in days. */
const TOKEN_DAYS = 90;

/** The token, hidden until asked for. It is only ever in this page's memory. */
function Token({ token }: { token: CreatedToken }) {
  const [shown, setShown] = useState(false);
  // It replaces the button that was pressed. Without this, a screen reader says nothing about it.
  const text = useRef<HTMLParagraphElement>(null);
  useEffect(() => text.current?.focus(), []);
  return (
    <>
      <p ref={text} tabIndex={-1}>
        Copy this token. The scanner needs it to connect to Ilune.{" "}
        <strong>It is never shown again after you leave this page.</strong>
      </p>
      <div className="tokrow">
        <code aria-label={shown ? undefined : "Token, hidden"}>
          {shown ? token.token : "•".repeat(32)}
        </code>
        <button type="button" className="btn" aria-pressed={shown} onClick={() => setShown(!shown)}>
          {shown ? "Hide" : "Show"}
        </button>
        <CopyButton value={token.token} className="btn primary" />
      </div>
      <p className="muted">Expires {formatDateTime(token.expires_at)}.</p>
    </>
  );
}

/** For a scanner that this page created before it was reloaded or left. */
function TokenGone({ scanner }: { scanner: Scanner }) {
  const replace = useReplaceScannerToken(scanner.id);
  if (replace.data !== undefined) return <Token token={replace.data} />;
  return (
    <>
      <p>
        The token is not shown again after you leave the page. If you did not copy it, get a new
        one. The old one then stops working.
      </p>
      <button
        type="button"
        className="btn"
        disabled={replace.isPending}
        onClick={() => replace.mutate({ days: TOKEN_DAYS, leaked: true })}
      >
        Get a new token
      </button>
      {replace.isError ? (
        <p className="form-error" role="alert">
          No new token: {replace.error.message}
        </p>
      ) : null}
    </>
  );
}

/** Names the scanner and creates it with its token. Nothing exists before the click. */
function CreateScanner({ source, add }: { source: Source; add: ReturnType<typeof useAddScanner> }) {
  const [name, setName] = useState(`${source.name}-scanner`.slice(0, 200));
  const [environment, setEnvironment] = useState<Environment | "">(source.environment ?? "");
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const settings = settingsOf({ ...draftOf(), name, environment, sources: [source.id] });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (settings === undefined) return;
    add.mutate(
      { ...settings, expires_in_days: TOKEN_DAYS },
      {
        // The address keeps the scanner, never its token, so that a reload finds it again.
        onSuccess: ({ scanner }) => {
          const next = new URLSearchParams(params);
          next.set("scanner", scanner.id);
          setParams(next, { replace: true, state });
        },
      },
    );
  };
  return (
    <form className="form" onSubmit={submit}>
      <label>
        Scanner name
        <input
          value={name}
          maxLength={200}
          disabled={add.isPending}
          onChange={(event) => setName(event.currentTarget.value)}
        />
      </label>
      {source.environment === undefined ? (
        <label>
          Environment
          <select
            value={environment}
            disabled={add.isPending}
            onChange={(event) => setEnvironment(event.currentTarget.value as Environment)}
          >
            <option value="" disabled>
              Choose an environment
            </option>
            {ENVIRONMENTS.map((one) => (
              <option key={one} value={one}>
                {one}
              </option>
            ))}
          </select>
        </label>
      ) : null}
      <span className="inline">
        <button
          type="submit"
          className="btn primary"
          disabled={settings === undefined || add.isPending}
        >
          {add.isPending ? "Creating…" : "Create token"}
        </button>
      </span>
      {add.isError ? (
        <p className="form-error" role="alert">
          Not created: {add.error.message}
        </p>
      ) : null}
    </form>
  );
}

export function TokenBox(props: {
  source: Source;
  add: ReturnType<typeof useAddScanner>;
  /** The scanner in the address, if this page created one before. */
  existing: Scanner | undefined;
}) {
  const { add, existing } = props;
  let content = <CreateScanner source={props.source} add={add} />;
  if (existing?.last_contact_at !== undefined && !existing.late) {
    content = <p>The scanner is connected to Ilune. No new token is required.</p>;
  } else if (add.data !== undefined) content = <Token token={add.data.token} />;
  else if (existing !== undefined) content = <TokenGone scanner={existing} />;
  return (
    <section className="token-box" aria-labelledby="scanner-token">
      <h2 id="scanner-token">Your scanner&apos;s token</h2>
      {content}
    </section>
  );
}
