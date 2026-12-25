import type { ReactNode } from "react";

import type { components } from "@/api/schema";
import { CopyButton } from "@/identity/parts";
import { formatDateTime } from "@/sources/parts";

type CreatedToken = components["schemas"]["CreatedAPIToken"];

/** The token lifetimes the Token expires choice offers, in days. */
const TOKEN_DAYS = [90, 30, 7];

/** The Token expires field. A new token lasts at most 90 days. */
export function TokenDaysField(props: {
  days: number;
  locked: boolean;
  onChange: (days: number) => void;
}) {
  return (
    <label>
      Token expires
      <select
        value={props.days}
        disabled={props.locked}
        onChange={(event) => props.onChange(Number(event.currentTarget.value))}
      >
        {TOKEN_DAYS.map((days) => (
          <option key={days} value={days}>
            In {days} days
          </option>
        ))}
      </select>
    </label>
  );
}

/**
 * Shows a scanner token that Ilune has just created, with its name and expiry. Ilune never shows
 * it again. When Done is pressed, the caller must drop the response that contains it.
 */
export function ShownOnce(props: {
  token: CreatedToken;
  children?: ReactNode;
  onDone: () => void;
}) {
  const { token } = props;
  return (
    <>
      <section className="once" aria-label="New scanner token">
        <p className="nogap">
          <strong>Copy this token now.</strong> Ilune shows it only once and cannot show it again.
        </p>
        <div className="code">
          <pre className="secret">{token.token}</pre>
          <CopyButton value={token.token} />
        </div>
        <p className="nogap">
          Its name is <code>{token.name}</code>, and it expires {formatDateTime(token.expires_at)}.
          Store it as a secret where the scanner runs, as <code>ILUNE_TOKEN</code>.
        </p>
      </section>
      {props.children}
      <div className="inline actions">
        <button type="button" className="btn primary" onClick={props.onDone}>
          Done
        </button>
      </div>
    </>
  );
}
