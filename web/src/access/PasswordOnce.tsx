import { CopyButton } from "@/identity/parts";

/**
 * Shows a password that Ilune has just made. Ilune never shows it again. When Done is pressed, the
 * caller must drop the response that contains it.
 */
export function PasswordOnce(props: {
  name: string;
  password: string;
  lead: string;
  onDone: () => void;
}) {
  return (
    <section className="once" aria-label={`New password for ${props.name}`}>
      <p className="nogap">
        <strong>{props.lead}</strong> Give this password to {props.name} now: Ilune shows it only
        once and cannot show it again.
      </p>
      <div className="code">
        <pre className="secret">{props.password}</pre>
        <CopyButton value={props.password} />
      </div>
      <p className="nogap muted">
        Send it to them apart from their email address, so one message alone cannot sign in.
      </p>
      <div className="inline">
        <button type="button" className="btn primary" onClick={props.onDone}>
          Done
        </button>
      </div>
    </section>
  );
}
