import type { ReactNode } from "react";
import { Link } from "react-router";

import { ApiError } from "@/api/client";

/** A query as a panel needs it. */
export interface Loadable<T> {
  data: T | undefined;
  error: Error | null;
}

/** Why something could not be shown: the role may not read it, or the request failed. */
export function problemText(error: Error | null, what: string): string {
  if (error instanceof ApiError && error.status === 403) {
    return `Your role cannot see ${what}.`;
  }
  return `Ilune could not load ${what}. Try again in a moment.`;
}

/**
 * What a panel shows while it has no data: loading, or why it failed. Returns null once the data
 * is there, so the panel can draw it.
 */
export function Unloaded<T>({ query, what }: { query: Loadable<T>; what: string }) {
  if (query.data !== undefined) return null;
  if (query.error === null) return <p className="muted pnl-wait">Loading…</p>;
  return (
    <p className="problem" role="alert">
      {problemText(query.error, what)}
    </p>
  );
}

export interface More {
  to: string;
  text: string;
}

/** A panel of the dashboard. `span` is its width out of 12 columns. */
export function Panel(props: {
  span: 4 | 5 | 7 | 12;
  title: string;
  more?: More;
  children: ReactNode;
}) {
  return (
    <section className={`pnl s${props.span}`} aria-label={props.title}>
      <header>
        <h2>{props.title}</h2>
        {props.more === undefined ? null : (
          <Link className="more" to={props.more.to}>
            {props.more.text}
          </Link>
        )}
      </header>
      {props.children}
    </section>
  );
}

/** A count and its label, with a link to those records if the list can show them. */
export function Tile(props: {
  count: number;
  label: string;
  tone?: "hi" | "me" | "ok" | undefined;
  to?: string | undefined;
  /** The count is a minimum, because there may be more records than were read. */
  atLeast?: boolean;
}) {
  const body = (
    <>
      {props.atLeast === true ? <span className="visually-hidden">At least</span> : null}
      {/* Only something counted gets a tone, so a zero stays plain. */}
      <span className={`tn ${props.count > 0 ? (props.tone ?? "") : ""}`}>
        {props.count.toLocaleString("en-GB")}
        {props.atLeast === true ? <span aria-hidden="true">+</span> : null}
      </span>
      {/* The space keeps the count and label apart in the link's name. */}{" "}
      <span className="tl">{props.label}</span>
    </>
  );
  if (props.to === undefined) return <div className="tile">{body}</div>;
  return (
    <Link className="tile" to={props.to}>
      {body}
    </Link>
  );
}

/** The Identities list with identities only, filtered by the API's filter names. */
export function identitiesLink(filters: Record<string, string> = {}): string {
  const params = new URLSearchParams({ record_type: "identity", ...filters });
  return `/identities?${params.toString()}`;
}
