import type { ReactNode } from "react";
import { Link } from "react-router";

import { useCan } from "@/access/access";
import type { useIntegrations } from "@/identities/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { SourceMark } from "@/shell/SourceMark";

/** What a setup page shows until it has the integrations. */
export function IntegrationsPending(props: { integrations: ReturnType<typeof useIntegrations> }) {
  const { integrations } = props;
  if (integrations.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not load the integrations: {integrations.error.message}
      </p>
    );
  }
  return <p className="nogap">Loading the integrations…</p>;
}

/**
 * The heading of a page that sets up a source. A role that cannot add sources reads why, and the
 * page's content is not rendered, so it fetches nothing.
 */
export function SetupPage(props: {
  title: string;
  /** The integration whose logo stands before the title. */
  mark?: string;
  lede?: string;
  /** Where the page stands, if the source exists already. */
  crumb?: ReactNode;
  children: ReactNode;
}) {
  const can = useCan();
  const allowed = can("createSource");
  const lede = allowed
    ? props.lede
    : "Adding a source needs the Operator role. An Administrator can grant it on the User " +
      "management page.";
  useDocumentTitle(props.title);
  return (
    <div className="page add-source">
      <div className="crumbs">
        <Link to="/sources">Source configurations</Link> / {props.crumb ?? "Set up a new source"}
      </div>
      <div className="page-head">
        <div>
          <h1 className="with-logo">
            {props.mark === undefined ? null : <SourceMark integration={props.mark} size={28} />}
            {props.title}
          </h1>
          {lede === undefined ? null : <p className="lede">{lede}</p>}
        </div>
      </div>
      {allowed ? props.children : null}
    </div>
  );
}
