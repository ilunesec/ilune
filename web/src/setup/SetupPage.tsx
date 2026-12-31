import type { ReactNode } from "react";
import { Link } from "react-router";

import { useCan } from "@/access/access";
import { useDocumentTitle } from "@/screens/Screen";

/**
 * The heading of a page that sets up a source. A role that cannot add sources reads why, and the
 * page's content is not rendered, so it fetches nothing.
 */
export function SetupPage(props: { title: string; lede?: string; children: ReactNode }) {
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
        <Link to="/sources">Source configurations</Link> / Set up a new source
      </div>
      <div className="page-head">
        <div>
          <h1>{props.title}</h1>
          {lede === undefined ? null : <p className="lede">{lede}</p>}
        </div>
      </div>
      {allowed ? props.children : null}
    </div>
  );
}
