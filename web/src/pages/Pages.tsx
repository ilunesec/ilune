import { Link, useLocation } from "react-router";

import { useDocumentTitle } from "@/screens/Screen";

export function NotFoundPage() {
  const { pathname } = useLocation();
  useDocumentTitle("Page not found");
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Page not found</h1>
          <p className="lede">
            Nothing in Ilune lives at <code>{pathname}</code>.{" "}
            <Link to="/">Go to the overview</Link> or{" "}
            <Link to="/identities">search identities</Link>.
          </p>
        </div>
      </div>
    </div>
  );
}
