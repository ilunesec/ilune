import { Link, useNavigate } from "react-router";

import { Screen, useDocumentTitle } from "@/screens/Screen";

// What a person sees when the web app's own code fails. The error itself stays off the page:
// React and React Router write it to the browser console.
const TITLE = "Something went wrong";

/** An alert, so a screen reader announces it when it replaces what was there. */
function Message() {
  return (
    <span role="alert">
      Ilune could not show this page because of a problem in the web app. Try again, or go to the
      overview.
    </span>
  );
}

function Actions() {
  const navigate = useNavigate();
  return (
    <>
      {/* A full reload, so that data the page choked on is fetched again. */}
      <button type="button" className="btn primary" onClick={() => void navigate(0)}>
        Try again
      </button>{" "}
      <Link to="/" className="btn">
        Go to the overview
      </Link>
    </>
  );
}

/** Takes a failed page's place inside the app's frame, so the navigation still works. */
export function PageCrash() {
  useDocumentTitle(TITLE);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{TITLE}</h1>
          <p className="lede">
            <Message />
          </p>
        </div>
      </div>
      <div className="inline actions">
        <Actions />
      </div>
    </div>
  );
}

/**
 * For a failure outside the pages, such as in the frame or while starting. The settings, session
 * and signed-in person may all be missing then, so it must not use any of them.
 */
export function ScreenCrash() {
  return <Screen title={TITLE} lede={<Message />} actions={<Actions />} />;
}
