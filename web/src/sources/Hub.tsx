import { Link, NavLink } from "react-router";

import { useCan } from "@/access/access";
import { useSources } from "@/identities/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { HistoryTab } from "@/scans/HistoryTab";
import { ScannersTab } from "@/scans/ScannersTab";
import { SourcesTab } from "@/sources/SourcesTab";

type Tab = "scanners" | "sources" | "history";

interface TabInfo {
  tab: Tab;
  to: string;
  label: string;
  what: string;
}

const SCANNERS: TabInfo = {
  tab: "scanners",
  to: "/scans",
  label: "Scanners",
  what: "The machines that scan your sources: when each last checked in, and what it may scan.",
};
const SOURCES: TabInfo = {
  tab: "sources",
  to: "/sources",
  label: "Source configurations",
  what: "Each source is one system that scanners read.",
};
const HISTORY: TabInfo = {
  tab: "history",
  to: "/history",
  label: "History",
  what: "The scans waiting for a scanner, and every run, newest first.",
};

/** The tabs in the order they show. */
const TABS: readonly TabInfo[] = [SCANNERS, SOURCES, HISTORY];
const BY_TAB: Record<Tab, TabInfo> = { scanners: SCANNERS, sources: SOURCES, history: HISTORY };

/**
 * With no sources, the tab itself offers the action. The button waits for the list, so that it
 * does not show and then go.
 */
function SetUpAction() {
  const sources = useSources();
  if (!sources.isError && (sources.data?.length ?? 0) === 0) return null;
  return (
    <Link className="btn primary" to="/sources/new">
      Set up a new source
    </Link>
  );
}

/** The Scanner & Sources section. Each of its three tabs has its own address. */
export function Hub({ tab }: { tab: Tab }) {
  const current = BY_TAB[tab];
  const can = useCan();
  useDocumentTitle(current.label);
  return (
    <div className="page hub">
      <div className="page-head">
        <div>
          <h1>Scanner &amp; Sources</h1>
          <p className="lede">
            Manage the scanners, configure the sources they read and follow the scan results.
          </p>
        </div>
        {tab === "sources" && can("createSource") ? <SetUpAction /> : null}
      </div>
      <nav className="subtabs" aria-label="Scanner and sources">
        {TABS.map((entry) => (
          <NavLink key={entry.tab} to={entry.to} end>
            {entry.label}
          </NavLink>
        ))}
      </nav>
      <p className="tab-what">{current.what}</p>
      {tab === "sources" ? <SourcesTab /> : null}
      {tab === "scanners" ? <ScannersTab /> : null}
      {tab === "history" ? <HistoryTab /> : null}
    </div>
  );
}
