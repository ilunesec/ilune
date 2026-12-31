import { Link, NavLink, useSearchParams } from "react-router";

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

/** The open tab's action in the heading, for a role that may use it. */
function TabAction(props: { tab: Tab; adding: boolean; onAdd: () => void }) {
  const can = useCan();
  if (props.tab === "sources" && can("createSource")) return <SetUpAction />;
  if (props.tab === "scanners" && can("addScanner") && !props.adding) {
    return (
      <button type="button" className="btn primary" onClick={props.onAdd}>
        Add a scanner
      </button>
    );
  }
  return null;
}

/** The Scanner & Sources section. Each of its three tabs has its own address. */
export function Hub({ tab }: { tab: Tab }) {
  const current = BY_TAB[tab];
  // The Add a scanner panel on the Scanners tab has its own address: /scans?add=scanner.
  const [params, setParams] = useSearchParams();
  const can = useCan();
  // A role that cannot add scanners never sees the panel, even at its address.
  const adding = tab === "scanners" && can("addScanner") && params.get("add") === "scanner";
  const setAdding = (open: boolean) =>
    setParams(
      (before) => {
        const next = new URLSearchParams(before);
        if (open) next.set("add", "scanner");
        else next.delete("add");
        return next;
      },
      { replace: !open },
    );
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
        <TabAction tab={tab} adding={adding} onAdd={() => setAdding(true)} />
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
      {tab === "scanners" ? (
        <ScannersTab adding={adding} onCloseAdd={() => setAdding(false)} />
      ) : null}
      {tab === "history" ? <HistoryTab /> : null}
    </div>
  );
}
