import { useEffect, useMemo, useRef, useState } from "react";
import { NavLink, useSearchParams } from "react-router";

import type { components } from "@/api/schema";
import {
  type Filters,
  type ListKey,
  NO_FILTERS,
  defaultOrder,
  hasFilters,
  readFilters,
  readOrdering,
  toggle,
  writeParams,
} from "@/identities/filters";
import { plural } from "@/identities/format";
import { type SourceInfo, IdentityTable, nextOrdering } from "@/identities/IdentityTable";
import { Legend } from "@/identities/Legend";
import { PAGE_SIZE, useIdentityFacets, useIdentityPage, useSheets } from "@/identities/queries";
import { type Sheet, SheetStrip } from "@/identities/SheetStrip";
import {
  CHECKS,
  OWNER_STATES,
  RECORD_TYPES,
  NAMED_KINDS,
  USE_STATES,
  type CheckId,
  integrationOfKind,
  kindInSentence,
  kindLabel,
} from "@/identities/vocabulary";
import { FlaggedNote, ownerStatesRead } from "@/overview/CoverageNote";
import { useIdentityCounts } from "@/overview/queries";
import { usePerson } from "@/people/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { SearchIcon } from "@/shell/icons";

type Health = components["schemas"]["Health"];

const SEVERITY_WORDS: Record<string, string> = {
  high: "high",
  medium: "medium",
  low: "low",
  none: "nothing flagged",
};

const label = (pairs: readonly (readonly [string, string])[], value: string) =>
  pairs.find(([id]) => id === value)?.[1].toLowerCase() ?? value;

/** The filters in words, for the sentence above the table. */
function describe(
  filters: Filters,
  names: Map<string, SourceInfo>,
  ownerName: string | undefined,
): string[] {
  const parts = [
    filters.source_id.map((id) => names.get(id)?.name ?? "a removed source"),
    filters.record_type.map((value) => label(RECORD_TYPES, value)),
    filters.severity.map((value) => SEVERITY_WORDS[value] ?? value),
    filters.check.map((value: CheckId) => CHECKS[value].text.toLowerCase()),
    filters.owner_state.map((value) => label(OWNER_STATES, value)),
    filters.use.map((value) => label(USE_STATES, value)),
    filters.presence.map((value) => (value === "absent" ? "absent" : "present")),
  ];
  const words = parts.filter((list) => list.length > 0).map((list) => list.join(" or "));
  if (filters.unverified) words.push("from an area not read completely");
  if (filters.kind !== "") words.push(kindInSentence(filters.kind));
  if (filters.q.trim() !== "") words.push(`matching “${filters.q.trim()}”`);
  if (filters.owner !== "") words.push(`owned by ${ownerName ?? "this person"}`);
  return words;
}

function Sentence(props: { total: number | undefined; words: string[] }) {
  if (props.total === undefined) return <output className="sentence" aria-live="polite" />;
  return (
    <output className="sentence" aria-live="polite">
      {props.words.length === 0 ? (
        <>
          Showing all <strong>{props.total.toLocaleString("en-GB")}</strong> present records, those
          needing attention first.
        </>
      ) : (
        <>
          Showing <strong>{plural(props.total, "record")}</strong>:{" "}
          <span className="f">{props.words.join(", ")}</span>.
        </>
      )}
    </output>
  );
}

/** The cursors of the pages visited. They are kept for one URL, so a new URL starts on page one. */
function useCursors(listKey: string) {
  const [paging, setPaging] = useState<{ key: string; cursors: (string | undefined)[] }>({
    key: listKey,
    cursors: [undefined],
  });
  const cursors = paging.key === listKey ? paging.cursors : [undefined];
  const setCursors = (next: (string | undefined)[]) => setPaging({ key: listKey, cursors: next });
  return [cursors, setCursors] as const;
}

/** On a narrow screen, shows or hides the legend above the list. */
function LegendToggle(props: { open: boolean; onToggle: () => void }) {
  return (
    <button
      type="button"
      className="btn legend-toggle"
      aria-expanded={props.open}
      aria-controls="legend"
      onClick={props.onToggle}
    >
      {props.open ? "Hide the legend" : "Legend and filters"}
    </button>
  );
}

/** Searches once typing pauses, so each keystroke does not query the control plane. */
function SearchBox(props: { value: string; onSearch: (q: string) => void }) {
  const [text, setText] = useState(props.value);
  const [shown, setShown] = useState(props.value);
  const { value } = props;
  // When the URL's search changes from outside, such as Clear filters, the box follows it.
  if (value !== shown) {
    setShown(value);
    setText(value);
  }
  const onSearch = useRef(props.onSearch);
  useEffect(() => {
    onSearch.current = props.onSearch;
  });
  useEffect(() => {
    if (text === value) return undefined;
    const timer = setTimeout(() => onSearch.current(text), 250);
    return () => clearTimeout(timer);
  }, [text, value]);
  return (
    <label className="search">
      <SearchIcon />
      <input
        type="search"
        placeholder="Search by name or owner"
        aria-label="Search identities"
        value={text}
        maxLength={200}
        onChange={(event) => setText(event.currentTarget.value)}
      />
    </label>
  );
}

/**
 * The kinds to offer in the type filter: the kinds present identities have, and the named kinds
 * of the sources' integrations. The second set adds the Key Vault entry kinds, which the
 * identity counts leave out.
 */
function useKinds(sheets: Sheet[]): string[] {
  const counted = Object.keys(useIdentityCounts().data?.by_kind ?? {});
  const integrations = new Set(sheets.map((sheet) => sheet.source.integration));
  const named = NAMED_KINDS.filter((kind) => integrations.has(integrationOfKind(kind)));
  return [...new Set([...counted, ...named])].toSorted((a, b) =>
    kindLabel(a).localeCompare(kindLabel(b)),
  );
}

/** Only one type can be picked, because the API filters by one kind. */
function TypeFilter(props: { kinds: string[]; value: string; onPick: (kind: string) => void }) {
  // A kind in the address that the list does not offer still shows as picked.
  const kinds =
    props.value === "" || props.kinds.includes(props.value)
      ? props.kinds
      : [props.value, ...props.kinds];
  return (
    <label className="inline type-filter">
      Type
      <select value={props.value} onChange={(event) => props.onPick(event.currentTarget.value)}>
        <option value="">All types</option>
        {kinds.map((kind) => (
          <option key={kind} value={kind}>
            {kindLabel(kind)}
          </option>
        ))}
      </select>
    </label>
  );
}

function useSheetsData() {
  const { sources, integrations, health } = useSheets();
  const counts = useIdentityFacets(NO_FILTERS).data?.source_id;
  return useMemo(() => {
    const list = sources.data ?? [];
    const sheets: Sheet[] = list.map((source) => ({
      source,
      integration: integrations.data?.find((c) => c.id === source.integration),
      health: health.data?.sources.find((h) => h.id === source.id),
      identities: counts?.[source.id] ?? 0,
    }));
    const names = new Map<string, SourceInfo>(
      list.map((c) => [
        c.id,
        {
          name: c.name,
          integration: c.integration,
          shared: list.filter((other) => other.integration === c.integration).length > 1,
        },
      ]),
    );
    return { sheets, names, health: health.data, integrations: integrations.data };
  }, [sources.data, integrations.data, health.data, counts]);
}

/** The health of the sources the list shows, which the source filter may narrow. */
function healthOf(health: Health | undefined, selected: string[]): Health | undefined {
  if (health === undefined || selected.length === 0) return health;
  return { ...health, sources: health.sources.filter((source) => selected.includes(source.id)) };
}

function Empty(props: { loading: boolean; filtered: boolean }) {
  if (props.loading) return <>Loading identities…</>;
  if (props.filtered) {
    return (
      <>
        <strong>No records match these filters.</strong> Remove a filter from the legend, or clear
        them all.
      </>
    );
  }
  return (
    <>
      <strong>Nothing scanned yet.</strong> Set up a source and run its first scan.
    </>
  );
}

const n = (value: number) => value.toLocaleString("en-GB");

function Pager(props: {
  start: number;
  shown: number;
  total: number | undefined;
  canBack: boolean;
  canForward: boolean;
  onBack: () => void;
  onForward: () => void;
}) {
  const of = props.total === undefined ? "" : ` of ${n(props.total)}`;
  return (
    <div className="pager">
      <span>
        {props.shown === 0 ? "" : `${n(props.start + 1)}–${n(props.start + props.shown)}${of}`}
      </span>
      <span className="btns">
        <button className="btn" type="button" disabled={!props.canBack} onClick={props.onBack}>
          Previous
        </button>
        <button
          className="btn"
          type="button"
          disabled={!props.canForward}
          onClick={props.onForward}
        >
          Next
        </button>
      </span>
    </div>
  );
}

/** A list of disabled owners may be short where their account states were not read. */
function UnreadOwnersNote({ filters, health }: { filters: Filters; health: Health | undefined }) {
  const unread = (health?.sources ?? []).filter((source) => source.owner_states_unread);
  const listed =
    filters.owner_state.includes("disabled") || filters.check.includes("owner_disabled");
  if (!listed || unread.length === 0) return null;
  const names = unread.map((source) => source.name).join(", ");
  return (
    <p className="note warn">
      Ilune did not read whether owners' accounts are enabled in {names}, so this list may miss
      identities. To see them all, grant User.Read.All.
    </p>
  );
}

/** Lists every non-human identity and stored secret, worst first. The legend filters the list. */
export function IdentitiesPage() {
  useDocumentTitle("Identities");
  const [params, setParams] = useSearchParams();
  const filters = useMemo(() => readFilters(params), [params]);
  const ordering = useMemo(() => readOrdering(params), [params]);
  // Keeps the cursors of visited pages, so Previous can go back.
  const [cursors, setCursors] = useCursors(params.toString());
  const [expanded, setExpanded] = useState(false);
  const [legendOpen, setLegendOpen] = useState(false);
  const page = useIdentityPage(filters, ordering, cursors.at(-1));
  const facets = useIdentityFacets(filters);
  const { sheets, names, health, integrations } = useSheetsData();
  const scoped = healthOf(health, filters.source_id);
  const kinds = useKinds(sheets);
  const ownerName = usePerson(filters.owner).data?.display_name;

  const apply = (next: Filters, nextOrder = ordering) => {
    setParams(writeParams(next, nextOrder), { replace: true });
  };
  const rows = page.data?.identities ?? [];
  const start = (cursors.length - 1) * PAGE_SIZE;
  const total = page.data?.total;

  return (
    <div className="identities">
      <SheetStrip
        sheets={sheets}
        selected={filters.source_id}
        expanded={expanded}
        onExpand={() => setExpanded(!expanded)}
        onToggle={(id) => apply(toggle(filters, "source_id", id))}
      />
      <div className="body">
        <Legend
          facets={facets.data}
          sheets={sheets}
          ownersRead={ownerStatesRead(scoped)}
          filters={filters}
          onToggle={(key: ListKey, value) => apply(toggle(filters, key, value as never))}
          onUnverified={() => apply({ ...filters, unverified: !filters.unverified })}
          onClear={() => apply(NO_FILTERS)}
          open={legendOpen}
        />
        <section className="gaz" aria-label="Identities">
          <nav className="subtabs" aria-label="Identities or people">
            <NavLink to="/identities" end>
              Identities
            </NavLink>
            <NavLink to="/identities/people">People</NavLink>
          </nav>
          <div className="gaz-head">
            <SearchBox value={filters.q} onSearch={(q) => apply({ ...filters, q })} />
            <TypeFilter
              kinds={kinds}
              value={filters.kind}
              onPick={(kind) => apply({ ...filters, kind })}
            />
            <LegendToggle open={legendOpen} onToggle={() => setLegendOpen(!legendOpen)} />
          </div>
          <Sentence total={total} words={describe(filters, names, ownerName)} />
          <UnreadOwnersNote filters={filters} health={scoped} />
          <FlaggedNote health={scoped} integrations={integrations} />
          {page.isError ? (
            <p className="problem" role="alert">
              Ilune could not load the identities: {page.error.message} Try again in a moment.
            </p>
          ) : (
            <IdentityTable
              rows={rows}
              sources={names}
              ordering={ordering}
              onSort={(sort) => apply(filters, nextOrdering(ordering, sort, defaultOrder))}
              empty={<Empty loading={page.isPending} filtered={hasFilters(filters)} />}
            />
          )}
          <Pager
            start={start}
            shown={rows.length}
            total={total}
            canBack={cursors.length > 1}
            canForward={page.data?.next_after !== undefined && !page.isPlaceholderData}
            onBack={() => setCursors(cursors.slice(0, -1))}
            onForward={() => setCursors([...cursors, page.data?.next_after])}
          />
        </section>
      </div>
    </div>
  );
}
