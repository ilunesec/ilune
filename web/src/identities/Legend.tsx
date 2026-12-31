import type { ReactNode } from "react";

import {
  type Filters,
  type ListKey,
  type Presence,
  type SeverityFilter,
  hasFilters,
} from "@/identities/filters";
import { counted } from "@/identities/format";
import type { IdentityFacets } from "@/identities/queries";
import type { Sheet } from "@/identities/SheetStrip";
import {
  CHECKS,
  CHECK_ORDER,
  OWNER_STATES,
  RECORD_TYPES,
  USE_STATES,
} from "@/identities/vocabulary";
import { SeverityMark } from "@/shell/icons";
import { SourceMark } from "@/shell/SourceMark";

interface Key {
  value: string;
  label: ReactNode;
  mark?: ReactNode;
  count: number;
  /** What shows in place of the count, when the count may be short. */
  text?: string;
}

const SEVERITIES: readonly [SeverityFilter, string][] = [
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
  ["none", "Nothing flagged"],
];

const PRESENCES: readonly [Presence, string][] = [
  ["present", "Present at the last scan"],
  ["absent", "Absent: no longer in the source"],
];

function KeyButton(props: { item: Key; on: boolean; onClick: () => void }) {
  const { item, on } = props;
  return (
    <button
      type="button"
      className={item.count === 0 && item.text === undefined && !on ? "key zero" : "key"}
      aria-pressed={on}
      onClick={props.onClick}
    >
      {item.mark ?? <span />}
      <span>{item.label}</span>
      <span className="count">{item.text ?? item.count.toLocaleString("en-GB")}</span>
    </button>
  );
}

function Group(props: {
  title: string;
  keys: Key[];
  selected: readonly string[];
  onToggle: (value: string) => void;
}) {
  return (
    <fieldset className="group">
      <legend className="group-title caps">{props.title}</legend>
      {props.keys.map((item) => (
        <KeyButton
          key={item.value}
          item={item}
          on={props.selected.includes(item.value)}
          onClick={() => props.onToggle(item.value)}
        />
      ))}
    </fieldset>
  );
}

const count = (map: Record<string, number> | undefined, key: string) => map?.[key] ?? 0;

const mark = (severity: "high" | "medium" | "low" | "none") => (
  <SeverityMark severity={severity} className={`mark ${severity}`} />
);

/** The legend's groups. Each key has its count from GET /identities/facets. */
function groupsOf(facets: IdentityFacets | undefined, sheets: Sheet[], ownersRead: boolean) {
  // Only the counts of disabled owners miss what Ilune did not read about owners' accounts.
  const disabled = (held: number) => ({
    count: held,
    ...(ownersRead ? {} : { text: counted(held, false) }),
  });
  const groups: { key: ListKey; title: string; keys: Key[] }[] = [
    {
      key: "source_id",
      title: "Sources",
      keys: sheets.map((sheet) => ({
        value: sheet.source.id,
        label: sheet.source.name,
        mark: <SourceMark integration={sheet.source.integration} className="mark" />,
        count: count(facets?.source_id, sheet.source.id),
      })),
    },
    {
      key: "record_type",
      title: "Kind of record",
      keys: RECORD_TYPES.map(([value, label]) => ({
        value,
        label,
        count: count(facets?.record_type, value),
      })),
    },
    {
      key: "severity",
      title: "Needs attention",
      keys: SEVERITIES.map(([value, label]) => ({
        value,
        label,
        mark: mark(value),
        count: count(facets?.severity, value),
      })),
    },
    {
      key: "check",
      title: "Findings",
      keys: CHECK_ORDER.map((value) => ({
        value,
        label: CHECKS[value].text,
        mark: mark(CHECKS[value].severity),
        ...(value === "owner_disabled"
          ? disabled(count(facets?.check, value))
          : { count: count(facets?.check, value) }),
      })),
    },
    {
      key: "owner_state",
      title: "Owners",
      keys: OWNER_STATES.map(([value, label]) => ({
        value,
        label: value === "not_recorded" ? <em>{label}</em> : label,
        ...(value === "disabled"
          ? disabled(count(facets?.owner_state, value))
          : { count: count(facets?.owner_state, value) }),
      })),
    },
    {
      key: "use",
      title: "Use",
      keys: USE_STATES.map(([value, label]) => ({
        value,
        label: value === "not_measured" ? <em>{label}</em> : label,
        count: count(facets?.use, value),
      })),
    },
    {
      key: "presence",
      title: "Presence",
      keys: PRESENCES.map(([value, label]) => ({
        value,
        label,
        count: count(facets?.presence, value),
      })),
    },
  ];
  return groups;
}

/**
 * The legend is also the filter. Each key filters the list and says how many records it would
 * show.
 */
export function Legend(props: {
  facets: IdentityFacets | undefined;
  sheets: Sheet[];
  /** False if a source did not read whether owners' accounts are enabled. */
  ownersRead: boolean;
  filters: Filters;
  onToggle: (key: ListKey, value: string) => void;
  onUnverified: () => void;
  onClear: () => void;
  /** On a narrow screen the legend is shown only when asked for. */
  open: boolean;
}) {
  const { filters } = props;
  return (
    <aside
      id="legend"
      className={props.open ? "legend open" : "legend"}
      aria-label="Legend and filters"
    >
      <h2>
        Legend
        {hasFilters(filters) ? (
          <button type="button" onClick={props.onClear}>
            Clear filters
          </button>
        ) : null}
      </h2>
      {groupsOf(props.facets, props.sheets, props.ownersRead).map((group) => (
        <Group
          key={group.key}
          title={group.title}
          keys={group.keys}
          selected={filters[group.key]}
          onToggle={(value) => props.onToggle(group.key, value)}
        />
      ))}
      <div className="group">
        <KeyButton
          item={{
            value: "unverified",
            label: <em>From an area not read completely</em>,
            count: props.facets?.unverified ?? 0,
          }}
          on={filters.unverified}
          onClick={props.onUnverified}
        />
      </div>
    </aside>
  );
}
