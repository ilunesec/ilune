import type { ReactNode } from "react";

import { plural } from "@/identities/format";
import { Cell, type Integrations, heading } from "@/reports/cells";
import {
  EXPIRY_WINDOWS,
  type ExpiryWindow,
  PERIODS,
  type Period,
  type Report,
  type ReportName,
  SHOWN_ROWS,
  type Section,
  refOf,
  rowCount,
} from "@/reports/sections";

/** What the view's pickers hold, and how to change them. */
export interface Pickers {
  window: ExpiryWindow;
  setWindow: (window: ExpiryWindow) => void;
  period: Period;
  setPeriod: (period: Period) => void;
}

function Picker({ name, pickers }: { name: ReportName; pickers: Pickers }) {
  if (name === "credential_expiry") {
    return (
      <label className="inline report-picker">
        Expiring within
        <select
          value={pickers.window}
          onChange={(event) => pickers.setWindow(Number(event.target.value) as ExpiryWindow)}
        >
          {EXPIRY_WINDOWS.map((days) => (
            <option key={days} value={days}>
              {days} days
            </option>
          ))}
        </select>
      </label>
    );
  }
  if (name === "changes_and_coverage") {
    return (
      <label className="inline report-picker">
        Period
        <select
          value={pickers.period}
          onChange={(event) => pickers.setPeriod(event.target.value as Period)}
        >
          {PERIODS.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </label>
    );
  }
  return null;
}

/**
 * Rows have no ID and may repeat, so the key is the row's cells and how many times they have
 * appeared.
 */
function rowKeys(rows: string[][]): [string, string[]][] {
  const seen = new Map<string, number>();
  return rows.map((row) => {
    const cells = JSON.stringify(row);
    const count = (seen.get(cells) ?? 0) + 1;
    seen.set(cells, count);
    return [`${count}:${cells}`, row];
  });
}

function SectionTable(props: { section: Section; integrations: Integrations; report: Report }) {
  const { section } = props;
  const shown = section.rows.slice(0, SHOWN_ROWS);
  return (
    <>
      <div className="dt-wrap">
        <table className="dt report-table">
          <thead>
            <tr>
              {section.columns.map((column) => (
                <th key={column.name} className="caps">
                  {heading(column.name)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rowKeys(shown).map(([key, row]) => (
              <tr key={key}>
                {section.columns.map((column) => (
                  <td key={column.name}>
                    <Cell
                      name={column.name}
                      value={row[column.index] ?? ""}
                      context={{
                        integrations: props.integrations,
                        ref: refOf(props.report, row),
                        cell: (name) => row[props.report.columns.indexOf(name)] ?? "",
                        ...(column.keyIndex === undefined
                          ? {}
                          : { key: row[column.keyIndex] ?? "" }),
                      }}
                    />
                  </td>
                ))}
              </tr>
            ))}
            {shown.length === 0 ? (
              <tr>
                <td colSpan={Math.max(section.columns.length, 1)} className="empty">
                  <strong>{section.empty ?? "Nothing to report"}</strong>
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
      {section.rows.length > SHOWN_ROWS ? (
        <p className="muted fineprint">
          Showing {SHOWN_ROWS} of {section.rows.length.toLocaleString("en-GB")}. The CSV holds every
          row.
        </p>
      ) : null}
    </>
  );
}

/** One report's tables, under its title and the picker that narrows it. */
export function ReportView(props: {
  report: Report;
  sections: Section[];
  integrations: Integrations;
  pickers: Pickers;
  /** False for rows from an earlier read, shown while loading or after a failed refresh. */
  current: boolean;
}) {
  const { report, sections, pickers } = props;
  const expiryWindow =
    report.name === "credential_expiry" && props.current ? pickers.window : undefined;
  const table = (section: Section) => (
    <SectionTable section={section} integrations={props.integrations} report={report} />
  );
  return (
    <>
      <div className="report-view-head">
        <h2>
          {report.title} <span className="muted count">{plural(rowCount(sections), "row")}</span>
        </h2>
        <Picker name={report.name} pickers={pickers} />
      </div>
      {expiryWindow === undefined ? null : (
        <p className="muted fineprint window-note">
          Showing what expires within {expiryWindow} days, with what has expired, never expires or
          needs rotating. The CSV covers the same window.
        </p>
      )}
      {sections.map((section): ReactNode =>
        section.title === undefined ? (
          <div key={section.id}>{table(section)}</div>
        ) : (
          <div
            key={section.id}
            className={section.unread === true ? "report-section unread" : "report-section"}
          >
            <h3>
              {section.title} <span className="muted count">{section.rows.length}</span>
            </h3>
            {section.text === undefined ? null : <p className="muted">{section.text}</p>}
            {table(section)}
          </div>
        ),
      )}
    </>
  );
}
