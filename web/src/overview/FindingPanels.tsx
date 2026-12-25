import { Link } from "react-router";

import type { components } from "@/api/schema";
import { CHECKS, type CheckId } from "@/identities/vocabulary";
import { type Loadable, Panel, Tile, Unloaded } from "@/overview/panels";
import { SeverityMark } from "@/shell/icons";
import { capitalise } from "@/identities/format";

type FindingCount = components["schemas"]["FindingCount"];

const RANK = { high: 3, medium: 2, low: 1 } as const;
const TOP_ROWS = 7;

/** The Identities list filtered to one check's open findings, including secret-store entries. */
function checkLink(check: CheckId): string {
  return `/identities?${new URLSearchParams({ check }).toString()}`;
}

/** The checks with open findings, worst severity first, then the most findings. */
function topFindings(counts: FindingCount[]): FindingCount[] {
  return counts
    .filter((count) => count.open > 0)
    .toSorted((a, b) => RANK[b.severity] - RANK[a.severity] || b.open - a.open)
    .slice(0, TOP_ROWS);
}

export function TopFindingsPanel({ findings }: { findings: Loadable<FindingCount[]> }) {
  const rows = findings.data === undefined ? undefined : topFindings(findings.data);
  return (
    <Panel
      span={5}
      title="Top findings"
      more={{
        to: "/identities?severity=high&severity=medium&severity=low",
        text: "All findings",
      }}
    >
      <Unloaded query={findings} what="the findings" />
      {rows === undefined ? null : rows.length === 0 ? (
        <p className="muted">No open findings.</p>
      ) : (
        <table className="mini">
          <thead>
            <tr>
              <th>Finding</th>
              <th className="r">Open</th>
              <th>Severity</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.check}>
                <td>
                  <Link to={checkLink(row.check)}>{CHECKS[row.check]?.text ?? row.check}</Link>
                </td>
                <td className="r">
                  <b>{row.open.toLocaleString("en-GB")}</b>
                </td>
                <td>
                  <span className={`sev ${row.severity}`}>
                    <SeverityMark severity={row.severity} className="mark" />
                    {capitalise(row.severity)}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

const CREDENTIAL_TILES: readonly { check: CheckId; label: string; tone: "hi" | "me" }[] = [
  { check: "credential_expired", label: "Expired", tone: "hi" },
  { check: "credential_expiring", label: "Expire in 30 days", tone: "me" },
  { check: "secret_no_expiry", label: "Never expire", tone: "me" },
];

/** Open findings about credential expiry. A check missing from the summary has none open. */
export function CredentialsPanel({ findings }: { findings: Loadable<FindingCount[]> }) {
  const open = new Map(findings.data?.map((count) => [count.check, count.open]));
  return (
    <Panel span={4} title="Credentials">
      <Unloaded query={findings} what="the findings" />
      {findings.data === undefined ? null : (
        <>
          <div className="tiles t3">
            {CREDENTIAL_TILES.map((tile) => (
              <Tile
                key={tile.check}
                count={open.get(tile.check) ?? 0}
                label={tile.label}
                tone={tile.tone}
                to={checkLink(tile.check)}
              />
            ))}
          </div>
          <p className="tnote">Open findings: one per credential, secret, key or certificate.</p>
        </>
      )}
    </Panel>
  );
}
