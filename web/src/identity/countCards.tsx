import { counted, daysUntil, formatDate, plural } from "@/identities/format";
import type { IdentitySummary } from "@/identities/queries";
import type { GrantsCoverage } from "@/identity/AccessTabs";
import { COVERAGE_NOT_LOADED } from "@/identity/lastUse";
import { Card } from "@/identity/parts";
import { GrantIcon, KeyIcon } from "@/shell/icons";

export function CredentialsCard({ summary }: { summary: IdentitySummary }) {
  const { count, nearest_expiry: nearest } = summary.credentials;
  const stored = count === 0 ? "None stored" : plural(count, "credential");
  return (
    <Card
      icon={<KeyIcon />}
      value={counted(count, !summary.unverified, stored)}
      label={nearest === undefined ? "Credentials" : `Nearest expiry ${formatDate(nearest)}`}
      tone={nearest !== undefined && daysUntil(nearest) < 0 ? "hi" : undefined}
    />
  );
}

/** None among grants that were read is not none, so it reads as unknown unless all were. */
function PrivilegedCount(props: { count: number; privileged: number; complete: boolean }) {
  const { count, privileged, complete } = props;
  if (privileged > 0) {
    return <small className="owner-bad">{counted(privileged, complete)} privileged</small>;
  }
  // With no grant read at all, the count beside it already reads Unknown.
  return complete || count === 0 ? null : <small>Privileged: unknown</small>;
}

export function GrantsCard(props: {
  grants: IdentitySummary["grants"];
  coverage: GrantsCoverage | undefined;
}) {
  const { count, privileged } = props.grants;
  const { coverage } = props;
  const complete = coverage?.read === "all";
  return (
    <Card
      icon={<GrantIcon />}
      value={
        coverage === undefined ? (
          "…"
        ) : (
          <>
            {counted(count, complete)}
            <PrivilegedCount count={count} privileged={privileged} complete={complete} />
          </>
        )
      }
      label="Permissions and roles"
      note={coverage === undefined ? undefined : grantsGap(coverage)}
    />
  );
}

function grantsGap(coverage: GrantsCoverage): string | undefined {
  if (coverage.read === "all") return undefined;
  return coverage.read === "some"
    ? `Not read completely: ${coverage.unread}.`
    : COVERAGE_NOT_LOADED;
}
