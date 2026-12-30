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
            {privileged > 0 ? (
              <small className="owner-bad">{counted(privileged, complete)} privileged</small>
            ) : null}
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
