import { useState } from "react";
import { Navigate } from "react-router";

import { useCan } from "@/access/access";
import type { components } from "@/api/schema";
import { useIntegrations } from "@/identities/queries";
import { type Draft, DetailsForm } from "@/setup/DetailsForm";
import { EntraSteps, type Method, Methods } from "@/setup/EntraSteps";
import { IntegrationsPending, SetupPage } from "@/setup/SetupPage";
import { isSourceName } from "@/setup/rules";

type Integration = components["schemas"]["Integration"];

const EMPTY: Draft = { name: "", clientId: "", tenantId: "", environment: "production" };

function Details({ integration }: { integration: Integration }) {
  const [method, setMethod] = useState<Method>("client_certificate");
  const [draft, setDraft] = useState<Draft>(EMPTY);
  // The name goes into commands to copy, so only a name that the rule takes is used.
  const typed = draft.name.trim();
  const name = isSourceName(typed) ? typed : "ilune-contoso-prod";
  return (
    <SetupPage
      title={`Set up ${integration.display_name}`}
      mark={integration.id}
      lede="Register an application, grant it read-only access, and enter its details."
    >
      <section className="roles" aria-labelledby="roles">
        <h2 id="roles">Required roles</h2>
        <ul>
          <li>
            <strong>Application Administrator</strong>: register the application
          </li>
          <li>
            <strong>Privileged Role Administrator</strong>: grant admin consent
          </li>
        </ul>
      </section>
      <Methods method={method} onChange={setMethod} />
      <div className="setup-columns">
        <EntraSteps integration={integration} method={method} name={name} />
        <DetailsForm
          integration={integration}
          method={method}
          fileName={name}
          draft={draft}
          onChange={setDraft}
        />
      </div>
    </SetupPage>
  );
}

function EntraDetails() {
  const integrations = useIntegrations();
  const entra = integrations.data?.find((one) => one.id === "entra");
  if (entra !== undefined) return <Details integration={entra} />;
  if (integrations.data !== undefined) return <Navigate to="/sources/new" replace />;
  return (
    <SetupPage title="Set up a new source">
      <IntegrationsPending integrations={integrations} />
    </SetupPage>
  );
}

/** "Set up Microsoft Entra ID": what to do there, and the details that Ilune needs. */
export function DetailsPage() {
  const can = useCan();
  if (can("createSource")) return <EntraDetails />;
  return <SetupPage title="Set up a new source">{null}</SetupPage>;
}
