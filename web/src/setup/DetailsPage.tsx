import { type ReactNode, useState } from "react";
import { Navigate, useParams } from "react-router";

import { useCan } from "@/access/access";
import type { components } from "@/api/schema";
import { useIntegrations, useSources } from "@/identities/queries";
import { AzureSteps } from "@/setup/AzureSteps";
import { type Draft, DetailsForm } from "@/setup/DetailsForm";
import { EntraSteps } from "@/setup/EntraSteps";
import { IntegrationsPending, SetupPage } from "@/setup/SetupPage";
import { type Method, Methods, exampleName } from "@/setup/credential";
import { AVAILABLE_SOURCES } from "@/sources/vocabulary";

type Integration = components["schemas"]["Integration"];

const EMPTY: Draft = {
  name: "",
  clientId: "",
  tenantId: "",
  subscriptions: "",
  environment: "production",
};

/** Whether Azure is set up with a new application or one that exists. */
interface Application {
  existing: boolean;
  onChange: (existing: boolean) => void;
}

function ApplicationChoice({ existing, onChange }: Application) {
  const choices = [
    { value: false, title: "Register a new application", note: "Used only for Azure." },
    {
      value: true,
      title: "Use an existing application",
      note: "For example, the one that reads Microsoft Entra ID.",
    },
  ];
  return (
    <fieldset className="choose">
      <legend>Application</legend>
      {choices.map((choice) => (
        <label key={choice.title}>
          <input
            type="radio"
            name="application"
            checked={existing === choice.value}
            onChange={() => onChange(choice.value)}
          />
          <span>
            {choice.title}
            <small>{choice.note}</small>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

function Roles({ azure, existing }: { azure: boolean; existing: boolean }) {
  return (
    <section className="roles" aria-labelledby="roles">
      <h2 id="roles">Required roles</h2>
      <ul>
        {existing ? null : (
          <li>
            <strong>Application Administrator</strong>: register the application
          </li>
        )}
        {azure ? (
          <li>
            <strong>Owner</strong> or <strong>User Access Administrator</strong>, on the management
            group or subscription: assign the roles
          </li>
        ) : (
          <li>
            <strong>Privileged Role Administrator</strong>: grant admin consent
          </li>
        )}
      </ul>
    </section>
  );
}

function ledeOf(azure: boolean, existing: boolean): string {
  if (existing) return "Give the application read-only access to Azure, and enter its details.";
  if (azure) {
    return "Choose an application, give it read-only access to Azure, and enter its details.";
  }
  return "Register an application, grant it read-only access, and enter its details.";
}

function Details(props: { integration: Integration; application?: Application }) {
  const { integration, application } = props;
  const [method, setMethod] = useState<Method>("client_certificate");
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const azure = integration.id === "azure";
  const existing = application?.existing ?? false;
  const name = exampleName(draft.name.trim(), integration.id);
  const steps: ReactNode = azure ? (
    <AzureSteps method={method} name={name} existing={existing} />
  ) : (
    <EntraSteps integration={integration} method={method} name={name} />
  );
  return (
    <SetupPage
      title={`Set up ${integration.display_name}`}
      mark={integration.id}
      lede={ledeOf(azure, existing)}
    >
      <p className="note">
        Ilune supports only the global Microsoft cloud, not Azure Government or Azure China.
      </p>
      <Roles azure={azure} existing={existing} />
      {application === undefined ? null : <ApplicationChoice {...application} />}
      <Methods
        integration={integration.id}
        existing={existing}
        method={method}
        onChange={setMethod}
      />
      <div className="setup-columns">
        {steps}
        <DetailsForm
          integration={integration}
          method={method}
          existing={existing}
          draft={draft}
          onChange={setDraft}
        />
      </div>
    </SetupPage>
  );
}

/**
 * Azure asks whether to use an application that exists. It is preselected once Entra ID or
 * Azure is set up, so the page waits for the sources.
 */
function AzureDetails({ integration }: { integration: Integration }) {
  const sources = useSources();
  const [picked, setPicked] = useState<boolean | undefined>(undefined);
  if (sources.isPending) {
    return (
      <SetupPage title={`Set up ${integration.display_name}`} mark={integration.id}>
        <p className="nogap">Loading the sources…</p>
      </SetupPage>
    );
  }
  const has = sources.data?.some((one) => AVAILABLE_SOURCES.has(one.integration)) ?? false;
  return (
    <Details
      integration={integration}
      application={{ existing: picked ?? has, onChange: setPicked }}
    />
  );
}

/** Finds the source in the address. An address for one that cannot be set up goes back. */
function Found({ id }: { id: string }) {
  const integrations = useIntegrations();
  const integration = integrations.data?.find((one) => one.id === id && AVAILABLE_SOURCES.has(id));
  if (integration !== undefined) {
    return integration.id === "azure" ? (
      <AzureDetails integration={integration} />
    ) : (
      <Details integration={integration} />
    );
  }
  if (integrations.data !== undefined) return <Navigate to="/sources/new" replace />;
  return (
    <SetupPage title="Set up a new source">
      <IntegrationsPending integrations={integrations} />
    </SetupPage>
  );
}

/** "Set up Microsoft Entra ID" and "Set up Microsoft Azure". */
export function DetailsPage() {
  const can = useCan();
  const { integration = "" } = useParams();
  // Keyed, so that nothing typed for one source carries over to another.
  if (can("createSource")) return <Found key={integration} id={integration} />;
  return <SetupPage title="Set up a new source">{null}</SetupPage>;
}
