import { Link } from "react-router";

import type { components } from "@/api/schema";
import { useIntegrations } from "@/identities/queries";
import { SetupPage } from "@/setup/SetupPage";
import { SourceMark } from "@/shell/SourceMark";
import { AVAILABLE_SOURCES } from "@/sources/vocabulary";

type Integration = components["schemas"]["Integration"];

const PROPOSE = "https://github.com/ilunesec/ilune/issues/new?template=propose-connector.yml";

/** The planned sources. A release does not hold their connectors, so the API does not list them. */
const COMING_SOON: readonly [id: string, name: string][] = [
  ["vault", "HashiCorp Vault"],
  ["github", "GitHub"],
  ["aws", "Amazon Web Services"],
  ["kubernetes", "Kubernetes"],
  ["gcp", "Google Cloud"],
];

function Face({ id, name }: { id: string; name: string }) {
  return (
    <>
      <SourceMark integration={id} size={24} />
      <span>{name}</span>
    </>
  );
}

function Sources({ integrations }: { integrations: Integration[] }) {
  const available = [...AVAILABLE_SOURCES].flatMap((id) =>
    integrations.filter((one) => one.id === id),
  );
  return (
    <>
      <h2 className="group caps" id="available">
        Available now
      </h2>
      <ul className="pick-grid sources" aria-labelledby="available">
        {available.map((integration) => (
          <li key={integration.id}>
            <Link className="pick" to={`/sources/new/${integration.id}`}>
              <Face id={integration.id} name={integration.display_name} />
            </Link>
          </li>
        ))}
      </ul>
      <h2 className="group caps" id="soon">
        Coming soon
      </h2>
      <ul className="pick-grid sources" aria-labelledby="soon">
        {COMING_SOON.map(([id, name]) => (
          <li key={id} className="pick soon">
            <Face id={id} name={name} />
          </li>
        ))}
      </ul>
      <p className="missing">
        Missing a source?{" "}
        <a href={PROPOSE} target="_blank" rel="noopener noreferrer">
          Propose or contribute one
        </a>
      </p>
    </>
  );
}

function Choices() {
  const integrations = useIntegrations();
  if (integrations.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not load the integrations: {integrations.error.message}
      </p>
    );
  }
  if (integrations.isPending) return <p className="nogap">Loading the integrations…</p>;
  if (integrations.data.length === 0) {
    return (
      <p className="note">This control plane has no integrations, so no source can be added.</p>
    );
  }
  return <Sources integrations={integrations.data} />;
}

/** The first step of setting up a source: which system Ilune should read. */
export function SelectSource() {
  return (
    <SetupPage title="Select a source">
      <Choices />
    </SetupPage>
  );
}
