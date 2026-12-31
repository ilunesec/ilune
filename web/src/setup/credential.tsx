import { Command } from "@/setup/Command";
import { isSourceName } from "@/setup/rules";

export type Method = "client_certificate" | "workload_identity" | "client_secret";

const FEDERATION =
  "https://learn.microsoft.com/entra/identity-platform/how-to-add-credentials?tabs=federated-credential";

/** The published documentation. A page's address is its file's name, without .md. */
export const DOCS = "https://ilune.dev/docs";

/** The integration's page in the documentation. */
export const docsOf = (integration: string) => `${DOCS}/connect/${integration}/`;

/** The name in the commands and examples: the typed one, if it is safe in a command. */
export function exampleName(typed: string, integration: string): string {
  return isSourceName(typed)
    ? typed
    : `ilune-contoso-${integration === "azure" ? "azure" : "prod"}`;
}

/** The first one is preselected. */
const METHODS: readonly { id: Method; title: string; note: string }[] = [
  {
    id: "client_certificate",
    title: "Certificate",
    note: "Recommended for a scanner on a server or in Docker.",
  },
  {
    id: "workload_identity",
    title: "Workload identity federation",
    note: "Recommended for CI/CD pipelines and Kubernetes. No secret to store.",
  },
  {
    id: "client_secret",
    title: "Client secret",
    note: "For testing. Not recommended for production.",
  },
];

export function Methods(props: {
  integration: string;
  /** An application that exists has its credential already. */
  existing: boolean;
  method: Method;
  onChange: (method: Method) => void;
}) {
  return (
    <fieldset className="choose">
      <legend>
        {props.existing ? "How does the application sign in?" : "Authentication method"}
      </legend>
      {METHODS.map((method) => (
        <label key={method.id}>
          <input
            type="radio"
            name="method"
            value={method.id}
            checked={props.method === method.id}
            onChange={() => props.onChange(method.id)}
          />
          <span>
            {method.title}
            {props.existing ? null : <small>{method.note}</small>}
          </span>
        </label>
      ))}
      <p className="muted">
        If the scanner runs in Azure, you can use a managed identity instead.{" "}
        <a
          href={`${docsOf(props.integration)}#1-create-ilunes-identity`}
          target="_blank"
          rel="noopener noreferrer"
        >
          See the instructions
        </a>
        .
      </p>
    </fieldset>
  );
}

function CertificateSteps({ name }: { name: string }) {
  const commands =
    `openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=${name.slice(0, 64)}" \\\n` +
    `  -keyout ${name}.pem -out upload-to-entra.pem\n` +
    `cat upload-to-entra.pem >> ${name}.pem\n` +
    `chmod 600 ${name}.pem`;
  return (
    <>
      <li>
        On your computer, run the following commands to create a certificate.
        <Command text={commands} />
      </li>
      <li>
        Under <strong>Certificates &amp; secrets</strong> &gt; <strong>Certificates</strong>, select{" "}
        <strong>Upload certificate</strong>. Select <code>upload-to-entra.pem</code>, and then
        select <strong>Add</strong>.
        <p>
          Keep <code>{name}.pem</code> for the scanner. It contains the private key. Do not upload
          it.
        </p>
      </li>
    </>
  );
}

export function CredentialSteps({ method, name }: { method: Method; name: string }) {
  if (method === "client_certificate") return <CertificateSteps name={name} />;
  if (method === "workload_identity") {
    return (
      <li>
        Add a federated credential for the platform that the scanner runs on. For the steps, see{" "}
        <a href={FEDERATION} target="_blank" rel="noopener noreferrer">
          Add a federated credential
        </a>{" "}
        in the Microsoft documentation.
      </li>
    );
  }
  return (
    <>
      <li>
        Under <strong>Certificates &amp; secrets</strong> &gt; <strong>Client secrets</strong>,
        select <strong>New client secret</strong>. Enter a description, select an expiration, and
        then select <strong>Add</strong>.
      </li>
      <li>
        Copy the <strong>Value</strong>, not the <strong>Secret ID</strong>. It is never shown again
        after you leave the page.
      </li>
    </>
  );
}

/** The first step for a new application, which Entra ID and Azure share. */
export function RegisterStep({ method, name }: { method: Method; name: string }) {
  return (
    <li>
      Under <strong>App registrations</strong>, select <strong>New registration</strong>. Enter a
      unique name, for example <code>{name}</code>, select the <strong>Single tenant only</strong>{" "}
      account type, and then select <strong>Register</strong>. Enter the same name under Source name
      {method === "client_certificate" ? ", and the commands below use it" : null}.
    </li>
  );
}
