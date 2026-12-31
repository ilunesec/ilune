import type { components } from "@/api/schema";
import { CopyButton } from "@/identity/parts";
import { PermissionTable } from "@/setup/PermissionTable";

type Integration = components["schemas"]["Integration"];

export type Method = "client_certificate" | "workload_identity" | "client_secret";

const DOCS = "https://github.com/ilunesec/ilune/blob/main/docs/connect/entra.md";
const FEDERATION =
  "https://learn.microsoft.com/entra/identity-platform/how-to-add-credentials?tabs=federated-credential";

export const REPLACE_CREDENTIAL = `${DOCS}#replace-the-credential`;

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

export function Methods(props: { method: Method; onChange: (method: Method) => void }) {
  return (
    <fieldset className="choose">
      <legend>Authentication method</legend>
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
            <small>{method.note}</small>
          </span>
        </label>
      ))}
      <p className="muted">
        If the scanner runs in Azure, you can use a managed identity instead.{" "}
        <a href={`${DOCS}#1-create-ilunes-identity`} target="_blank" rel="noopener noreferrer">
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
        <div className="code">
          <pre>{commands}</pre>
          <CopyButton value={commands} />
        </div>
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

function CredentialSteps({ method, name }: { method: Method; name: string }) {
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

/** What to do in Microsoft Entra, in the names that its admin center uses. */
export function EntraSteps(props: { integration: Integration; method: Method; name: string }) {
  return (
    <section aria-labelledby="in-entra">
      <h2 id="in-entra">In Microsoft Entra ID</h2>
      <ol className="do">
        <li>
          Under <strong>App registrations</strong>, select <strong>New registration</strong>. Enter
          a unique name, for example <code>{props.name}</code>, select the{" "}
          <strong>Single tenant only</strong> account type, and then select{" "}
          <strong>Register</strong>. Enter the same name under Source name
          {props.method === "client_certificate" ? ", and the commands below use it" : null}.
        </li>
        <li>
          Under <strong>API permissions</strong>, select <strong>Add a permission</strong> &gt;{" "}
          <strong>Microsoft Graph</strong> &gt; <strong>Application permissions</strong>, and add
          the following read-only permissions.
          <PermissionTable integration={props.integration} />
          <p>
            Without an optional permission, Ilune cannot show that information. The source&apos;s
            page lists the areas that were not read. You can grant optional permissions later, and
            then scan again.
          </p>
        </li>
        <li>
          Select <strong>Grant admin consent</strong> for your tenant, and then select{" "}
          <strong>Yes</strong>. Requires Privileged Role Administrator.
        </li>
        <CredentialSteps method={props.method} name={props.name} />
      </ol>
      <p>
        <a href={`${DOCS}#prepare-microsoft-entra-id`} target="_blank" rel="noopener noreferrer">
          Full step-by-step instructions
        </a>
      </p>
    </section>
  );
}
