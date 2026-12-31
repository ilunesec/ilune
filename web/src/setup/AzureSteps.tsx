import { CredentialSteps, type Method, RegisterStep, docsOf } from "@/setup/credential";

/** The two roles, which the areas' permissions name in sentences of their own. */
const ROLES = [
  {
    role: "Reader",
    need: "Required",
    use: "Subscriptions, key vaults, role assignments, managed identities and storage accounts",
  },
  {
    role: "Key Vault Reader",
    need: "Optional",
    use:
      "Names, dates and properties of secrets, keys and certificates. It does not give access " +
      "to secret values.",
  },
];

const NEW_CREDENTIAL: Record<Method, string> = {
  client_certificate: "Create a new certificate instead",
  workload_identity: "Add another federated credential",
  client_secret: "Create a new client secret instead",
};

interface Props {
  method: Method;
  name: string;
  existing: boolean;
}

function EntraPart({ method, name, existing }: Props) {
  if (!existing) {
    return (
      <>
        <h2 id="in-entra">In Microsoft Entra ID</h2>
        <ol className="do">
          <RegisterStep method={method} name={name} />
          <CredentialSteps method={method} name={name} />
        </ol>
      </>
    );
  }
  return (
    <>
      <h2 id="in-entra">In Microsoft Entra ID</h2>
      <p>No changes are needed. Azure uses the credential that the application has already.</p>
      <details>
        <summary>{NEW_CREDENTIAL[method]}</summary>
        <p>
          Do this if you no longer have the current one, or if you want a separate one for this
          scanner.
        </p>
        <ol className="do">
          <li>
            Under <strong>App registrations</strong>, open the application.
          </li>
          <CredentialSteps method={method} name={name} />
        </ol>
      </details>
    </>
  );
}

function RoleTable() {
  return (
    <div className="dt-wrap">
      <table className="dt needs">
        <thead>
          <tr>
            <th className="caps">Role</th>
            <th className="caps">Used for</th>
            <th className="caps">Need</th>
          </tr>
        </thead>
        <tbody>
          {ROLES.map((one) => (
            <tr key={one.role}>
              <td>
                <strong>{one.role}</strong>
              </td>
              <td>{one.use}</td>
              <td>{one.need}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AccessPolicies() {
  return (
    <details>
      <summary>Key vaults that use access policies</summary>
      <p>
        These vaults do not use the Key Vault Reader role. On each of them, under{" "}
        <strong>Access policies</strong>, select <strong>Create</strong>, and give the application
        these permissions:
      </p>
      <ul>
        <li>
          <strong>Key permissions</strong>: Get, List
        </li>
        <li>
          <strong>Secret permissions</strong>: List
        </li>
        <li>
          <strong>Certificate permissions</strong>: Get, List
        </li>
      </ul>
      <p>
        Do not select <strong>Get</strong> for secrets. It gives access to secret values.
      </p>
    </details>
  );
}

function RoleSteps() {
  return (
    <>
      <h2>In the Azure portal</h2>
      <ol className="do">
        <li>
          Open the management group or subscription that Ilune should read.
          <p>A management group also covers the subscriptions that are added to it later.</p>
        </li>
        <li>
          Select <strong>Access control (IAM)</strong>, and then select <strong>Add</strong> &gt;{" "}
          <strong>Add role assignment</strong>.
        </li>
        <li>
          On the <strong>Role</strong> tab, select <strong>Reader</strong>, and then select{" "}
          <strong>Next</strong>.
        </li>
        <li>
          On the <strong>Members</strong> tab, select{" "}
          <strong>User, group, or service principal</strong>, and then select{" "}
          <strong>Select members</strong>. Search for the application by its name, select it, and
          then select <strong>Select</strong>.
          <p>The application is not listed until you search for it.</p>
        </li>
        <li>
          Select <strong>Review + assign</strong>, check the details, and then select{" "}
          <strong>Review + assign</strong> again.
        </li>
        <li>
          Repeat steps 2 to 5 for <strong>Key Vault Reader</strong>.
          <RoleTable />
          <p>
            Without Key Vault Reader, Ilune lists the key vaults, but not the secrets, keys and
            certificates in them. You can assign it later, and then scan again.
          </p>
          <AccessPolicies />
        </li>
      </ol>
    </>
  );
}

/**
 * What to do for Azure, in the names that Microsoft's portals use. An application that exists
 * needs only the two roles.
 */
export function AzureSteps(props: Props) {
  return (
    <section aria-label="In Microsoft's portals">
      <EntraPart {...props} />
      <RoleSteps />
      <p>
        <a href={`${docsOf("azure")}#prepare-azure`} target="_blank" rel="noopener noreferrer">
          Full step-by-step instructions
        </a>
      </p>
    </section>
  );
}
