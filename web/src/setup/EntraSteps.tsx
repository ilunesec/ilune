import type { components } from "@/api/schema";
import { PermissionTable } from "@/setup/PermissionTable";
import { CredentialSteps, type Method, RegisterStep, docsOf } from "@/setup/credential";

type Integration = components["schemas"]["Integration"];

/** What to do in Microsoft Entra, in the names that its admin center uses. */
export function EntraSteps(props: { integration: Integration; method: Method; name: string }) {
  return (
    <section aria-labelledby="in-entra">
      <h2 id="in-entra">In Microsoft Entra ID</h2>
      <ol className="do">
        <RegisterStep method={props.method} name={props.name} />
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
        <a
          href={`${docsOf("entra")}#prepare-microsoft-entra-id`}
          target="_blank"
          rel="noopener noreferrer"
        >
          Full step-by-step instructions
        </a>
      </p>
    </section>
  );
}
