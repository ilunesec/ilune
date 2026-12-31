import type { components } from "@/api/schema";
import { Command } from "@/setup/Command";
import type { Method } from "@/setup/credential";
import { SCRIPT } from "@/setup/DockerSteps";
import {
  type Place,
  TOKEN_VARIABLE,
  certificateName,
  certificatePath,
  certificateSecret,
  entryKey,
  indented,
} from "@/setup/file";
import { PipelineSteps } from "@/setup/PipelineSteps";
import { RUN, save } from "@/setup/ServerSteps";
import { type Scanner, useScannerEntry } from "@/sources/queries";

type Source = components["schemas"]["Source"];

interface Steps {
  /** The entry as it goes under sources. */
  entry: string;
  certificate: string | undefined;
  secretEnv: string | undefined;
}

/** The entry, at the end of the file that the scanner has. */
function AddEntry({ file, entry }: { file: string; entry: string }) {
  return (
    <li>
      <h2>Add this source to {file}</h2>
      <p>
        Paste it at the end of the file, under <code>sources</code>. Leave the rest of the file as
        it is.
      </p>
      <Command text={entry} />
    </li>
  );
}

function Docker({ entry, certificate, secretEnv }: Steps) {
  return (
    <ol className="do">
      <AddEntry file="deploy/scanner/ilune.yaml" entry={entry} />
      {certificate === undefined ? null : (
        <li>
          <h2>Copy the certificate to the Ilune server</h2>
          <p>
            If the scanner does not have it yet, copy <code>{certificate}</code> to your home folder
            on the Ilune server.
          </p>
        </li>
      )}
      <li>
        <h2>Restart the scanner</h2>
        <p>On the Ilune server, run this command in the folder that you installed Ilune from.</p>
        <Command text={SCRIPT} />
        <p>The script asks only for what the scanner does not have yet:</p>
        <ul className="asks">
          {secretEnv === undefined ? null : (
            <li>
              <code>{secretEnv}:</code> Paste the client secret from Microsoft Entra ID. It stays
              hidden.
            </li>
          )}
          {certificate === undefined ? null : (
            <li>
              <code>Where is the file for certificate_file ({certificate})?</code> Enter{" "}
              <code>~/{certificate}</code>. Then delete it from your home folder.
            </li>
          )}
        </ul>
      </li>
    </ol>
  );
}

function Server({ entry, certificate, secretEnv }: Steps) {
  return (
    <ol className="do">
      <AddEntry file="the scanner's ilune.yaml" entry={entry} />
      {certificate === undefined ? null : (
        <li>
          <h2>Copy the certificate beside it</h2>
          <p>
            If the scanner does not have it yet, copy <code>{certificate}</code> to the folder of
            its <code>ilune.yaml</code>, and make it readable only by the scanner&apos;s account.
          </p>
        </li>
      )}
      {secretEnv === undefined ? null : (
        <li>
          <h2>Save the client secret</h2>
          <p>
            In the folder of its <code>scanner.env</code>, run this, then paste the client secret
            from Microsoft Entra ID. It stays hidden.
          </p>
          <Command text={save("Client secret", secretEnv)} />
        </li>
      )}
      <li>
        <h2>Restart the scanner</h2>
        <p>In a terminal, stop it, and then run:</p>
        <Command text={RUN} />
        <p>If it runs as a service, run:</p>
        <Command text="sudo systemctl restart ilune-scanner" />
      </li>
    </ol>
  );
}

/** An application that the scanner reads already has its certificate under that source's name. */
function certificateOwner(source: Source, scanner: Scanner): string {
  if (source.integration !== "azure") return source.name;
  return scanner.sources.find((one) => one.integration === "entra")?.name ?? source.name;
}

interface Asked {
  source: Source;
  scanner: Scanner;
  place: Place;
  method: Method;
  clientId: string;
}

/** The source's entry for the place, with the path that the certificate has there. */
function useEntry({ source, scanner, place, method, clientId }: Asked) {
  const certificate =
    method === "client_certificate"
      ? certificateName(certificateOwner(source, scanner))
      : undefined;
  const entry = useScannerEntry(source.id, method, {
    clientId,
    certificateFile: certificate && certificatePath(place, certificate),
    tokenEnv: method === "workload_identity" ? TOKEN_VARIABLE : undefined,
  });
  return { entry, certificate };
}

/** What to change on a scanner that exists, so that it reads the source. */
export function ExistingSteps(props: Asked) {
  const { source, place, method } = props;
  const { entry, certificate } = useEntry(props);
  if (entry.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not write the entry: {entry.error.message}
      </p>
    );
  }
  if (entry.data === undefined || entry.isPlaceholderData) {
    return <p className="nogap">Writing the entry…</p>;
  }
  const { entry: text, secret_env: secretEnv } = entry.data;
  const steps = { entry: indented(text), certificate, secretEnv };
  if (place === "docker") return <Docker {...steps} />;
  if (place === "server") return <Server {...steps} />;
  return (
    <PipelineSteps
      existing
      file={steps.entry}
      source={entryKey(text)}
      certificate={
        certificate === undefined
          ? undefined
          : { file: certificate, secret: certificateSecret(source) }
      }
      secretEnv={secretEnv}
      federated={method === "workload_identity"}
    />
  );
}
