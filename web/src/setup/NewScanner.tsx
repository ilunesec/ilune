import { useState } from "react";
import { useLocation } from "react-router";

import type { components } from "@/api/schema";
import { useServices } from "@/app/context";
import type { useAddScanner } from "@/scans/queries";
import type { ConnectState } from "@/setup/ConnectPage";
import { type Method, Methods, docsOf } from "@/setup/credential";
import { DockerSteps, FileBox } from "@/setup/DockerSteps";
import {
  type Place,
  TOKEN_VARIABLE,
  certificateName,
  certificatePath,
  isLoopback,
  scannerFile,
} from "@/setup/file";
import { isGuid } from "@/setup/rules";
import { TokenBox } from "@/setup/TokenBox";
import { type Scanner, useScannerEntry } from "@/sources/queries";

type Source = components["schemas"]["Source"];

const PLACES: readonly { id: Place; title: string }[] = [
  { id: "docker", title: "In Docker, with Ilune" },
  { id: "server", title: "On another server" },
  { id: "ci", title: "In a CI/CD pipeline" },
];

const DOCS = "https://github.com/ilunesec/ilune/blob/main/docs/get-started";

/** Federation needs a platform that can vouch for the scanner, which only a pipeline has here. */
function Places(props: {
  integration: string;
  federated: boolean;
  place: Place;
  onChange: (place: Place) => void;
}) {
  return (
    <fieldset className="choose">
      <legend>Where will the scanner run?</legend>
      {PLACES.map((one) => (
        <label key={one.id}>
          <input
            type="radio"
            name="place"
            checked={props.place === one.id}
            disabled={props.federated && one.id !== "ci"}
            onChange={() => props.onChange(one.id)}
          />
          <span>{one.title}</span>
        </label>
      ))}
      {props.federated ? (
        <p className="muted">
          Workload identity federation needs a platform that can vouch for the scanner. For
          Kubernetes,{" "}
          <a href={docsOf(props.integration)} target="_blank" rel="noopener noreferrer">
            see the instructions
          </a>
          .
        </p>
      ) : null}
    </fieldset>
  );
}

/** Asked again when the setup form's answers are gone, as when the page is opened from a link. */
function Credential(props: {
  integration: string;
  method: Method;
  onMethod: (method: Method) => void;
  clientId: string;
  onClientId: (clientId: string) => void;
}) {
  return (
    <>
      <Methods
        integration={props.integration}
        existing
        method={props.method}
        onChange={props.onMethod}
      />
      <div className="form">
        <label>
          Application (client) ID
          <input
            value={props.clientId}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => props.onClientId(event.currentTarget.value)}
          />
        </label>
      </div>
    </>
  );
}

/** A server or a pipeline: the file, and where the documentation goes on. */
function Elsewhere(props: { place: Place; address: string; file: string }) {
  const { address } = props;
  const [page, title] =
    props.place === "ci"
      ? ["pipeline.md", "Scan from a pipeline"]
      : ["install.md", "Install the ilune command"];
  return (
    <>
      <p>Give the scanner this file. It holds no secrets.</p>
      {isLoopback(address) ? (
        <p className="note">
          <strong>Change the address.</strong> {address} works only on this computer. Set{" "}
          <code>server.url</code> to the address that the scanner can reach Ilune at. It must start
          with <code>https</code>.
        </p>
      ) : null}
      {!isLoopback(address) && address.startsWith("http:") ? (
        <p className="note">
          <strong>Use HTTPS.</strong> The scanner sends its token to {address}, so it refuses an
          address without encryption. Set <code>server.url</code> to an <code>https</code> address.
        </p>
      ) : null}
      <FileBox file={props.file} />
      <p>
        <a href={`${DOCS}/${page}`} target="_blank" rel="noopener noreferrer">
          {title}
        </a>
      </p>
    </>
  );
}

/** The entry for the place, with the path or variable that the credential has there. */
function useEntry(source: Source, place: Place, method: Method, clientId: string) {
  const certificate = method === "client_certificate" ? certificateName(source.name) : undefined;
  const entry = useScannerEntry(source.id, method, {
    clientId,
    certificateFile: certificate && certificatePath(place, certificate),
    tokenEnv: method === "workload_identity" ? TOKEN_VARIABLE : undefined,
  });
  return { entry, certificate };
}

/** The steps for one place, once the file can be written. */
function Steps(props: {
  source: Source;
  place: Place;
  method: Method;
  clientId: string;
  ranBefore: boolean;
}) {
  const { source, place } = props;
  const { apiBase } = useServices().config;
  const address = apiBase || window.location.origin;
  const { entry, certificate } = useEntry(source, place, props.method, props.clientId);
  if (entry.isError) {
    return (
      <p className="problem" role="alert">
        Ilune could not write the file: {entry.error.message}
      </p>
    );
  }
  // The previous entry names another path or type, so it is not offered.
  if (entry.data === undefined || entry.isPlaceholderData) {
    return <p className="nogap">Writing the file…</p>;
  }
  const file = scannerFile(place, address, entry.data.entry);
  if (place !== "docker") return <Elsewhere place={place} address={address} file={file} />;
  return (
    <DockerSteps
      file={file}
      certificate={certificate}
      secretEnv={entry.data.secret_env}
      integration={source.integration}
      ranBefore={props.ranBefore}
    />
  );
}

/** What the setup form handed over, or else what the person gives here. */
function useCredential() {
  const state = useLocation().state as ConnectState | null;
  const [method, setMethod] = useState<Method>(
    (state?.method as Method | undefined) ?? "client_certificate",
  );
  const [clientId, setClientId] = useState(state?.clientId ?? "");
  return { asked: state === null, method, setMethod, clientId, setClientId };
}

/** A new scanner for the source: where it runs, its token, and what to run. */
export function NewScanner(props: {
  source: Source;
  add: ReturnType<typeof useAddScanner>;
  existing: Scanner | undefined;
  /** Whether the workspace has a scanner besides the one that this page creates. */
  ranBefore: boolean;
}) {
  const { source } = props;
  const { asked, method, setMethod, clientId, setClientId } = useCredential();
  const [picked, setPicked] = useState<Place>("docker");
  const federated = method === "workload_identity";
  const place = federated ? "ci" : picked;
  const id = clientId.trim();
  return (
    <>
      {asked ? (
        <Credential
          integration={source.integration}
          method={method}
          onMethod={setMethod}
          clientId={clientId}
          onClientId={setClientId}
        />
      ) : null}
      <Places
        integration={source.integration}
        federated={federated}
        place={place}
        onChange={setPicked}
      />
      {place === "docker" && props.ranBefore ? (
        <p className="note">
          Only one scanner can run in Docker with Ilune. If one runs there already, these steps
          replace it.
        </p>
      ) : null}
      <TokenBox source={source} add={props.add} existing={props.existing} />
      {isGuid(id) ? (
        <Steps
          source={source}
          place={place}
          method={method}
          clientId={id}
          ranBefore={props.ranBefore}
        />
      ) : (
        <p className="note">Enter the application (client) ID to get the scanner&apos;s file.</p>
      )}
    </>
  );
}
