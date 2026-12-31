import { useState } from "react";
import { useLocation, useSearchParams } from "react-router";

import type { components } from "@/api/schema";
import { useServices } from "@/app/context";
import type { useAddScanner } from "@/scans/queries";
import type { ConnectState } from "@/setup/ConnectPage";
import { CredentialSteps, type Method, Methods, docsOf } from "@/setup/credential";
import { DockerSteps } from "@/setup/DockerSteps";
import { PipelineSteps } from "@/setup/PipelineSteps";
import { ServerSteps } from "@/setup/ServerSteps";
import {
  type Place,
  TOKEN_VARIABLE,
  certificateName,
  certificatePath,
  certificateSecret,
  entryKey,
  isLoopback,
  parseAddress,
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

/** Federation needs a platform that can vouch for the scanner, which only a pipeline has here. */
export function Places(props: {
  legend: string;
  integration: string;
  federated: boolean;
  place: Place;
  /** Held while a request is under way, whose end writes the address that holds the place. */
  locked: boolean;
  onChange: (place: Place) => void;
}) {
  return (
    <fieldset className="choose" disabled={props.locked}>
      <legend>{props.legend}</legend>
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
export function Credential(props: {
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

/** The address that a scanner elsewhere can reach Ilune at. */
function AddressField(props: {
  value: string;
  problem: string | undefined;
  onChange: (value: string) => void;
}) {
  return (
    <div className="form">
      <label>
        Address of Ilune
        <small>The address that the scanner can reach, such as https://ilune.example.com.</small>
        <input
          type="url"
          value={props.value}
          autoComplete="off"
          spellCheck={false}
          onChange={(event) => props.onChange(event.currentTarget.value)}
        />
      </label>
      {props.problem === undefined ? null : <p className="form-error">{props.problem}</p>}
    </div>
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
  /** The address for a server or a pipeline, if it is one. */
  address: string | undefined;
  ranBefore: boolean;
}) {
  const { source, place, address } = props;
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
  const { entry: text, secret_env: secretEnv } = entry.data;
  if (place === "docker") {
    return (
      <DockerSteps
        file={scannerFile(place, "", text)}
        certificate={certificate}
        secretEnv={secretEnv}
        integration={source.integration}
        ranBefore={props.ranBefore}
      />
    );
  }
  if (address === undefined) {
    return <p className="note">Enter the address of Ilune to get the scanner&apos;s file.</p>;
  }
  const file = scannerFile(place, address, text);
  if (place === "server") {
    return <ServerSteps file={file} certificate={certificate} secretEnv={secretEnv} />;
  }
  return (
    <PipelineSteps
      file={file}
      source={entryKey(text)}
      certificate={
        certificate === undefined
          ? undefined
          : { file: certificate, secret: certificateSecret(source) }
      }
      secretEnv={secretEnv}
      federated={props.method === "workload_identity"}
    />
  );
}

const isSecure = (address: string) => address.startsWith("https:");

/** Why no file is written for the address that was typed. */
function problemWith(typed: string, parsed: string | undefined, local: boolean) {
  if (local) return "localhost and 127.0.0.1 work only on the computer that runs Ilune.";
  if (typed === "") return undefined;
  if (parsed === undefined) return "Start the address with https://, with no user name or query.";
  if (isSecure(parsed)) return undefined;
  return "Start the address with https://. The scanner sends its token to this address.";
}

/** The address as the browser has it, unless a scanner elsewhere cannot use that one. */
function useAddress() {
  const { apiBase } = useServices().config;
  const own = apiBase || window.location.origin;
  const [typed, setTyped] = useState(isSecure(own) && !isLoopback(own) ? own : "");
  const parsed = parseAddress(typed.trim());
  const local = parsed !== undefined && isLoopback(parsed);
  const address = local || parsed === undefined || !isSecure(parsed) ? undefined : parsed;
  return { typed, setTyped, address, problem: problemWith(typed.trim(), parsed, local) };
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

/** Where the scanner runs. The address keeps it, so that a reload reads the results alike. */
function usePlace(preferred: Place) {
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const picked = PLACES.find((one) => one.id === params.get("place"))?.id ?? preferred;
  const pick = (place: Place) => {
    const next = new URLSearchParams(params);
    next.set("place", place);
    setParams(next, { replace: true, state });
  };
  return { picked, pick };
}

/** What the person chose for a new scanner. Federation works only from a pipeline here. */
export function useSetup(preferred: Place) {
  const credential = useCredential();
  const { picked, pick } = usePlace(preferred);
  const federated = credential.method === "workload_identity";
  return { ...credential, federated, place: federated ? ("ci" as const) : picked, pick };
}

export type Setup = ReturnType<typeof useSetup>;

/** Gives a second scanner a credential of its own, for the application that the source has. */
function OwnCredential({ source, method }: { source: Source; method: Method }) {
  return (
    <>
      <p className="note">
        Use the application that the source uses already, so that every scanner has the same
        permissions. Give this scanner its own credential.
      </p>
      <h2>In Microsoft Entra ID</h2>
      <ol className="do">
        <CredentialSteps method={method} name={certificateName(source.name).slice(0, -4)} />
      </ol>
    </>
  );
}

/** A new scanner for the source: where it runs, its token, and what to run. */
export function NewScanner(props: {
  source: Source;
  setup: Setup;
  /** Whether the source has its scanners, and this is one more. */
  another: boolean;
  add: ReturnType<typeof useAddScanner>;
  existing: Scanner | undefined;
  /** Whether the workspace has a scanner besides the one that this page creates. */
  ranBefore: boolean;
}) {
  const { source } = props;
  const { asked, method, setMethod, clientId, setClientId, federated, place, pick } = props.setup;
  const { typed, setTyped, problem, address } = useAddress();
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
      {props.another ? <OwnCredential source={source} method={method} /> : null}
      <Places
        legend="Where will the scanner run?"
        integration={source.integration}
        federated={federated}
        place={place}
        locked={props.add.isPending}
        onChange={pick}
      />
      {place === "docker" && props.ranBefore ? (
        <p className="note">
          Only one scanner can run in Docker with Ilune. If one runs there already, these steps
          replace it.
        </p>
      ) : null}
      <TokenBox source={source} add={props.add} existing={props.existing} />
      {place === "docker" ? null : (
        <AddressField value={typed} problem={problem} onChange={setTyped} />
      )}
      {isGuid(id) ? (
        <Steps
          source={source}
          place={place}
          method={method}
          clientId={id}
          address={address}
          ranBefore={props.ranBefore}
        />
      ) : (
        <p className="note">Enter the application (client) ID to get the scanner&apos;s file.</p>
      )}
    </>
  );
}
