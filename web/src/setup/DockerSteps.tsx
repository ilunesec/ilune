import { saveFile } from "@/app/saveFile";
import { CopyButton } from "@/identity/parts";
import { docsOf } from "@/setup/credential";

const START = "./deploy/scanner/start.sh ~/ilune.yaml";
const INSTALL =
  "https://github.com/ilunesec/ilune/blob/main/docs/get-started/install.md#4-run-a-scanner-beside-the-control-plane";

export interface FileProps {
  file: string;
  /** The certificate's file name, for a certificate. */
  certificate: string | undefined;
  /** The variable that holds the client secret, for a client secret. */
  secretEnv: string | undefined;
  integration: string;
  /** Whether the workspace has a scanner already, which may be the one in Docker. */
  ranBefore: boolean;
}

/** The file to copy or download. It holds no secret. */
export function FileBox({ file }: { file: string }) {
  return (
    <div className="code">
      <pre>{file}</pre>
      <span className="copy pair">
        <CopyButton value={file} />
        <button
          type="button"
          className="btn"
          onClick={() => saveFile(new Blob([file], { type: "text/yaml" }), "ilune.yaml")}
        >
          Download
        </button>
      </span>
    </div>
  );
}

/** What start.sh asks, in its own words, and what to enter. */
function Questions({ certificate, secretEnv }: FileProps) {
  return (
    <>
      <p>The script asks:</p>
      <ul className="asks">
        <li>
          <code>Scanner token:</code> Paste the token from the top of this page. It stays hidden.
        </li>
        {secretEnv === undefined ? null : (
          <li>
            <code>{secretEnv}:</code> Paste the client secret from Microsoft Entra ID. It stays
            hidden.
          </li>
        )}
        {certificate === undefined ? null : (
          <li>
            <code>Where is the file for certificate_file ({certificate})?</code> Enter{" "}
            <code>~/{certificate}</code>.
          </li>
        )}
      </ul>
    </>
  );
}

/** What start.sh asks only when it finds what an earlier scanner left. */
function RanBefore() {
  return (
    <details>
      <summary>If a scanner ran here before</summary>
      <ul className="asks">
        <li>
          <code>deploy/scanner/ilune.yaml is different from that file. Replace it? [y/N]</code>{" "}
          Enter <code>y</code>. This replaces that scanner.
        </li>
        <li>
          <code>Scanner token is saved. Press Enter to keep it, or paste a new one:</code> Paste the
          new token from the top of this page.
        </li>
      </ul>
    </details>
  );
}

function WhatTheScriptDoes({ secretEnv, integration }: FileProps) {
  return (
    <details>
      <summary>What the script does</summary>
      <ul>
        <li>
          Copies <code>ilune.yaml</code> to <code>deploy/scanner</code>.
        </li>
        <li>
          {secretEnv === undefined
            ? "Saves the token and a copy of the certificate there, in files that only you can read."
            : "Saves the token and the client secret there, in files that only you can read."}
        </li>
        <li>Starts the scanner in Docker.</li>
      </ul>
      <p>
        It changes nothing in Microsoft Entra ID{integration === "azure" ? " or Azure" : ""}.{" "}
        <a href={INSTALL} target="_blank" rel="noopener noreferrer">
          Do these steps by hand
        </a>
        .
      </p>
    </details>
  );
}

/** A new scanner in Docker, beside Ilune. */
export function DockerSteps(props: FileProps) {
  const { certificate, integration } = props;
  return (
    <ol className="do">
      <li>
        <h2>Download this file</h2>
        <p>It tells the scanner what to read. It holds no secrets.</p>
        <FileBox file={props.file} />
      </li>
      <li>
        <h2>
          {certificate === undefined ? "Copy the file" : "Copy the files"} to the Ilune server
        </h2>
        <p>
          Copy <code>ilune.yaml</code>
          {certificate === undefined ? null : (
            <>
              {" "}
              and <code>{certificate}</code>
            </>
          )}{" "}
          to your home folder on the Ilune server.
        </p>
      </li>
      <li>
        <h2>Start the scanner</h2>
        <p>On the Ilune server, run this command in the folder that you installed Ilune from.</p>
        <div className="code">
          <pre>{START}</pre>
          <CopyButton value={START} />
        </div>
        <Questions {...props} />
        {props.ranBefore ? <RanBefore /> : null}
        {certificate === undefined ? null : (
          <p>
            The scanner now has its own copy of the certificate. Delete <code>{certificate}</code>{" "}
            from your home folder.
          </p>
        )}
        <WhatTheScriptDoes {...props} />
        <p>
          <a
            href={`${docsOf(integration)}#configure-and-scan-the-source`}
            target="_blank"
            rel="noopener noreferrer"
          >
            Full instructions for this source
          </a>
        </p>
      </li>
    </ol>
  );
}
