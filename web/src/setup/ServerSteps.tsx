import { Command } from "@/setup/Command";
import { DOCS } from "@/setup/credential";
import { FileBox } from "@/setup/DockerSteps";

const BUILD = `${DOCS}/get-started/install/#3-build-the-ilune-scanner`;

export interface ServerProps {
  file: string;
  certificate: string | undefined;
  secretEnv: string | undefined;
}

/** Saves a secret in scanner.env without showing it or putting it in the shell's history. */
export const save = (label: string, name: string) =>
  `printf '${label}: '; stty -echo; read -r secret; stty echo; echo; ` +
  `(umask 077; printf "${name}='%s'\\n" "$secret" >> scanner.env); unset secret`;

export const RUN =
  "cd ~/ilune-scanner\nset -a; . ./scanner.env; set +a\nilune run --config ilune.yaml";

const UNIT = `[Unit]
Description=Ilune scanner
Wants=network-online.target
After=network-online.target

[Service]
User=ilune
WorkingDirectory=/etc/ilune
EnvironmentFile=/etc/ilune/scanner.env
ExecStart=/usr/local/bin/ilune run --config ilune.yaml
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target`;

/** For a scanner that is set up already, in one of the two ways that this page offers. */
export function RestartOnServer() {
  return (
    <>
      <p>If it runs as a service, run:</p>
      <Command text="sudo systemctl restart ilune-scanner" />
      <p>If it runs in a terminal, stop it there, and then run:</p>
      <Command text={RUN} />
    </>
  );
}

/** The commands that the person runs as an administrator, on their own server. */
function copyFiles(certificate: string | undefined): string {
  const own = "sudo install -m 600 -o ilune";
  const lines = [
    "cd ~/ilune-scanner",
    'sudo install -m 755 "$(command -v ilune)" /usr/local/bin/ilune',
    "sudo install -d -m 755 /etc/ilune",
    "sudo install -m 644 ilune.yaml /etc/ilune/",
    `${own} scanner.env /etc/ilune/`,
  ];
  if (certificate !== undefined) lines.push(`${own} ${certificate} /etc/ilune/`);
  return lines.join("\n");
}

const CREATE_ACCOUNT = "sudo useradd --system --no-create-home --shell /usr/sbin/nologin ilune";

const START_SERVICE = [
  "sudo systemctl daemon-reload",
  "sudo systemctl enable --now ilune-scanner",
  "systemctl status ilune-scanner",
].join("\n");

export function Service({ certificate }: { certificate: string | undefined }) {
  const copies = certificate === undefined ? "" : ` ~/ilune-scanner/${certificate}`;
  return (
    <>
      <p>A service starts again when the server restarts. You need administrator rights.</p>
      <details>
        <summary>Show the steps</summary>
        <p>For Linux with systemd.</p>
        <ol className="do">
          <li>
            <h3>Stop the scanner in the terminal</h3>
            <p>
              Press <kbd>Ctrl</kbd>+<kbd>C</kbd>.
            </p>
          </li>
          <li>
            <h3>Create an account for the scanner</h3>
            <Command text={CREATE_ACCOUNT} />
          </li>
          <li>
            <h3>Copy the files</h3>
            <p>Only the scanner&apos;s account can read its token and credential.</p>
            <Command text={copyFiles(certificate)} />
          </li>
          <li>
            <h3>Create the service</h3>
            <p>
              Save this file as <code>/etc/systemd/system/ilune-scanner.service</code>:
            </p>
            <Command text={UNIT} />
          </li>
          <li>
            <h3>Start the service</h3>
            <Command text={START_SERVICE} />
            <p>
              The status shows <code>active (running)</code>.
            </p>
          </li>
          <li>
            <h3>Delete the copies in your home folder</h3>
            <Command text={`rm ~/ilune-scanner/scanner.env${copies}`} />
          </li>
        </ol>
      </details>
    </>
  );
}

/** A scanner on another server: first in a terminal, then as a service. */
export function ServerSteps({ file, certificate, secretEnv }: ServerProps) {
  return (
    <ol className="do">
      <li>
        <h2>Install ilune on that server</h2>
        <p>
          <a href={BUILD} target="_blank" rel="noopener noreferrer">
            Install the ilune command
          </a>
          , then run the commands below on the server. You do not need administrator rights to test
          the scanner.
        </p>
      </li>
      <li>
        <h2>Create a folder for the scanner</h2>
        <Command text="mkdir -m 700 ~/ilune-scanner && cd ~/ilune-scanner" />
      </li>
      <li>
        <h2>Save this file in the folder</h2>
        <p>
          Save it as <code>~/ilune-scanner/ilune.yaml</code>. It holds no secrets.
        </p>
        <FileBox file={file} />
      </li>
      {certificate === undefined ? null : (
        <li>
          <h2>Copy the certificate to the folder</h2>
          <p>
            Copy <code>{certificate}</code> to <code>~/ilune-scanner</code> on the server. Then run
            this command, so that only you can read it:
          </p>
          <Command text={`chmod 600 ${certificate}`} />
        </li>
      )}
      <li>
        <h2>
          {secretEnv === undefined ? "Save the token" : "Save the token and the client secret"}
        </h2>
        <p>Run this, then paste the token from the top of this page. It stays hidden.</p>
        <Command text={save("Scanner token", "ILUNE_TOKEN")} />
        {secretEnv === undefined ? null : (
          <>
            <p>Run this, then paste the client secret from Microsoft Entra ID. It stays hidden.</p>
            <Command text={save("Client secret", secretEnv)} />
          </>
        )}
        <p className="muted">
          {secretEnv === undefined ? "The token is" : "Both are"} saved in <code>scanner.env</code>,
          which only you can read.
        </p>
      </li>
      <li>
        <h2>Start the scanner</h2>
        <Command text={RUN} />
        <p>The scanner stops when you close the terminal or restart the server.</p>
      </li>
      <li>
        <h2>Run the scanner as a service</h2>
        <p>Do this after the test.</p>
        <Service certificate={certificate} />
      </li>
    </ol>
  );
}
