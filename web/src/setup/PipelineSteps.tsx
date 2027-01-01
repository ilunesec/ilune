import { useState } from "react";

import { useHealth } from "@/identities/queries";
import { Command } from "@/setup/Command";
import { DOCS } from "@/setup/credential";
import { FileBox } from "@/setup/DockerSteps";
import { TOKEN_VARIABLE, releaseTag } from "@/setup/file";

const GUIDE = `${DOCS}/get-started/pipeline/`;

type Platform = "github" | "gitlab" | "other";

const PLATFORMS: readonly { id: Platform; title: string }[] = [
  { id: "github", title: "GitHub Actions" },
  { id: "gitlab", title: "GitLab CI/CD" },
  { id: "other", title: "Another platform" },
];

export interface PipelineProps {
  file: string;
  /** The source's key in the file, for --source. */
  source: string;
  /** The certificate's file name and the secret that holds it. */
  certificate: { file: string; secret: string } | undefined;
  secretEnv: string | undefined;
  federated: boolean;
  /** Whether the pipeline runs a scanner already. `file` is then the source's entry. */
  existing?: boolean;
}

const scanCommand = (source: string, output = "") =>
  `ilune scan --source ${source} --config ilune/ilune.yaml ${output}--upload || [ $? -eq 2 ]`;

/** Puts the certificate where the file says it is. GitLab gives a file, others its contents. */
function writeCertificate({ certificate }: PipelineProps, platform: Platform): string[] {
  if (certificate === undefined) return [];
  const read =
    platform === "gitlab"
      ? `cat "$${certificate.secret}"`
      : `printf '%s\\n' "$${certificate.secret}"`;
  return [`(umask 077; ${read} > /tmp/${certificate.file})`];
}

/** GitHub issues the token for each run; the docs fetch it in the same way. */
const GITHUB_TOKEN_LINES = [
  `${TOKEN_VARIABLE}="$(curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \\`,
  '  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=api://AzureADTokenExchange" | jq -er .value)"',
  `export ${TOKEN_VARIABLE}`,
];

/** The step that scans the source and uploads the result. */
function githubStep(props: PipelineProps): string {
  const secrets = ["ILUNE_TOKEN", props.certificate?.secret, props.secretEnv].filter(Boolean);
  const run = [
    ...writeCertificate(props, "github"),
    ...(props.federated ? GITHUB_TOKEN_LINES : []),
    scanCommand(props.source, '--output-dir "$RUNNER_TEMP" '),
  ];
  return [
    "      - name: Scan and upload",
    "        env:",
    ...secrets.map((name) => `          ${name}: \${{ secrets.${name} }}`),
    "        run: |",
    ...run.map((line) => `          ${line}`),
  ].join("\n");
}

function githubWorkflow(props: PipelineProps, tag: string): string {
  return [
    "name: Ilune scan",
    "on:",
    "  schedule:",
    '    - cron: "0 5 * * *"   # every day at 05:00 UTC',
    "  workflow_dispatch:",
    "permissions:",
    "  contents: read",
    ...(props.federated ? ["  id-token: write   # lets the pipeline sign in to Entra"] : []),
    "jobs:",
    "  scan:",
    "    runs-on: ubuntu-latest",
    "    timeout-minutes: 75",
    "    steps:",
    "      - uses: actions/checkout@v7",
    "        with:",
    "          persist-credentials: false",
    "      - name: Install ilune",
    "        run: |",
    `          go install github.com/ilunesec/ilune/cmd/ilune@${tag}`,
    '          echo "$(go env GOPATH)/bin" >> "$GITHUB_PATH"',
    githubStep(props),
  ].join("\n");
}

/** The lines of a GitLab job's script that scan the source. */
function gitlabLines(props: PipelineProps): string[] {
  return [...writeCertificate(props, "gitlab"), scanCommand(props.source)].map(
    (line) => `    - ${line}`,
  );
}

const ID_TOKENS = [
  "  id_tokens:",
  `    ${TOKEN_VARIABLE}:`,
  "      aud: api://AzureADTokenExchange",
];

function gitlabJob(props: PipelineProps, tag: string): string {
  return [
    "ilune-scan:",
    "  image: golang:1",
    "  rules:",
    '    - if: $CI_PIPELINE_SOURCE == "schedule"',
    "  timeout: 75 minutes",
    ...(props.federated ? ID_TOKENS : []),
    "  script:",
    `    - go install github.com/ilunesec/ilune/cmd/ilune@${tag}`,
    ...gitlabLines(props),
  ].join("\n");
}

const WHERE: Record<Platform, string> = {
  github:
    "In the repository, under Settings > Secrets and variables > Actions, add the following " +
    "repository secrets.",
  gitlab:
    "In the project, under Settings > CI/CD > Variables, add the following protected variables.",
  other:
    "In the platform's secret store, add the following secrets, and pass them to the job as " +
    "environment variables.",
};

const RUN_IT: Record<Platform, string> = {
  github: "Under Actions, select Ilune scan, and then select Run workflow.",
  gitlab:
    "Under Build > Pipeline schedules, create a daily schedule for a protected branch, and then " +
    "run it. GitLab gives protected variables only to protected branches and tags.",
  other: "Run the pipeline once, and then schedule it to run every day.",
};

function Secrets(props: PipelineProps & { platform: Platform }) {
  const { certificate, secretEnv, platform } = props;
  const rows = [
    ...(props.existing
      ? []
      : [["ILUNE_TOKEN", "The scanner's token, from the top of this page", "Masked"]]),
    ...(secretEnv === undefined
      ? []
      : [[secretEnv, "The client secret's Value, from Microsoft Entra ID", "Masked"]]),
    ...(certificate === undefined
      ? []
      : [[certificate.secret, `The contents of ${certificate.file}`, "Type: File"]]),
  ];
  const gitlab = platform === "gitlab";
  return (
    <>
      <p>{WHERE[platform]}</p>
      <div className="dt-wrap">
        <table className="dt needs">
          <thead>
            <tr>
              <th className="caps">Name</th>
              <th className="caps">Value</th>
              {gitlab ? <th className="caps">Setting</th> : null}
            </tr>
          </thead>
          <tbody>
            {rows.map(([name, value, setting]) => (
              <tr key={name}>
                <td>
                  <code>{name}</code>
                </td>
                <td>{value}</td>
                {gitlab ? <td>{setting}</td> : null}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

/** For a pipeline that runs a scanner already: what to add to it for this source. */
function AddJob(props: PipelineProps & { platform: Platform }) {
  const { platform, federated } = props;
  if (platform === "github") {
    return (
      <li>
        <h2>Add this step to the workflow</h2>
        {federated ? (
          <p>
            Under <code>permissions</code>, the workflow needs <code>id-token: write</code>.
          </p>
        ) : null}
        <Command text={githubStep(props)} />
      </li>
    );
  }
  if (platform === "gitlab") {
    return (
      <li>
        <h2>Add these lines to the job in .gitlab-ci.yml</h2>
        {federated ? (
          <>
            <p>To the job:</p>
            <Command text={ID_TOKENS.join("\n")} />
          </>
        ) : null}
        <p>
          At the end of <code>script</code>:
        </p>
        <Command text={gitlabLines(props).join("\n")} />
      </li>
    );
  }
  return <OtherJob {...props} />;
}

function OtherJob(props: PipelineProps & { tag?: string }) {
  return (
    <li>
      <h2>Add the scan to the pipeline</h2>
      <p>
        {props.tag === undefined ? "Run:" : `Install ilune ${props.tag} in the job, and then run:`}
      </p>
      <Command text={[...writeCertificate(props, "other"), scanCommand(props.source)].join("\n")} />
      {props.federated ? (
        <p>
          Before the scan, set <code>{TOKEN_VARIABLE}</code> to an OIDC token from the platform,
          with the audience <code>api://AzureADTokenExchange</code>.
        </p>
      ) : null}
    </li>
  );
}

function Job(props: PipelineProps & { platform: Platform; tag: string }) {
  const { platform, tag } = props;
  if (platform === "github") {
    return (
      <li>
        <h2>Commit this workflow as .github/workflows/ilune.yml</h2>
        <Command text={githubWorkflow(props, tag)} />
      </li>
    );
  }
  if (platform === "gitlab") {
    return (
      <li>
        <h2>Add this job to .gitlab-ci.yml</h2>
        <Command text={gitlabJob(props, tag)} />
      </li>
    );
  }
  return <OtherJob {...props} />;
}

/** A scan in a pipeline, on the platform that the person picks. It needs no GitHub CLI. */
export function PipelineSteps(props: PipelineProps) {
  const [platform, setPlatform] = useState<Platform>("github");
  const tag = releaseTag(useHealth().data?.build?.version);
  return (
    <>
      <fieldset className="choose">
        <legend>Pipeline platform</legend>
        {PLATFORMS.map((one) => (
          <label key={one.id}>
            <input
              type="radio"
              name="platform"
              checked={platform === one.id}
              onChange={() => setPlatform(one.id)}
            />
            <span>{one.title}</span>
          </label>
        ))}
      </fieldset>
      <p className="note">
        <strong>Use a private repository.</strong> In a public one, anyone can read the
        scanner&apos;s file and the job&apos;s log. They hold no secrets, but they can show your
        tenant ID, application ID, subscriptions and key vaults.
      </p>
      <ol className="do">
        {props.existing ? (
          <>
            <li>
              <h2>Add this source to ilune/ilune.yaml</h2>
              <p>
                Paste it at the end of the file, under <code>sources</code>. Leave the rest of the
                file as it is.
              </p>
              <Command text={props.file} />
            </li>
            <AddJob {...props} platform={platform} />
          </>
        ) : (
          <>
            <li>
              <h2>Commit this file as ilune/ilune.yaml</h2>
              <p>Put it in the repository that the pipeline runs from. It holds no secrets.</p>
              <FileBox file={props.file} />
            </li>
            <Job {...props} platform={platform} tag={tag} />
          </>
        )}
        {props.existing &&
        props.certificate === undefined &&
        props.secretEnv === undefined ? null : (
          <li>
            <h2>Store the secrets</h2>
            <Secrets {...props} platform={platform} />
          </li>
        )}
        <li>
          <h2>Run the pipeline</h2>
          <p>{RUN_IT[platform]}</p>
          <p>
            <a href={GUIDE} target="_blank" rel="noopener noreferrer">
              Full instructions for CI/CD pipelines
            </a>
          </p>
        </li>
      </ol>
    </>
  );
}
