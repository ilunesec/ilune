import { type FormEvent, type ReactNode, useState } from "react";
import { flushSync } from "react-dom";
import { Link, useNavigate } from "react-router";

import { ApiError } from "@/api/client";
import type { components } from "@/api/schema";
import type { ConnectState } from "@/setup/ConnectPage";
import { type Method, docsOf } from "@/setup/credential";
import { type Field, type Values, checkFields } from "@/setup/rules";
import { useCreateSource } from "@/sources/queries";
import { ENVIRONMENTS } from "@/sources/vocabulary";

type Integration = components["schemas"]["Integration"];
type Environment = (typeof ENVIRONMENTS)[number];
type Other = components["schemas"]["ConflictingSource"];

export interface Draft extends Values {
  environment: Environment;
}

/** What a field shows below it. `other` is the source that has this tenant already. */
interface Problem {
  text: string;
  other?: Other;
}

interface Problems {
  fields: Partial<Record<Field, Problem>>;
  /** Shown beside the button, because no field can show them. */
  rest: string[];
}

const NONE: Problems = { fields: {}, rest: [] };

/** The API's names of the fields. */
const FIELDS = new Map<string, Field>([
  ["name", "name"],
  ["tenant_id", "tenantId"],
  ["subscriptions", "subscriptions"],
]);

/** The text for one refused field, in the page's words for a conflict. */
function problemOf(key: Field, detail: string, product: string, other?: Other): Problem {
  if (other === undefined) return { text: detail };
  if (key === "name") {
    return { text: `A source named ${other.name} already exists. Enter a different name.` };
  }
  return { text: `${product} is already set up for this tenant, as ${other.name}.`, other };
}

/** Puts each part of the control plane's refusal on its field. */
function refusal(error: Error, product: string): Problems {
  const errors = error instanceof ApiError ? error.problem?.errors : undefined;
  const found: Problems = { fields: {}, rest: errors === undefined ? [error.message] : [] };
  for (const { field, detail, source } of errors ?? []) {
    const key = FIELDS.get(field);
    if (key === undefined) found.rest.push(detail);
    else found.fields[key] = problemOf(key, detail, product, source);
  }
  return found;
}

function Choices({ other, integration }: { other: Other; integration: string }) {
  return (
    <div className="conflict">
      <p>What do you want to do?</p>
      <ul>
        <li>
          <Link to={`/sources/${other.id}`}>Change or fix the existing source</Link>
        </li>
        <li>
          <Link to={`/sources/${other.id}/connect?another`}>Connect another scanner to it</Link>
        </li>
        <li>
          <a
            href={`${docsOf(integration)}#replace-the-credential`}
            target="_blank"
            rel="noopener noreferrer"
          >
            Use a different application or credential for it
          </a>
        </li>
        <li>Set up a different tenant: enter its directory (tenant) ID above.</li>
      </ul>
    </div>
  );
}

function TextField(props: {
  integration: string;
  optional?: boolean;
  /** A list of IDs has no limit of its own. */
  maxLength?: number;
  id: Field;
  label: string;
  hint: ReactNode;
  placeholder: string;
  value: string;
  problem: Problem | undefined;
  disabled: boolean;
  onChange: (id: Field, value: string) => void;
}) {
  const { id, problem } = props;
  const described = problem === undefined ? `${id}-hint` : `${id}-hint ${id}-problem`;
  return (
    <div className="field">
      <label htmlFor={id}>{props.label}</label>
      <small id={`${id}-hint`}>{props.hint}</small>
      <input
        id={id}
        value={props.value}
        placeholder={props.placeholder}
        maxLength={props.maxLength}
        autoComplete="off"
        spellCheck={false}
        aria-required={props.optional !== true}
        aria-invalid={problem !== undefined}
        aria-describedby={described}
        disabled={props.disabled}
        onChange={(event) => props.onChange(id, event.currentTarget.value)}
      />
      {problem === undefined ? null : (
        <p className="form-error" id={`${id}-problem`}>
          {problem.text}
        </p>
      )}
      {problem?.other === undefined ? null : (
        <Choices other={problem.other} integration={props.integration} />
      )}
    </div>
  );
}

function SubscriptionsField(
  props: Omit<Parameters<typeof TextField>[0], "label" | "hint" | "placeholder" | "optional">,
) {
  return (
    <TextField
      {...props}
      optional
      label="Subscription IDs (optional)"
      placeholder=""
      hint={
        "Separate IDs with commas. If empty, Ilune reads every subscription that the " +
        "application can access."
      }
    />
  );
}

function nameHint(existing: boolean): string {
  const use = existing
    ? "A name for this source in Ilune."
    : "Use the same name as the application.";
  return `${use} Letters, numbers, hyphens, dots and underscores only.`;
}

/** What the person must keep from the steps for the scanner. An existing application has it. */
function keepNote(method: Method, existing: boolean): string | undefined {
  if (existing) return undefined;
  if (method === "client_certificate") {
    // It names no file: the commands may have been copied before the name was typed.
    return "Keep the .pem file with the private key. The scanner needs it next.";
  }
  if (method === "client_secret") return "Keep the client secret. The scanner needs it next.";
  return undefined;
}

/** Checks the draft, then creates the source and goes on to connect a scanner to it. */
function useSubmit(integration: Integration, draft: Draft, method: Method) {
  const create = useCreateSource();
  const navigate = useNavigate();
  const [problems, setProblems] = useState<Problems>(NONE);
  // An edit answers its own field's problem. The other fields keep theirs.
  const edited = (field: Field) =>
    setProblems(({ fields }) => ({
      fields: Object.fromEntries(Object.entries(fields).filter(([key]) => key !== field)),
      rest: [],
    }));
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const values = {
      name: draft.name.trim(),
      clientId: draft.clientId.trim(),
      tenantId: draft.tenantId.trim(),
      subscriptions: draft.subscriptions.trim(),
    };
    const found = checkFields(values);
    // Rendered before the focus moves, so that the field's problem is read with it.
    flushSync(() =>
      setProblems({
        fields: Object.fromEntries(Object.entries(found).map(([key, text]) => [key, { text }])),
        rest: [],
      }),
    );
    const first = Object.keys(found)[0];
    if (first !== undefined) {
      document.getElementById(first)?.focus();
      return;
    }
    const body = {
      name: values.name,
      integration: integration.id,
      config: {
        tenant_id: values.tenantId,
        ...(values.subscriptions === "" ? {} : { subscriptions: values.subscriptions }),
      },
      environment: draft.environment,
    };
    create.mutate(body, {
      onError: (error) => setProblems(refusal(error, integration.display_name)),
      onSuccess: (source) => {
        const state: ConnectState = { method, clientId: values.clientId };
        void navigate(`/sources/${source.id}/connect`, { state });
      },
    });
  };
  const shown = Object.keys(problems.fields).length > 0 || problems.rest.length > 0;
  return { problems, edited, submit, pending: create.isPending, failed: create.isError && shown };
}

export function DetailsForm(props: {
  integration: Integration;
  method: Method;
  /** An application that exists has its credential already. */
  existing: boolean;
  draft: Draft;
  onChange: (draft: Draft) => void;
}) {
  const { draft, method, existing } = props;
  const azure = props.integration.id === "azure";
  const { problems, edited, submit, pending, failed } = useSubmit(props.integration, draft, method);
  const change = (field: Field, value: string) => {
    edited(field);
    props.onChange({ ...draft, [field]: value });
  };
  const field = (id: Field) => ({
    integration: props.integration.id,
    id,
    value: draft[id],
    problem: problems.fields[id],
    disabled: pending,
    onChange: change,
  });
  const example = "00000000-0000-0000-0000-000000000000";
  const overview = (
    <>
      Shown on the application&apos;s <strong>Overview</strong> page.
    </>
  );
  return (
    <section aria-labelledby="in-ilune">
      <h2 id="in-ilune">In Ilune</h2>
      <form className="form" noValidate onSubmit={submit}>
        <TextField
          {...field("name")}
          maxLength={200}
          label="Source name"
          placeholder={azure ? "ilune-contoso-azure" : "ilune-contoso-prod"}
          hint={nameHint(existing)}
        />
        <TextField
          {...field("clientId")}
          label="Application (client) ID"
          placeholder={example}
          hint={overview}
        />
        <TextField
          {...field("tenantId")}
          label="Directory (tenant) ID"
          placeholder={example}
          hint={overview}
        />
        {azure ? <SubscriptionsField {...field("subscriptions")} /> : null}
        <label>
          Environment
          <small>The environment that this {azure ? "source" : "tenant"} belongs to.</small>
          <select
            value={draft.environment}
            disabled={pending}
            onChange={(event) =>
              props.onChange({ ...draft, environment: event.currentTarget.value as Environment })
            }
          >
            {ENVIRONMENTS.map((environment) => (
              <option key={environment} value={environment}>
                {environment.charAt(0).toUpperCase() + environment.slice(1)}
              </option>
            ))}
          </select>
        </label>
        <span className="inline">
          <button type="submit" className="btn primary" disabled={pending}>
            {pending ? "Creating…" : "Next: connect a scanner"}
          </button>
          <span className="muted">{keepNote(method, existing)}</span>
        </span>
        {failed ? (
          <p className="form-error" role="alert">
            Not created:{" "}
            {problems.rest.length > 0 ? problems.rest.join("; ") : "correct the fields above."}
          </p>
        ) : null}
      </form>
    </section>
  );
}
