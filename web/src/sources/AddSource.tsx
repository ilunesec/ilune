import { type FormEvent, Fragment, useState } from "react";
import { Link, Navigate, useParams } from "react-router";

import { ApiError } from "@/api/client";
import type { components } from "@/api/schema";
import { useCan } from "@/access/access";
import { useIntegrations } from "@/identities/queries";
import { SetupPage } from "@/setup/SetupPage";
import { PasteStep } from "@/sources/PasteStep";
import { type Source, type Scanner, useCreateSource, useScanners } from "@/sources/queries";
import {
  AVAILABLE_SOURCES,
  ENVIRONMENTS,
  SETTING_HINTS,
  officialName,
  settingLabel,
} from "@/sources/vocabulary";
import { capitalise } from "@/identities/format";

type Integration = components["schemas"]["Integration"];

/** "Not yet" in the scanner choice. The source joins no scanner's list for now. */
const LATER = "later";

type ScannerChoice =
  | { state: "loading" }
  | { state: "error" }
  | { state: "none" }
  | { state: "some"; scanners: Scanner[] };

interface Draft {
  name: string;
  settings: Record<string, string>;
  environment: string;
  scanner: string;
}

const EMPTY: Draft = { name: "", settings: {}, environment: "production", scanner: "" };

function SettingsFields(props: {
  integration: Integration;
  draft: Draft;
  locked: boolean;
  problems: Record<string, string>;
  onChange: (draft: Draft) => void;
}) {
  const { draft } = props;
  return props.integration.settings.map((setting) => {
    const hint = SETTING_HINTS[`${props.integration.id}.${setting.name}`];
    const problem = props.problems[setting.name];
    const problemId = `setting-${setting.name}-problem`;
    return (
      <Fragment key={setting.name}>
        <label>
          {settingLabel(setting.name)}
          {setting.required ? null : " (optional)"}
          {/* The integrations write help text starting in lower case. */}
          <small>{hint?.help ?? capitalise(setting.help)}</small>
          <input
            value={draft.settings[setting.name] ?? ""}
            placeholder={setting.default}
            aria-required={setting.required}
            aria-invalid={problem !== undefined}
            aria-describedby={problem === undefined ? undefined : problemId}
            disabled={props.locked}
            onChange={(event) =>
              props.onChange({
                ...draft,
                settings: { ...draft.settings, [setting.name]: event.currentTarget.value },
              })
            }
          />
        </label>
        {problem === undefined ? null : (
          <p className="form-error" id={problemId}>
            {problem}
          </p>
        )}
      </Fragment>
    );
  });
}

function ScannerField(props: {
  choice: ScannerChoice;
  draft: Draft;
  locked: boolean;
  onChange: (draft: Draft) => void;
}) {
  const { choice } = props;
  if (choice.state === "loading") return <p className="nogap">Loading scanners…</p>;
  if (choice.state === "error") {
    return (
      <p className="problem" role="alert">
        Ilune could not load the scanners, so it cannot add the source to one. Try again in a
        moment.
      </p>
    );
  }
  if (choice.state === "none") {
    return (
      <p className="note">
        <strong>No scanner yet.</strong> Ilune saves the source, but nothing may scan it until a
        scanner&apos;s list holds it. <Link to="/scans">Add a scanner</Link> first, or add the
        source now and the scanner later.
      </p>
    );
  }
  return (
    <label>
      Scanner that scans it
      <small>
        Ilune adds the source to this scanner&apos;s list, so its uploads of the source are
        accepted.
      </small>
      <select
        value={props.draft.scanner}
        disabled={props.locked}
        onChange={(event) => props.onChange({ ...props.draft, scanner: event.currentTarget.value })}
      >
        <option value="" disabled>
          Choose a scanner
        </option>
        {choice.scanners.map((scanner) => (
          <option key={scanner.id} value={scanner.id}>
            {scanner.name}
          </option>
        ))}
        <option value={LATER}>Not yet: I will add it to a scanner later</option>
      </select>
    </label>
  );
}

function SettingsStep(props: {
  integration: Integration;
  draft: Draft;
  locked: boolean;
  choice: ScannerChoice;
  problems: Record<string, string>;
  onChange: (draft: Draft) => void;
}) {
  const { integration, draft } = props;
  return (
    <li className={isReady(integration, draft, props.choice) ? "done" : undefined}>
      <h2>Name it and give its settings</h2>
      <div className="form">
        <label>
          Name
          <small>Shown everywhere in Ilune, such as contoso.onmicrosoft.com.</small>
          <input
            value={draft.name}
            maxLength={200}
            aria-required
            disabled={props.locked}
            onChange={(event) => props.onChange({ ...draft, name: event.currentTarget.value })}
          />
        </label>
        <SettingsFields {...props} integration={integration} />
        <label>
          Environment
          <small>What the source holds; shown on every identity from it.</small>
          <select
            value={draft.environment}
            disabled={props.locked}
            onChange={(event) =>
              props.onChange({ ...draft, environment: event.currentTarget.value })
            }
          >
            {ENVIRONMENTS.map((environment) => (
              <option key={environment} value={environment}>
                {environment.charAt(0).toUpperCase() + environment.slice(1)}
              </option>
            ))}
          </select>
        </label>
        <ScannerField
          choice={props.choice}
          draft={draft}
          locked={props.locked}
          onChange={props.onChange}
        />
      </div>
    </li>
  );
}

/**
 * Whether the draft is ready to create:
 * - it has a name and every required setting
 * - the scanner is settled: one is chosen, "Not yet" is picked or there is none to choose
 * While the scanners are loading or failed to load, it is not ready.
 */
function isReady(integration: Integration, draft: Draft, choice: ScannerChoice): boolean {
  const settingsDone = integration.settings.every(
    (setting) => !setting.required || (draft.settings[setting.name] ?? "").trim() !== "",
  );
  const scannerDone =
    choice.state === "none" ||
    (choice.state === "some" &&
      (draft.scanner === LATER || choice.scanners.some((scanner) => scanner.id === draft.scanner)));
  return draft.name.trim() !== "" && settingsDone && scannerDone;
}

/** Why Create is disabled. */
const WAITING: Record<ScannerChoice["state"], string> = {
  some: "Fill in the name and required settings, and choose a scanner, first.",
  none: "Fill in the name and required settings first.",
  loading: "Wait for the scanners to load.",
  error: "Ilune could not load the scanners.",
};

type Create = ReturnType<typeof useCreateSource>;

interface Refusal {
  /** Shown under the setting's own field, so the person fixes it where they typed it. */
  settings: Record<string, string>;
  /** Shown in the form's alert, because no field can show them. */
  rest: string[];
}

/** The problem of each field. A refusal about no field is one problem with an empty field. */
function fieldErrors(error: Error): { field: string; detail: string }[] {
  const errors = error instanceof ApiError ? error.problem?.errors : undefined;
  return errors ?? [{ field: "", detail: error.message }];
}

/** Splits the control plane's refusal by setting, so each problem shows on its field. */
function refusal(create: Create, integration: Integration): Refusal {
  const found: Refusal = { settings: {}, rest: [] };
  if (!create.isError) return found;
  const names = new Set(integration.settings.map((setting) => setting.name));
  for (const { field, detail } of fieldErrors(create.error)) {
    if (names.has(field)) found.settings[field] = detail;
    else found.rest.push(detail);
  }
  return found;
}

function CreateForm(props: {
  integration: Integration;
  draft: Draft;
  choice: ScannerChoice;
  create: Create;
  onCreated: (source: Source) => void;
}) {
  const { create } = props;
  const ready = isReady(props.integration, props.draft, props.choice);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    create.mutate(newSource(props.integration, props.draft, props.choice), {
      onSuccess: props.onCreated,
    });
  };
  return (
    <form onSubmit={submit}>
      <p className="nogap">
        Ilune saves the source now, so you can see it while you configure the scanner.
      </p>
      <span className="inline">
        <button type="submit" className="btn primary" disabled={!ready || create.isPending}>
          {create.isPending ? "Creating…" : "Create source"}
        </button>
        {ready ? null : <span className="muted">{WAITING[props.choice.state]}</span>}
      </span>
      {create.isError ? (
        <p className="form-error" role="alert">
          Not created: {notCreated(refusal(create, props.integration))}
        </p>
      ) : null}
    </form>
  );
}

/** The form's own message: the problems no field shows, or else a pointer to the marked fields. */
function notCreated(found: Refusal): string {
  if (found.rest.length > 0) return found.rest.join("; ");
  const count = Object.keys(found.settings).length;
  return count === 1 ? "correct the setting marked above." : "correct the settings marked above.";
}

function CreateStep(props: {
  integration: Integration;
  draft: Draft;
  choice: ScannerChoice;
  create: Create;
  created: Source | undefined;
  onCreated: (source: Source) => void;
}) {
  const { integration, draft, created } = props;
  return (
    <li className={created === undefined ? undefined : "done"}>
      <h2>Create it</h2>
      {created === undefined ? (
        <CreateForm
          integration={integration}
          draft={draft}
          choice={props.choice}
          create={props.create}
          onCreated={props.onCreated}
        />
      ) : (
        <CreatedNote source={created} onList={chosenScanner(draft, props.choice) !== undefined} />
      )}
    </li>
  );
}

function CreatedNote({ source, onList }: { source: Source; onList: boolean }) {
  return (
    <p className="note">
      <strong>Created.</strong>{" "}
      {onList
        ? `${source.name} is on the scanner's list. It shows as configured once that scanner ` +
          "checks in with the entry below in its file."
        : `${source.name} is on no scanner's list yet, so nothing may scan it until you add it ` +
          "to one."}
    </p>
  );
}

/** The scanner the source joins, if it is still in the list. None for "Not yet". */
function chosenScanner(draft: Draft, choice: ScannerChoice): string | undefined {
  if (choice.state !== "some") return undefined;
  return choice.scanners.some((scanner) => scanner.id === draft.scanner)
    ? draft.scanner
    : undefined;
}

function newSource(integration: Integration, draft: Draft, choice: ScannerChoice) {
  const scanner = chosenScanner(draft, choice);
  const config = Object.fromEntries(
    Object.entries(draft.settings)
      .map(([name, value]) => [name, value.trim()] as const)
      .filter(([, value]) => value !== ""),
  );
  return {
    name: draft.name.trim(),
    integration: integration.id,
    config,
    environment: draft.environment as (typeof ENVIRONMENTS)[number],
    ...(scanner === undefined ? {} : { scanner_id: scanner }),
  };
}

function useScannerChoice(): ScannerChoice {
  const scanners = useScanners();
  // A failed refetch keeps the old list, so only a list that never loaded is an error.
  if (scanners.data === undefined) return { state: scanners.isError ? "error" : "loading" };
  const active = scanners.data.filter((scanner) => scanner.retired_at === undefined);
  return active.length === 0 ? { state: "none" } : { state: "some", scanners: active };
}

/** Set up one source, create it, then paste its entry into a scanner. */
export function AddSource() {
  const can = useCan();
  const { integration: id = "" } = useParams();
  // Keyed, so that nothing typed for one source carries over to another.
  if (can("createSource")) return <AvailableSource key={id} id={id} />;
  return <SetupPage title="Set up a new source">{null}</SetupPage>;
}

/** Finds the source in the address. An address for one that cannot be set up goes back. */
function AvailableSource({ id }: { id: string }) {
  const integrations = useIntegrations();
  const integration = integrations.data?.find(
    (entry) => entry.id === id && AVAILABLE_SOURCES.has(id),
  );
  if (integration !== undefined) return <SetupSteps integration={integration} />;
  if (integrations.data !== undefined) return <Navigate to="/sources/new" replace />;
  return (
    <SetupPage title="Set up a new source">
      {integrations.isError ? (
        <p className="problem" role="alert">
          Ilune could not load the integrations: {integrations.error.message}
        </p>
      ) : (
        <p className="nogap">Loading the integrations…</p>
      )}
    </SetupPage>
  );
}

function SetupSteps({ integration }: { integration: Integration }) {
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [created, setCreated] = useState<Source | undefined>(undefined);
  const choice = useScannerChoice();
  const create = useCreateSource();
  // Lock the draft once it is sent, so the page shows what was saved.
  const locked = created !== undefined || create.isPending;
  // A refusal is about the draft that was sent, so an edit clears it.
  const edit = (next: Draft) => {
    if (create.isError) create.reset();
    setDraft(next);
  };
  return (
    <SetupPage
      title={`Set up ${officialName(integration)}`}
      lede={
        "Ilune never asks for a secret on this page. The scanner's file names where its " +
        "credential comes from; the credential stays on the scanner."
      }
    >
      <p className="muted intro">
        Ilune adds the source to the scanner you choose, so its uploads are accepted, and writes the
        entry for that scanner&apos;s <code>ilune.yaml</code>. Paste it into the file, and the
        source shows as configured at the scanner&apos;s next check-in.
      </p>
      <ol className="steps">
        <SettingsStep
          integration={integration}
          draft={draft}
          locked={locked}
          choice={choice}
          problems={refusal(create, integration).settings}
          onChange={edit}
        />
        <CreateStep
          integration={integration}
          draft={draft}
          choice={choice}
          created={created}
          create={create}
          onCreated={setCreated}
        />
        <PasteStep integration={integration} created={created} />
      </ol>
    </SetupPage>
  );
}
