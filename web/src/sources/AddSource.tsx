import { type FormEvent, Fragment, useState } from "react";
import { Link } from "react-router";

import { ApiError } from "@/api/client";
import type { components } from "@/api/schema";
import { useCan } from "@/access/access";
import { useIntegrations } from "@/identities/queries";
import { useDocumentTitle } from "@/screens/Screen";
import { PasteStep } from "@/sources/PasteStep";
import { SourceMark } from "@/shell/SourceMark";
import { type Source, type Scanner, useCreateSource, useScanners } from "@/sources/queries";
import { ENVIRONMENTS, SETTING_HINTS, settingLabel } from "@/sources/vocabulary";
import { capitalise } from "@/identities/format";

type Integration = components["schemas"]["Integration"];

/** Only these integrations can be added so far. The others are not yet supported. */
const PICKABLE = ["entra", "azure"];
/** Entra first, then Azure, then the rest as the API lists them. */
function rank(id: string): number {
  return PICKABLE.includes(id) ? PICKABLE.indexOf(id) : PICKABLE.length;
}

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

function PickStep(props: {
  integrations: Integration[];
  picked: string | undefined;
  locked: boolean;
  onPick: (id: string) => void;
}) {
  const ordered = props.integrations.toSorted((a, b) => rank(a.id) - rank(b.id));
  return (
    <li className={props.picked === undefined ? undefined : "done"}>
      <h2>Choose a source</h2>
      <div className="pick-grid">
        {ordered.map((integration) => {
          const pickable = PICKABLE.includes(integration.id);
          return (
            <button
              key={integration.id}
              type="button"
              className="pick"
              aria-pressed={props.picked === integration.id}
              disabled={!pickable || props.locked}
              onClick={() => props.onPick(integration.id)}
            >
              <SourceMark integration={integration.id} size={22} />
              <span>
                {integration.display_name}
                {pickable ? null : <small>Not yet supported</small>}
              </span>
            </button>
          );
        })}
      </div>
    </li>
  );
}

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
  integration: Integration | undefined;
  draft: Draft;
  locked: boolean;
  choice: ScannerChoice;
  problems: Record<string, string>;
  onChange: (draft: Draft) => void;
}) {
  const { integration, draft } = props;
  if (integration === undefined) {
    return (
      <li>
        <h2>Name it and give its settings</h2>
        <p className="muted">Choose a source first.</p>
      </li>
    );
  }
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
function refusal(create: Create, integration: Integration | undefined): Refusal {
  const found: Refusal = { settings: {}, rest: [] };
  if (!create.isError) return found;
  const names = integration?.settings.map((setting) => setting.name) ?? [];
  for (const { field, detail } of fieldErrors(create.error)) {
    if (names.includes(field)) found.settings[field] = detail;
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
  integration: Integration | undefined;
  draft: Draft;
  choice: ScannerChoice;
  create: Create;
  created: Source | undefined;
  onCreated: (source: Source) => void;
}) {
  const { integration, draft, created } = props;
  if (integration === undefined) {
    return (
      <li>
        <h2>Create it</h2>
        <p className="muted">Choose a source first.</p>
      </li>
    );
  }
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

/** For a role that cannot add sources and follows a link or bookmark here. */
function NotAllowed() {
  return (
    <div className="page add-source">
      <div className="crumbs">
        <Link to="/sources">Source configurations</Link> / Add a source
      </div>
      <div className="page-head">
        <div>
          <h1>Add a source</h1>
          <p className="lede">
            Adding a source needs the Operator role. An Administrator can grant it on the User
            management page.
          </p>
        </div>
      </div>
    </div>
  );
}

/** A role that cannot add sources learns why, and nothing is fetched. */
export function AddSource() {
  useDocumentTitle("Add a source");
  const can = useCan();
  return can("createSource") ? <AddSourceForm /> : <NotAllowed />;
}

/** Pick a source, set it up and create it, then paste its entry into a scanner. */
function AddSourceForm() {
  const integrations = useIntegrations();
  const [picked, setPicked] = useState<string | undefined>(undefined);
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [created, setCreated] = useState<Source | undefined>(undefined);
  const choice = useScannerChoice();
  const integration = integrations.data?.find((entry) => entry.id === picked);
  const create = useCreateSource();
  // Lock the draft once it is sent, so the page shows what was saved.
  const locked = created !== undefined || create.isPending;
  // A refusal is about the draft that was sent, so an edit clears it.
  const edit = (next: Draft) => {
    if (create.isError) create.reset();
    setDraft(next);
  };
  return (
    <div className="page add-source">
      <div className="crumbs">
        <Link to="/sources">Source configurations</Link> / Add a source
      </div>
      <div className="page-head">
        <div>
          <h1>Add a source</h1>
          <p className="lede">
            Ilune never asks for a secret on this page. The scanner&apos;s file names where its
            credential comes from; the credential stays on the scanner.
          </p>
        </div>
      </div>
      <p className="muted intro">
        Ilune adds the source to the scanner you choose, so its uploads are accepted, and writes the
        entry for that scanner&apos;s <code>ilune.yaml</code>. Paste it into the file, and the
        source shows as configured at the scanner&apos;s next check-in.
      </p>
      {integrations.isError ? (
        <p className="problem" role="alert">
          Ilune could not load the integrations: {integrations.error.message}
        </p>
      ) : integrations.isPending ? (
        <p className="nogap">Loading the integrations…</p>
      ) : integrations.data.length === 0 ? (
        <p className="note">This control plane has no integrations, so no source can be added.</p>
      ) : (
        <ol className="steps">
          <PickStep
            integrations={integrations.data ?? []}
            picked={picked}
            locked={locked}
            onPick={(id) => {
              // Each integration has its own settings. Picking the same one again keeps what was
              // typed.
              if (id !== picked) edit({ ...draft, settings: {} });
              setPicked(id);
            }}
          />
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
      )}
    </div>
  );
}
