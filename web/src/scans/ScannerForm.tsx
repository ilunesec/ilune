import { type ReactNode, useEffect, useRef } from "react";

import { plural } from "@/identities/format";
import { useSheets } from "@/identities/queries";
import type { ScannerSettings } from "@/scans/queries";
import { SourceMark } from "@/shell/SourceMark";
import { isStale } from "@/sources/parts";
import type { Scanner } from "@/sources/queries";
import { ENVIRONMENTS } from "@/sources/vocabulary";

type Environment = ScannerSettings["environment"];

/**
 * A scanner's settings in the form. An interval of "" means no expected interval. An environment
 * of "" means none is chosen yet, as for a scanner added without one.
 */
interface ScannerDraft {
  name: string;
  environment: Environment | "";
  interval: string;
  sources: readonly string[];
}

/** The report intervals offered, in hours. A scanner's own value is added to them. */
const INTERVALS = [6, 12, 24, 168];

function intervalLabel(hours: number): string {
  return hours === 168 ? "Weekly" : `Every ${plural(hours, "hour")}`;
}

/** The draft for a new scanner, or the settings of one to edit. */
export function draftOf(scanner?: Scanner): ScannerDraft {
  if (scanner === undefined) {
    return { name: "", environment: "production", interval: "24", sources: [] };
  }
  const hours = scanner.expected_interval_hours;
  return {
    name: scanner.name,
    environment: scanner.environment ?? "",
    interval: hours === undefined ? "" : String(hours),
    sources: scanner.sources.map((source) => source.id),
  };
}

/** What is still missing before the draft can be saved, if anything. */
export function missing(draft: ScannerDraft): string | undefined {
  if (draft.name.trim() === "") return "Give the scanner a name first.";
  if (draft.environment === "") return "Choose its environment first.";
  return undefined;
}

/**
 * The settings to send to the API, or undefined while something is missing. Sources are sent by
 * ID, so renaming one changes nothing.
 */
export function settingsOf(draft: ScannerDraft): ScannerSettings | undefined {
  if (draft.environment === "" || missing(draft) !== undefined) return undefined;
  return {
    name: draft.name.trim(),
    environment: draft.environment,
    sources: [...draft.sources],
    ...(draft.interval === "" ? {} : { expected_interval_hours: Number(draft.interval) }),
  };
}

/** A source the form offers: a live one, or one already on the scanner's list. */
type Choice = { id: string; name: string; integration: string };

/** Live sources by name, then any on the scanner's list that the source list does not have. */
function choicesOf(live: Choice[] | undefined, listed: Choice[]): Choice[] {
  const all = new Map<string, Choice>();
  for (const source of live ?? []) all.set(source.id, source);
  for (const source of listed) if (!all.has(source.id)) all.set(source.id, source);
  return [...all.values()].toSorted((a, b) => a.name.localeCompare(b.name));
}

function SourceChecks(props: {
  draft: ScannerDraft;
  listed: Choice[];
  locked: boolean;
  onChange: (draft: ScannerDraft) => void;
}) {
  const { sources } = useSheets();
  const choices = choicesOf(sources.data, props.listed);
  const toggle = (id: string, on: boolean) => {
    const rest = props.draft.sources.filter((entry) => entry !== id);
    props.onChange({ ...props.draft, sources: on ? [...rest, id] : rest });
  };
  return (
    <>
      {isStale(sources) ? (
        <p className="problem" role="alert">
          Ilune could not refresh the sources, so the list shows them as loaded earlier.
        </p>
      ) : null}
      {sources.isError && sources.data === undefined ? (
        <p className="problem" role="alert">
          Ilune could not load the sources, so only those already on the list are shown.{" "}
          <button
            type="button"
            className="linkbtn"
            disabled={sources.isFetching}
            onClick={() => void sources.refetch()}
          >
            Try again
          </button>
        </p>
      ) : null}
      {sources.isPending ? <p className="muted nogap">Loading the sources…</p> : null}
      {choices.length === 0 && sources.data !== undefined ? (
        <p className="muted nogap">Ilune has no sources yet.</p>
      ) : (
        <div className="checks">
          {choices.map((source) => (
            <label key={source.id}>
              <input
                type="checkbox"
                checked={props.draft.sources.includes(source.id)}
                disabled={props.locked}
                onChange={(event) => toggle(source.id, event.currentTarget.checked)}
              />
              <SourceMark integration={source.integration} className="mark" />
              {source.name}
            </label>
          ))}
        </div>
      )}
    </>
  );
}

function IntervalField(props: {
  draft: ScannerDraft;
  locked: boolean;
  onChange: (draft: ScannerDraft) => void;
}) {
  const own = Number(props.draft.interval);
  const hours =
    props.draft.interval === "" || INTERVALS.includes(own) ? INTERVALS : [...INTERVALS, own];
  return (
    <label>
      Expected to report
      <select
        value={props.draft.interval}
        disabled={props.locked}
        onChange={(event) =>
          props.onChange({ ...props.draft, interval: event.currentTarget.value })
        }
      >
        {hours
          .toSorted((a, b) => a - b)
          .map((value) => (
            <option key={value} value={String(value)}>
              {intervalLabel(value)}
            </option>
          ))}
        <option value="">No expectation</option>
      </select>
    </label>
  );
}

/**
 * The fields for Add a scanner and Edit. `listed` is the scanner's own list of sources, offered
 * even if the source list fails to load.
 */
export function ScannerFields(props: {
  draft: ScannerDraft;
  listed?: Choice[];
  locked: boolean;
  onChange: (draft: ScannerDraft) => void;
  /** Puts the caret in Name when the form opens. */
  focus?: boolean;
  children?: ReactNode;
}) {
  const { draft } = props;
  const name = useRef<HTMLInputElement>(null);
  const focus = props.focus ?? false;
  useEffect(() => {
    if (focus) name.current?.focus();
  }, [focus]);
  return (
    <>
      <div className="form form-row">
        <label>
          Name
          <input
            ref={name}
            value={draft.name}
            maxLength={200}
            autoComplete="off"
            spellCheck={false}
            aria-required
            disabled={props.locked}
            onChange={(event) => props.onChange({ ...draft, name: event.currentTarget.value })}
          />
        </label>
        <label>
          Environment
          <select
            value={draft.environment}
            disabled={props.locked}
            onChange={(event) =>
              props.onChange({ ...draft, environment: event.currentTarget.value as Environment })
            }
          >
            {draft.environment === "" ? (
              <option value="" disabled>
                Choose an environment
              </option>
            ) : null}
            {ENVIRONMENTS.map((environment) => (
              <option key={environment} value={environment}>
                {environment.charAt(0).toUpperCase() + environment.slice(1)}
              </option>
            ))}
          </select>
        </label>
        <IntervalField draft={draft} locked={props.locked} onChange={props.onChange} />
        {props.children}
      </div>
      <fieldset className="scn-allow">
        <legend>Sources it may scan</legend>
        <p className="muted">
          Its token can upload only these. A source the scanner reports that is not on this list is
          shown as not allowed, and nothing from it is imported.
        </p>
        <SourceChecks
          draft={draft}
          listed={props.listed ?? []}
          locked={props.locked}
          onChange={props.onChange}
        />
      </fieldset>
    </>
  );
}
