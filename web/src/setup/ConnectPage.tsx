import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";

import { useCan } from "@/access/access";
import type { components } from "@/api/schema";
import { useAddScanner, useAddingSource } from "@/scans/queries";
import { AddToScanner } from "@/setup/AddToScanner";
import type { Outcome } from "@/setup/outcome";
import { NewScanner, type Setup, useSetup } from "@/setup/NewScanner";
import { SetupPage } from "@/setup/SetupPage";
import { Status, isPast, useOutcome, useProduct } from "@/setup/Status";
import { type Scanner, useScanners, useSource } from "@/sources/queries";

type Source = components["schemas"]["Source"];

/** What the setup form hands over. The control plane stores neither. */
export interface ConnectState {
  method: string;
  clientId: string;
}

const NEW = "new";
const TITLE = "Connect a scanner";

function Which(props: {
  scanners: Scanner[];
  picked: string;
  locked: boolean;
  onPick: (picked: string) => void;
}) {
  const choices = [
    ...props.scanners.map((scanner) => ({ id: scanner.id, name: scanner.name })),
    { id: NEW, name: "A new scanner" },
  ];
  return (
    <fieldset className="choose" disabled={props.locked}>
      <legend>Which scanner will read this source?</legend>
      {choices.map((choice) => (
        <label key={choice.id}>
          <input
            type="radio"
            name="scanner"
            checked={props.picked === choice.id}
            onChange={() => props.onPick(choice.id)}
          />
          <span>{choice.name}</span>
        </label>
      ))}
    </fieldset>
  );
}

/** The scanner that this page creates, or created before a reload, as the address says. */
function useNewScanner(active: Scanner[]) {
  const [params] = useSearchParams();
  // Held by the page, so that the token stays while the list reloads with the new scanner.
  const add = useAddScanner();
  const created = active.find((scanner) => scanner.id === params.get("scanner"));
  return { add, created, settled: add.data !== undefined || created !== undefined };
}

/** A scanner that exists and that this page has given the source to, as the address says. */
function useAdded(active: Scanner[]) {
  const [params] = useSearchParams();
  const added = active.find((scanner) => scanner.id === params.get("existing"));
  return { added, after: added === undefined ? undefined : (params.get("after") ?? "none") };
}

/** A scanner that exists is offered first, also when the picked one has been retired since. */
function choiceOf(picked: string | undefined, active: Scanner[]): string {
  const listed = picked === NEW || active.some((one) => one.id === picked);
  return (listed ? picked : active[0]?.id) ?? NEW;
}

/**
 * Whether a scanner still reads the source, or did at `since`. A run does not say whose it is, so
 * it can also come from a scanner that has been retired since.
 */
const readSince = (scanner: Scanner, source: string, since: string | undefined) => {
  const { retired_at: retired } = scanner;
  const reads = scanner.sources.some((read) => read.id === source);
  if (retired === undefined) return reads;
  return reads && since !== undefined && Date.parse(retired) >= Date.parse(since);
};

/** What the scanners besides this page's own mean for it. */
function besides(
  scanners: Scanner[],
  source: string,
  { created, added }: { created: Scanner | undefined; added: Scanner | undefined },
  createdId: string | undefined,
) {
  const own = createdId ?? (created ?? added)?.id;
  const others = scanners.filter((one) => one.id !== own);
  return {
    ranBefore: others.some((one) => one.retired_at === undefined),
    // A scanner that existed already is told apart by the runs after it took the source.
    shared: others.some((one) => readSince(one, source, created?.created_at)),
  };
}

/** What this page knows about the scanners: the one picked, created or given the source. */
function useChoice(source: Source, scanners: Scanner[], another: boolean) {
  const [picked, setPicked] = useState<string | undefined>(undefined);
  const active = scanners.filter((scanner) => scanner.retired_at === undefined);
  const { add, created, settled: isNew } = useNewScanner(active);
  const { added, after } = useAdded(active);
  const settled = isNew || added !== undefined;
  const choice = another ? NEW : choiceOf(picked, active);
  const scanner = isNew ? undefined : (added ?? active.find((one) => one.id === choice));
  const known = { active, add, created, added, after, settled, choice, scanner, setPicked };
  return { ...known, ...besides(scanners, source.id, known, add.data?.scanner.id) };
}

interface Flow {
  source: Source;
  choice: ReturnType<typeof useChoice>;
  setup: Setup;
  another: boolean;
}

/** The choice of a scanner and its steps. */
function Steps({ source, choice, setup, another }: Flow) {
  const { add, created, scanner } = choice;
  const adding = useAddingSource();
  return (
    <>
      {another || choice.settled || choice.active.length === 0 ? null : (
        <Which
          scanners={choice.active}
          picked={choice.choice}
          locked={add.isPending || adding}
          onPick={choice.setPicked}
        />
      )}
      {scanner === undefined ? (
        <NewScanner
          source={source}
          setup={setup}
          another={another}
          add={add}
          existing={created}
          ranBefore={choice.ranBefore}
        />
      ) : (
        <AddToScanner
          key={scanner.id}
          source={source}
          scanner={scanner}
          setup={setup}
          added={choice.added !== undefined}
        />
      )}
    </>
  );
}

/** A failure goes above the steps that it is about, and waiting below them. */
const ABOVE = new Set<string | undefined>(["failed", "missing"]);

/** What the scanner that reads the source has shown, with the page's title for it. */
function useStatus({ source, choice, setup, another }: Flow) {
  const { created, added, after, shared } = choice;
  const scanner = created ?? added;
  const { place, method } = setup;
  const product = useProduct(source.integration);
  const { outcome, error } = useOutcome({ source, scanner, place, shared, after });
  const status =
    scanner === undefined || outcome === undefined ? null : (
      <Status {...{ source, scanner, place, method, shared, after, outcome }} />
    );
  return { outcome, error, status, title: titleOf(outcome, product, another) };
}

function titleOf(outcome: Outcome | undefined, product: string, another: boolean): string {
  if (outcome?.kind === "signed_in" || outcome?.kind === "done") return `${product} is set up`;
  return another ? "Connect another scanner" : TITLE;
}

/** The steps, with what the scanner has shown. The steps go once it has signed in. */
function Choice({ source, scanners }: { source: Source; scanners: Scanner[] }) {
  const [params] = useSearchParams();
  const another = params.has("another");
  const choice = useChoice(source, scanners, another);
  // A scanner beside Ilune is taken, as a rule, when the source has one already.
  const setup = useSetup(another ? "server" : "docker");
  const flow = { source, choice, setup, another };
  const { outcome, error, status, title } = useStatus(flow);
  const above = ABOVE.has(outcome?.kind);
  return (
    <SetupPage title={title} crumb={<Link to={`/sources/${source.id}`}>{source.name}</Link>}>
      {error === null ? null : (
        <p className="problem" role="alert">
          Ilune could not load the scans, so it cannot show the result: {error.message}
        </p>
      )}
      {above ? status : null}
      {isPast(outcome) ? null : <Steps {...flow} />}
      {above ? null : status}
    </SetupPage>
  );
}

function Connect({ id }: { id: string }) {
  const source = useSource(id);
  const scanners = useScanners();
  const failed = source.isError ? source : scanners.isError ? scanners : undefined;
  if (source.data !== undefined && scanners.data !== undefined) {
    return <Choice source={source.data} scanners={scanners.data} />;
  }
  return (
    <SetupPage title={TITLE} crumb={TITLE}>
      {failed === undefined ? (
        <p className="nogap">Loading…</p>
      ) : (
        <p className="problem" role="alert">
          Ilune could not load the {failed === source ? "source" : "scanners"}:{" "}
          {failed.error.message}
        </p>
      )}
    </SetupPage>
  );
}

/** Connects a scanner to a source that was just set up. */
export function ConnectPage() {
  const { id = "" } = useParams();
  const can = useCan();
  // The heading changes with the result, so the pages below set it. A role that may not add
  // sources must not reach them, because they read.
  if (!can("createSource")) return <SetupPage title={TITLE}>{null}</SetupPage>;
  return <Connect key={id} id={id} />;
}
