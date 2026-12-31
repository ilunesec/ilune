import { useState } from "react";
import { useParams, useSearchParams } from "react-router";

import { useCan } from "@/access/access";
import type { components } from "@/api/schema";
import { useAddScanner } from "@/scans/queries";
import { AddToScanner } from "@/setup/AddToScanner";
import { NewScanner, useSetup } from "@/setup/NewScanner";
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

/** A scanner that exists is offered first, also when the picked one has been retired since. */
function choiceOf(picked: string | undefined, active: Scanner[]): string {
  const listed = picked === NEW || active.some((one) => one.id === picked);
  return (listed ? picked : active[0]?.id) ?? NEW;
}

/**
 * Whether a scanner besides `own` reads the source, or still did at `since`. A run does not say
 * whose it is, so it can also come from a scanner that has been retired since.
 */
const readBesides = (
  scanners: Scanner[],
  source: string,
  own: string | undefined,
  since: string | undefined,
) =>
  scanners
    .filter((one) => one.id !== own && one.sources.some((read) => read.id === source))
    .some(
      ({ retired_at: retired }) =>
        retired === undefined || (since !== undefined && Date.parse(retired) >= Date.parse(since)),
    );

/** What this page knows about the scanners: the one picked, and the one it created. */
function useChoice(source: Source, scanners: Scanner[]) {
  const [picked, setPicked] = useState<string | undefined>(undefined);
  const active = scanners.filter((scanner) => scanner.retired_at === undefined);
  const { add, created, settled } = useNewScanner(active);
  const choice = choiceOf(picked, active);
  const scanner = settled ? undefined : active.find((one) => one.id === choice);
  const own = add.data?.scanner.id ?? created?.id;
  const ranBefore = active.some((one) => one.id !== own);
  const shared = readBesides(scanners, source.id, own, created?.created_at);
  return { active, add, created, settled, choice, scanner, ranBefore, shared, setPicked };
}

type Setup = ReturnType<typeof useSetup>;

/** The choice of a scanner and its steps. */
function Steps(props: { source: Source; choice: ReturnType<typeof useChoice>; setup: Setup }) {
  const { source, choice, setup } = props;
  const { add, created, scanner } = choice;
  return (
    <>
      {choice.settled || choice.active.length === 0 ? null : (
        <Which
          scanners={choice.active}
          picked={choice.choice}
          locked={add.isPending}
          onPick={choice.setPicked}
        />
      )}
      {scanner === undefined ? (
        <NewScanner
          source={source}
          setup={setup}
          add={add}
          existing={created}
          ranBefore={choice.ranBefore}
        />
      ) : (
        <AddToScanner key={scanner.id} source={source} scanner={scanner} />
      )}
    </>
  );
}

/** A failure goes above the steps that it is about, and waiting below them. */
const ABOVE = new Set<string | undefined>(["failed", "missing"]);

/** What the new scanner has shown, with the page's title for it. */
function useStatus(source: Source, choice: ReturnType<typeof useChoice>, setup: Setup) {
  const { created: scanner, shared } = choice;
  const { place, method } = setup;
  const product = useProduct(source.integration);
  const { outcome, error } = useOutcome({ source, scanner, place, shared });
  const status =
    scanner === undefined || outcome === undefined ? null : (
      <Status {...{ source, scanner, place, method, shared, outcome }} />
    );
  const setUp = outcome?.kind === "signed_in" || outcome?.kind === "done";
  return { outcome, error, status, title: setUp ? `${product} is set up` : TITLE };
}

/** The steps, with what the new scanner has shown. The steps go once it has signed in. */
function Choice({ source, scanners }: { source: Source; scanners: Scanner[] }) {
  const choice = useChoice(source, scanners);
  const setup = useSetup();
  const { outcome, error, status, title } = useStatus(source, choice, setup);
  const above = ABOVE.has(outcome?.kind);
  return (
    <SetupPage title={title}>
      {error === null ? null : (
        <p className="problem" role="alert">
          Ilune could not load the scans, so it cannot show the result: {error.message}
        </p>
      )}
      {above ? status : null}
      {isPast(outcome) ? null : <Steps source={source} choice={choice} setup={setup} />}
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
    <SetupPage title={TITLE}>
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
