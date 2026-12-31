import { useState } from "react";
import { useParams, useSearchParams } from "react-router";

import type { components } from "@/api/schema";
import { useAddScanner } from "@/scans/queries";
import { AddToScanner } from "@/setup/AddToScanner";
import { NewScanner } from "@/setup/NewScanner";
import { SetupPage } from "@/setup/SetupPage";
import { type Scanner, useScanners, useSource } from "@/sources/queries";

type Source = components["schemas"]["Source"];

/** What the setup form hands over. The control plane stores neither. */
export interface ConnectState {
  method: string;
  clientId: string;
}

const NEW = "new";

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

function Choice({ source, scanners }: { source: Source; scanners: Scanner[] }) {
  const [picked, setPicked] = useState<string | undefined>(undefined);
  const active = scanners.filter((scanner) => scanner.retired_at === undefined);
  const { add, created, settled } = useNewScanner(active);
  const choice = choiceOf(picked, active);
  const scanner = settled ? undefined : active.find((one) => one.id === choice);
  const own = add.data?.scanner.id ?? created?.id;
  return (
    <>
      {settled || active.length === 0 ? null : (
        <Which scanners={active} picked={choice} locked={add.isPending} onPick={setPicked} />
      )}
      {scanner === undefined ? (
        <NewScanner
          source={source}
          add={add}
          existing={created}
          ranBefore={active.some((one) => one.id !== own)}
        />
      ) : (
        <AddToScanner key={scanner.id} source={source} scanner={scanner} />
      )}
    </>
  );
}

function Connect({ id }: { id: string }) {
  const source = useSource(id);
  const scanners = useScanners();
  const failed = source.isError ? source : scanners.isError ? scanners : undefined;
  if (source.data !== undefined && scanners.data !== undefined) {
    return <Choice source={source.data} scanners={scanners.data} />;
  }
  if (failed !== undefined) {
    return (
      <p className="problem" role="alert">
        Ilune could not load the {failed === source ? "source" : "scanners"}: {failed.error.message}
      </p>
    );
  }
  return <p className="nogap">Loading…</p>;
}

/** Connects a scanner to a source that was just set up. */
export function ConnectPage() {
  const { id = "" } = useParams();
  return (
    <SetupPage title="Connect a scanner">
      <Connect key={id} id={id} />
    </SetupPage>
  );
}
