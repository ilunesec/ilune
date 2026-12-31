import { Link, useSearchParams, useLocation } from "react-router";

import type { components } from "@/api/schema";
import { useAddSourceToScanner, useAddingSource } from "@/scans/queries";
import { ExistingSteps } from "@/setup/ExistingSteps";
import { Credential, Places, type Setup } from "@/setup/NewScanner";
import { isGuid } from "@/setup/rules";
import type { Scanner } from "@/sources/queries";

type Source = components["schemas"]["Source"];

/** Puts the source on the scanner's list, and keeps in the address that this page did. */
function AddButton({ source, scanner }: { source: Source; scanner: Scanner }) {
  const add = useAddSourceToScanner(scanner.id);
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const press = () =>
    add.mutate(source.id, {
      onSuccess: ({ after }) => {
        const next = new URLSearchParams(params);
        next.set("existing", scanner.id);
        next.set("after", after);
        setParams(next, { replace: true, state });
      },
    });
  // The API saves no scanner without an environment.
  const unsaveable = !scanner.environment;
  return (
    <>
      <span className="inline">
        <button
          type="button"
          className="btn primary"
          disabled={unsaveable || add.isPending}
          onClick={press}
        >
          Add to the scanner&apos;s list
        </button>
      </span>
      {unsaveable ? (
        <p className="note">
          Choose this scanner&apos;s environment on{" "}
          <Link to={`/scanners/${scanner.id}`}>its page</Link> first.
        </p>
      ) : null}
      {add.isError ? (
        <p className="form-error" role="alert">
          Not added: {add.error.message}
        </p>
      ) : null}
    </>
  );
}

/** The button, or once the source is on the list, what to change on the scanner. */
function Listed(props: Parameters<typeof AddToScanner>[0] & { listed: boolean }) {
  const { source, scanner, setup, added, listed } = props;
  const id = setup.clientId.trim();
  if (!added && !listed) return <AddButton source={source} scanner={scanner} />;
  return (
    <>
      <p className="note">
        <strong>{scanner.name}</strong>{" "}
        {added
          ? "already has its token, so you do not need a new one. Ilune now lets it read this " +
            "source."
          : "has this source on its list already."}
      </p>
      {isGuid(id) ? (
        <ExistingSteps
          source={source}
          scanner={scanner}
          place={setup.place}
          method={setup.method}
          clientId={id}
        />
      ) : (
        <p className="note">Enter the application (client) ID to get the source&apos;s entry.</p>
      )}
    </>
  );
}

/** A scanner that exists: where it runs, the source on its list, and what to change there. */
export function AddToScanner(props: {
  source: Source;
  scanner: Scanner;
  setup: Setup;
  /** Whether this page has just added the source. */
  added: boolean;
}) {
  const { source, scanner, setup } = props;
  const listed = scanner.sources.some((one) => one.id === source.id);
  const adding = useAddingSource();
  return (
    <>
      {setup.asked ? (
        <Credential
          integration={source.integration}
          method={setup.method}
          onMethod={setup.setMethod}
          clientId={setup.clientId}
          onClientId={setup.setClientId}
        />
      ) : null}
      <Places
        legend="Where does this scanner run?"
        integration={source.integration}
        federated={setup.federated}
        place={setup.place}
        locked={adding}
        onChange={setup.pick}
      />
      <Listed {...props} listed={listed} />
    </>
  );
}
