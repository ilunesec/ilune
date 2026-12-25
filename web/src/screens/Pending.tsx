import { useIsFetching, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useId } from "react";

import { ApiError, type Me, unwrap } from "@/api/client";
import { useServices } from "@/app/context";
import { Screen } from "@/screens/Screen";
import { useAccountCall } from "@/settings/selfService";
import { AccountMenu } from "@/shell/AccountMenu";

function claimFailure(error: Error): string {
  if (error instanceof ApiError && error.status === 403) {
    return "Ilune did not accept that token. It works once, and only while Ilune has no Administrator.";
  }
  return `The claim failed: ${error.message}`;
}

/**
 * While Ilune has no Administrator, whoever presents the token becomes one. So the field is
 * masked and emptied as soon as a claim is sent. The token is sent with a plain call, because a
 * query mutation would keep it in the mutation cache.
 */
function ClaimForm() {
  const { api } = useServices();
  const queryClient = useQueryClient();
  const claim = useAccountCall();
  const errorId = useId();
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const token = new FormData(form).get("token");
    form.reset();
    if (typeof token !== "string") return;
    void claim.run(async () => {
      unwrap(await api.POST("/bootstrap/claim", { body: { token: token.trim() } }));
      await queryClient.invalidateQueries({ queryKey: ["me"] });
    });
  };
  const failure = claim.state === "failed" ? claim.error : undefined;
  const failed = failure !== undefined;
  return (
    <form className="form" onSubmit={submit}>
      <label>
        Bootstrap token
        <small>
          Printed once by <code>ilune-server bootstrap-token</code>. It is not your password.
        </small>
        {/* one-time-code stops password managers from offering to save the token as a password. */}
        <input
          name="token"
          type="password"
          autoComplete="one-time-code"
          spellCheck={false}
          required
          aria-invalid={failed}
          aria-describedby={failed ? errorId : undefined}
        />
      </label>
      {failed ? (
        <p className="form-error" id={errorId} role="alert">
          {claimFailure(failure)}
        </p>
      ) : null}
      <div>
        <button type="submit" className="btn primary" disabled={claim.state === "pending"}>
          {claim.state === "pending" ? "Claiming…" : "Claim administrator access"}
        </button>
      </div>
    </form>
  );
}

/** Asks again who the person is, so a role given since shows the app without a page reload. */
function ReloadButton() {
  const queryClient = useQueryClient();
  const fetching = useIsFetching({ queryKey: ["me"] }) > 0;
  return (
    <button
      type="button"
      className="btn primary"
      disabled={fetching}
      onClick={() => void queryClient.invalidateQueries({ queryKey: ["me"] })}
    >
      {fetching ? "Reloading…" : "Reload"}
    </button>
  );
}

/**
 * For a signed-in person with no role yet. They see nothing in the inventory, whichever provider
 * they used. The bootstrap claim is offered only while Ilune has no Administrator, so people who
 * arrive later are never asked for a token.
 */
export function Pending({ me }: { me: Me }) {
  const { session } = useServices();
  return (
    <Screen
      title="Waiting for access"
      lede={`You're signed in as ${me.name}, but you don't have a role in Ilune yet, so there is nothing to show you.`}
      tools={<AccountMenu me={me} />}
    >
      <section className="block">
        <h2>Getting a role</h2>
        <p>
          Ask an Ilune Administrator for a role. Tell them you signed in as{" "}
          <strong>{me.name}</strong>; they'll find you among the people waiting for a role.
        </p>
        <p>
          Reload this page once they have given you one. <ReloadButton />
        </p>
        <p>
          Not you?{" "}
          <button type="button" className="btn" onClick={() => void session.signOut()}>
            Sign out
          </button>
        </p>
      </section>
      {me.bootstrap_open === true ? (
        <section className="block">
          <h2>Setting up Ilune for the first time?</h2>
          <p>
            The first Administrator claims access with a one-time bootstrap token. To get one, run{" "}
            <code>ilune-server bootstrap-token</code> where the control plane runs. With Docker
            Compose:{" "}
            <code>
              docker compose -f deploy/compose.yaml exec ilune-server /ilune-server bootstrap-token
            </code>
            .
          </p>
          <ClaimForm />
        </section>
      ) : null}
    </Screen>
  );
}
