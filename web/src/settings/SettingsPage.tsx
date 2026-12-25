import { Link } from "react-router";

import { useCan, useMe } from "@/access/access";
import { ROLE_LABELS } from "@/access/roles";
import { useServices } from "@/app/context";
import { useDocumentTitle } from "@/screens/Screen";
import { PasswordSection } from "@/settings/PasswordSection";
import { ProfileSection } from "@/settings/ProfileSection";
import { type SignIn, signInOf } from "@/settings/selfService";

function TokensSection() {
  const can = useCan();
  return (
    <section className="block" aria-labelledby="tokens-h">
      <h2 id="tokens-h">Your API tokens</h2>
      {can("createToken") ? (
        <p className="settings-text">
          For scripts that call Ilune&apos;s API, such as a report export. Create and revoke yours
          on the <Link to="/access/tokens">Tokens tab of User management</Link>.
        </p>
      ) : (
        <p className="muted settings-text">Creating API tokens needs the Operator role.</p>
      )}
    </section>
  );
}

function signInWords(signIn: SignIn): string {
  if (signIn.kind === "local") return " · signs in with a local account";
  if (signIn.kind === "provider") return ` · signs in with ${signIn.provider}`;
  return "";
}

/** Your own display name, password and authenticator. */
export function SettingsPage() {
  const me = useMe();
  const { session } = useServices();
  const signIn = signInOf(me);
  useDocumentTitle("Your settings");
  const role = me.role === undefined ? "Waiting for a role" : ROLE_LABELS[me.role];
  return (
    <div className="page settings">
      <div className="page-head">
        <div>
          <h1>Your settings</h1>
          <p className="lede">
            {me.name} · {role}
            {signInWords(signIn)}
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void session.signOut()}>
          Sign out
        </button>
      </div>
      <div className="settings-grid">
        <ProfileSection signIn={signIn} />
        <PasswordSection signIn={signIn} />
      </div>
      <TokensSection />
    </div>
  );
}
