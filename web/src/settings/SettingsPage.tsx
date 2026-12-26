import { useCan, useMe } from "@/access/access";
import { CreateToken } from "@/access/CreateToken";
import { ROLE_LABELS } from "@/access/roles";
import { OwnTokens } from "@/access/TokensTab";
import { useServices } from "@/app/context";
import { useDocumentTitle } from "@/screens/Screen";
import { PasswordSection } from "@/settings/PasswordSection";
import { ProfileSection } from "@/settings/ProfileSection";
import { type SignIn, signInOf } from "@/settings/selfService";

function signInWords(signIn: SignIn): string {
  if (signIn.kind === "local") return " · signs in with a local account";
  if (signIn.kind === "provider") return ` · signs in with ${signIn.provider}`;
  return "";
}

/** Your own display name, password, authenticator and tokens. */
export function SettingsPage() {
  const me = useMe();
  const can = useCan();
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
      <OwnTokens />
      {/* An API token cannot create another token, so only a signed-in person gets the form. */}
      {can("createToken") && me.kind === "user" ? <CreateToken /> : null}
    </div>
  );
}
