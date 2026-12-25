/**
 * An older control plane does not say how the person signs in. The page then offers no change,
 * because it might send it to the wrong place.
 */
export function UnknownSignIn() {
  return (
    <p className="muted settings-text">
      The control plane did not say how you sign in, so this page cannot change your name, password
      or authenticator. A control plane older than this page leaves it out; updating it brings them
      back.
    </p>
  );
}
