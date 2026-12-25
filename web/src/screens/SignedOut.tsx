import { useServices } from "@/app/context";
import { Screen } from "@/screens/Screen";

export function SignedOut() {
  const { session } = useServices();
  return (
    <Screen
      title="Signed out"
      lede="You have signed out of Ilune and of its sign-in provider on this browser."
      actions={
        <button type="button" className="btn primary" onClick={() => void session.signIn("/")}>
          Sign in
        </button>
      }
    />
  );
}
