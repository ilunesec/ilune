const AUTH_PATHS = new Set(["/auth/callback", "/signed-out"]);

/**
 * The in-app path to return to after signing in. Anything that could leave
 * this origin (`//host`, `/\host`, a full URL) or loop back into sign-in
 * becomes the home page.
 */
export function safeReturnPath(candidate: unknown): string {
  if (typeof candidate !== "string" || !candidate.startsWith("/")) return "/";
  if (candidate.startsWith("//") || candidate.startsWith("/\\")) return "/";
  const path = candidate.split(/[?#]/, 1)[0] ?? "/";
  return AUTH_PATHS.has(path) ? "/" : candidate;
}
