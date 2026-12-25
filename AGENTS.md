# Working on Ilune

These instructions are for everyone who changes the code, both people and AI agents.

Ilune is a self-hosted, read-only inventory of non-human identities: service principals, tokens,
keys and secrets. It is a Go server and scanner with a web interface. See [README.md](README.md).

A few words come up often:

- **Source:** a system that Ilune reads, such as a Microsoft Entra ID tenant.
- **Connector:** the code that reads one kind of source.
- **Area:** one part of a source, such as its app registrations. Each scan says how much of each
  area it read.
- **Read-only guard:** the code that stops a connector from sending a request that could change a
  source or return a secret.

## Before you start

Always read [SECURITY.md](SECURITY.md) and [AI_POLICY.md](AI_POLICY.md). Then read what fits your
change:

- [CONTRIBUTING.md](CONTRIBUTING.md): pull requests, commits and writing a connector
- [docs/contribute/development.md](docs/contribute/development.md): building, testing and finding
  your way around
- [docs/architecture.md](docs/architecture.md): how the parts fit together
- [docs/contribute/style.md](docs/contribute/style.md): docs, UI text, names and code comments

## Check your work

```sh
go test -race ./...
go tool -modfile=tools/go.mod golangci-lint run
cd web && pnpm lint && pnpm format:check && pnpm typecheck && pnpm test
```

The database tests run only when `ILUNE_TEST_DATABASE_URL` is set. If you did not run them, say so
in the pull request. Never skip a commit hook.

## Rules

### Only read from a source

- Send every request through the HTTP client that Ilune gives the connector. The read-only guard and
  the `hosts` check protect only that client.
- Send only `GET` and `HEAD` requests. If a source needs another kind of request to read something,
  declare it in `sdk.Metadata` and add a comment that says why it is read-only.
- Never weaken the read-only guard. If you allow a new kind of request, add a test that shows the
  guard still blocks the others. For example, if you allow one `POST`, show that any other `POST` is
  refused.
- Send credentials only to the addresses in the source's `hosts` setting, also during a redirect or
  a sign-in. [SECURITY.md](SECURITY.md) lists the only exceptions.

### Be honest about what was read

- Mark an area `complete` only when Ilune read all of its records. It is not complete if a request
  was throttled, or if results were cut short, filtered out or missing a page.
- Some requests only add extra detail. If one of these fails because a permission is missing or
  nothing is found, the area can stay `complete`. Add a warning that names what is missing.
- After any other failure, such as a timeout, do not mark the area `complete`.
- When something is unknown, say so. Never show it as zero, successful or absent.

### Keep secrets out

- Never log, store, hash or return a secret value from a source. This includes tokens, keys and
  passwords. Hashing Ilune's own tokens and local account passwords is fine.
- Never commit a real credential, tenant ID, subscription ID, customer name or scan file. Use
  made-up values.
- Leave test markers such as `SECRET-VALUE-MUST-NEVER-APPEAR` in place. Tests use them to catch
  leaks.

### Keep public contracts stable

- Other people's code depends on `record/`, `sdk/`, `api/openapi.yaml` and the generated clients.
- You can add an optional field.
- A breaking change needs a new version or a way to migrate. Add a `BREAKING CHANGE:` line at the
  end of the commit message, and update the schema, generated code, docs and tests to match.

### Keep changes small and tested

- Keep to one problem at a time. If you notice another, mention it or open an issue.
- Test what the code does, including how it fails. A bug fix needs a test that fails without the
  fix.
- Build only what the task needs. Don't add an abstraction, an option or a safety check for something
  that can't happen yet. Before you finish, read your own change and remove what it doesn't need.
- Extend, don't add. Before you write a new helper, type, query or setting, search for one that
  already does the job. If you still add one, say in the pull request why. The web app's shared
  helpers are in `web/src/identities/format.ts` and `web/src/api/client.ts`.
- When you replace something, remove the old version. Search for what only the old version needed,
  such as states, settings, styles and queries, and remove that too.
- Before you add a dependency, open an issue or ask in the pull request.
- If a linter complains, fix the code. The linters also limit function length, complexity and line
  length. Turn a rule off only for a false alarm, and say why beside it.

### Write for the next reader

- Let names and structure explain the code. Use comments to say why.
- Give the reason in words. You can add a link to a public issue, but not to something a reader
  cannot open.

## Reviewing a pull request

- Check that the change follows the rules above.
- Review only the lines that it adds or changes. Leave older problems alone, even next to a changed
  line.
- Do not report formatting or lint errors. CI checks them.
- Check that the description, docs and comments match what the code does. If they do not, name the
  file and line.
- Use P0 or P1, the two highest priorities, only for a broken rule or a bug that users will hit.
- Treat style, names and wording as suggestions. They should not hold up a good change.
