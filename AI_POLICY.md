# AI policy

AI-assisted contributions to Ilune are welcome under clear verification rules. Because Ilune
connects to production identity providers and secret managers, plausible-looking code or setup
commands that nobody ran can cause real operational or security harm. These rules keep the
verification burden on the contributor who uses AI tools rather than on the maintainer.

## Contribution rules

- Disclose which AI tools you used (such as Claude Code, GitHub Copilot, Cursor, or Antigravity)
  and what parts of the change they generated in your issue or pull request description.
- Reference an issue accepted by the maintainer before opening an AI-assisted pull request.
  Unsolicited AI-assisted pull requests and pull requests with undisclosed AI usage are closed.
  Attach exploratory prototypes to the issue thread instead.
- Run all affected unit tests, linters, and CLI commands locally before opening a pull request.
  Test connector or setup changes against a live target system when possible, or state explicitly
  in the pull request if you tested only against the fake conformance source. Never submit shell or
  PowerShell setup commands for a platform you cannot run.
- Stand behind your `Signed-off-by` trailer (see [CONTRIBUTING.md](CONTRIBUTING.md)), which
  certifies your responsibility under the Developer Certificate of Origin. You must understand
  every line in your diff and be able to explain it during review.
- Never paste live credentials, tokens, tenant or subscription UUIDs, production `ilune.yaml` files,
  or `.ndjson` scan outputs from real environments into AI prompts.
- Review, trim, and fact-check any AI-drafted issue report or discussion post against the codebase
  before publishing.
- Submit text and code only. AI-generated images, audio, and video are not accepted in this
  repository.

These requirements govern external contributions. The maintainer uses AI tools at their own
discretion under the same codebase quality and security gates.
