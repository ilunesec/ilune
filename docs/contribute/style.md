# Style guide

This guide defines the writing standards for text that Ilune publishes:

- `README.md`, `PRODUCT.md`, and contributor files at the repository root
- Documentation pages under `docs/`
- User interface text in the web app and command help in the `ilune` CLI
- Code comments

## Base style

Ilune follows the
[Red Hat supplementary style guide](https://redhat-documentation.github.io/supplementary-style-guide/)
and the IBM Style Guide that it builds on. This page lists only Ilune's own conventions and the
places where Ilune differs from those guides. When sources disagree, resolve them in this order:

1. This page
2. The Red Hat supplementary style guide
3. The IBM Style Guide

The following parts of the Red Hat guide do not apply to Ilune:

- AsciiDoc markup, such as attributes, callouts, and `{nbsp}`. Ilune uses Markdown with Zensical
  admonitions such as `!!! note` and `!!! warning` (and GitHub alert blocks such as `> [!WARNING]`
  in `README.md`).
- Red Hat product names, support levels, Knowledgebase and Customer Portal links, and Jira
  references in release notes.
- The rule against mentioning cost. Ilune is free and open source software, and documentation can
  state that directly.

## Page structure

Structure each documentation page around one primary purpose, following Red Hat modular
documentation conventions:

- **Concept and overview pages** (`index.md`, `architecture.md`, `concepts/`): open immediately
  under the H1 heading with a short abstract that defines what the subject is and why it matters
  operationally. Do not write startup-style problem pitches, hypothetical parables, or sales copy.
  Keep conceptual explanations vendor-neutral where a behavior applies across integrations, and
  isolate current-release integration support to one section or table.
- **Procedure pages** (`get-started/`, `connect/`, `operate/`, `sign-in/`): state what the task
  accomplishes, list **Prerequisites** (`What you need`), give numbered steps in chronological
  order, and show how to verify the result. Keep one primary action per step. Place migration edge
  cases, sizing tables, and troubleshooting at the end of the page rather than interrupting Step 1.
- **Reference pages** (`reference/cli.md`, `concepts/glossary.md`): present structured tables,
  flags, schemas, and definitions with minimal prose.

## Check your writing

No tool checks the writing. Read your text aloud, or ask someone who did not write it to read it. If
a rule on this page makes a sentence harder to read, keep the natural sentence.

## Voice and tone

- Write clear, direct technical English for readers who know their own infrastructure (directories,
  cloud accounts, clusters, CI pipelines) and are learning Ilune.
- Prefer the active voice and present tense, especially in procedural steps. Use the passive voice
  when the object acted on is the natural focus of the sentence (for example, *"Secret values are
  discarded unread"*) or to avoid starting every sentence in a paragraph with *"Ilune"*.
- Address the reader as "you" in instructions. Refer to the product as "Ilune", never "we" or "our".
- In procedural steps, state what the reader does first, then state what Ilune prints, stores, or
  displays.
- Use exact systems and security verbs: workloads and credentials *authenticate* (people *sign
  in*), tokens and schemas are *validated*, credentials are *rotated*, and scan coverage is
  *reconciled*. Do not replace standard technical verbs with vague conversational ones (*talk*,
  *point out*, *check*).
- State capabilities by naming concrete mechanisms, data relationships, and standards (such as
  OWASP Non-Human Identities Top 10 and OCSF), never marketing superlatives or future promises.
- Use contractions where they sound natural, such as `don't` and `isn't`. Write `do not` in full
  in a warning, where the reader must not miss the `not`.
- Do not compare Ilune with competing products or comment on competitors' pricing.

| Avoid | Write |
| --- | --- |
| The token will be validated by the server. | The control plane validates the token. |
| Simply run the scan and Ilune will seamlessly handle the rest. | Run `ilune scan --upload` to scan the source and upload the record stream. |
| We recommend rotating the secret. | Rotate the client secret before it expires. |
| Privileged access that nothing uses. | Unused privileged permissions, or privileged identities with no activity in 90 days. |

## Avoiding AI writing patterns

Look for buzzwords such as *delve*, *leverage*, *tapestry*, and *underscoring*, and for these
habits:

- Avoid aphoristic hooks and dramatic micro-closers such as *"Easy to create, easy to forget"* or
  *"The work ships, and the identity stays."* State operational facts plainly.
- Do not start every item in an ordinary bulleted list with a bold summary label (such as `-
  **Honest coverage:** Ilune tracks...`). Lead list items directly with parallel verbs or nouns,
  and reserve boldface for UI labels.
- Vary sentence and paragraph length naturally. Do not make every paragraph three sentences of
  equal length, and do not turn every two-sentence explanation into a bulleted list.
- Avoid negative parallelisms such as *"Ilune is not just an inventory; it is..."* State what Ilune
  does directly.

## Grammar and mechanics

### US spelling

Use US English spelling: `organization`, `license`, `behavior`, `canceled`, `judgment`,
`authorized`. Preserve exact upstream spelling for proper nouns and filenames, such as the
`LICENSE` file.

### Punctuation

- Use the Oxford comma in series of three or more items: *"secrets, keys, and certificates"*.
- Use *"such as"* for examples and *"that is"* for restatements, not *"e.g."* or *"i.e."*.
- Do not use em dashes in prose. Use commas, parentheses, or separate sentences instead.
- Use a colon to introduce a list, a code block, a table, or a formal specification, not as a
  substitute for a period or conjunction between two independent sentences. Where the second clause
  gives a reason or consequence, start a new sentence or use *because* or *so*.
- Use a semicolon only in a list whose items contain internal commas, or with a conjunctive adverb
  such as `; however,`. Elsewhere, write two sentences.

| Avoid | Write |
| --- | --- |
| Ilune is read-only by design: it never changes anything in the systems it scans. | Ilune is read-only by design and never modifies the systems it scans. |
| Keep `deploy/.env`: it is the only copy of the passwords. | Keep `deploy/.env` safe because it holds the only copy of the database passwords. |

### Headings

- Use sentence case: *"Add the source to `ilune.yaml`"*. Preserve capitalization for proper nouns
  and acronyms: *"Microsoft Entra ID"*, *"HashiCorp Vault"*, *"OIDC"*.
- Start procedural task headings with an imperative verb: *"Rotate the credential"*, *"Remove
  Ilune's access"*.
- Use one H1 per page, matching the link text that other pages use to refer to it. Do not stack an
  H2 immediately beneath an H1 without introductory text between them.

### Numbers and percentages

- Spell out cardinal numbers one through nine in prose (*"three roles"*). Use digits for 10 and
  above.
- Always use digits with units, time durations, limits, percentages, versions, and ports: *"15
  minutes"*, *"90 days"*, *"at least 20 records"*, *"25%"*, *"Go 1.26"*, *"port 8080"*.
- Format dates as *"18 November 2026"*.

### Code, UI labels, and lists

- Put everything a reader types or reads literally in backticks: commands (`ilune scan`), flags
  (`--override-deletion-threshold`), configuration keys (`tenant_id`), literal statuses and enum
  values (`complete`, `unverified`), environment variables (`ILUNE_TOKEN`), and file paths
  (`deploy/compose.yaml`).
- Put exact on-screen UI text in bold: **Authorization Code**, **Scanner & Sources**, **Tokens**.
  Do not use boldface for general emphasis or decorative bullet headers.
- Specify a language identifier on every fenced code block: `sh`, `yaml`, `json`, `go`, `hcl`,
  `mermaid`, or `text` (for CLI output and ASCII diagrams).
- Write copy-runnable commands: omit `$` prompts, and put one command per line rather than chaining
  unrelated commands with `&&`.
- Format placeholders in lowercase angle brackets with `_` between words
  (`connectors/<connector_name>/`) and explain each placeholder in the surrounding text.
- In examples, use reserved domains (`example.com`, `example.test`), fictional organization names
  such as Contoso, and all-zero UUIDs (`00000000-0000-0000-0000-000000000000`). Never use real
  tenant IDs, account IDs, or domains.
- Wrap Markdown prose at 100 characters. Tables, URLs, and code blocks can exceed 100 characters.

### Links

- Make link text descriptive of the destination, such as *"see [Install](../get-started/install.md)"*,
  rather than generic labels such as `` `[here]` ``.
- Link to other documentation pages by using relative paths.

## Clarity

- Keep sentences focused on one main idea, while varying sentence length so prose reads smoothly
  aloud. Split sentences that chain three or more clauses.
- Define Ilune-specific terms on first use, or link to their entry in the
  [Glossary](../concepts/glossary.md).
- Provide a complete, copyable configuration snippet for every object the reader must configure,
  such as an `ilune.yaml` source entry or an IAM policy.
- State limitations explicitly: describe what Ilune does not read or do, and what state the reader
  sees as a result. If a page has multiple limitations, group them under a dedicated `##
  Limitations` heading.
- Never represent an unknown or unread state as zero, healthy, or absent.

| Avoid | Write |
| --- | --- |
| Ilune handles partial scans gracefully. | Records in an area that was not read completely remain `present` and are marked `unverified`. |
| Configure the source as appropriate. | Add the source entry to `ilune.yaml`, as shown in the following example. |

## Vocabulary

Use consistent terms from the [Glossary](../concepts/glossary.md), which aligns with the OWASP
Non-Human Identities Top 10, OCSF, and cloud IAM terminology.

When naming **Ilune's own concepts**, use the term in the left column rather than the alternatives
on the right:

| Ilune term | Avoid for this Ilune concept |
| --- | --- |
| non-human identity (NHI) | machine identity, bot |
| integration | connector, in user docs (`connector` refers to the Go package under `connectors/`) |
| source | target, connection |
| area | coverage unit (except when quoting CLI help) or `unit` (except when quoting the API) |
| scanner | agent, collector |
| scan, run | sync |
| scanner token | upload token |
| API token | access key, service token |
| control plane | backend |
| deletion threshold | safety limit |
| `absent` (record state) | deleted, removed (Ilune cannot tell whether an absent object was deleted or hidden) |
| `orphaned` (finding) | ownerless, abandoned |
| `stale` (finding) | dormant |
| `privileged` (attribute) | admin, powerful, high-risk |

Standard cloud, directory, and CI terms remain valid when referring to external systems or general
concepts, such as *service account*, *storage account*, *AWS account*, *OAuth scope*, *management
group scope*, *CI job*, *AI agent*, *deleted user account*, or *unused permissions*.

Avoid these filler and marketing words everywhere:

- `"simply"`, `"just"`, `"easily"`, `"obviously"`: dismissive when a reader hits an error.
- `"seamless"`, `"robust"`, `"powerful"`, `"comprehensive"`, `"elegant"`, `"best-in-class"`:
  marketing fluff; state what the feature actually does instead.
- `"critical"`, `"crucial"`, `"essential"`, `"significant"` to describe severity or importance:
  Ilune's severities are `high`, `medium`, and `low`. Name the severity or state the failure impact.
- `"please"`, `"leverage"`, `"utilize"`: write `"use"` (or omit `"please"` in instructions).
- `"upload token"`: always write `"scanner token"`.

## No internal references

Every published file and code comment must stand on its own for an external reader. Never cite
sources that an external contributor cannot open:

- Private issue trackers or repositories
- Specification or decision-log IDs (such as `REQ-12` or `D130`)
- Chat transcripts or internal discussion links

State the rule and its rationale directly. A link to a public GitHub issue in this repository can
supplement the explanation, never replace it. In the pre-commit hook and CI,
`tools/check-private-refs.sh` refuses the IDs and bare issue numbers. Check for the rest yourself.

| Avoid | Write |
| --- | --- |
| Areas are held back per REQ-12 (see D130). | Ilune holds back reconciliation for an area when a scan would mark every existing record absent, or would mark at least 20 records (and more than 25% of the area) absent. |
| Coverage units are not reported as areas (see the design chat). | The web app calls a coverage unit an area, while the API retains the field name `unit`. |

## Naming and comments in code

These are guidelines. Do what makes the code easiest to understand. A good change will not be turned
down over a name or a comment.

Let clear names and simple structure explain the code. Add a comment for what the code cannot show.

### Names

- Call a thing what it is. Use nouns for types and values, and verbs for functions.
- Use only abbreviations that are widely known, such as `ID` or `URL`, or common in Go, such as
  `ctx` and `err`.
- Match the length of a name to where it is used. `i` is fine inside a three-line loop, but not for
  a variable that the whole package uses.
- Do not repeat the package name. In package `reports`, write `reports.Write`, not
  `reports.WriteReport`.
- Show the unit in the name or the type, such as `ageDays` or a `time.Duration`.

If a name needs a comment to explain it, try a clearer name first.

### When to write a comment

Write a comment when someone could otherwise make a wrong change. For example, explain:

- why the code works this way, when there seems to be a simpler way
- a limit that comes from another system, such as an API that returns its results in pages
- a security check, and what would go wrong without it
- what the caller must do first
- what the caller can rely on

A comment is usually not needed when it:

- repeats the code
- describes a past change, with words such as "now also" or "used to"
- holds old code that you have commented out

Git keeps the history.

### How to write it

- Use full sentences and plain words. One or two lines are usually enough. Put longer explanations
  in `docs/architecture.md`.
- Do not claim more than the code does. For example, do not say that a function signs someone out if
  they stay signed in until their token expires.
- Give the reason in the comment itself, so that a reader does not have to look it up. You can add a
  link to a public issue beside it.
- Start a Go doc comment with the name it describes. For a function, say what it does for the code
  that calls it, not how it works inside.
- Update the comment in the same commit as the code.
- Prefer an issue to a `TODO`, because issues are easier to find. If you leave a `TODO`, say what is
  missing.

| Avoid | Write |
| --- | --- |
| `// Set complete to false.` | `// A rate-limited response leaves pages out, so the results are not complete.` |
| `// Retries of a call to the control plane (#172).` | `// A restart or a proxy can drop a request, so retry a failed call.` |
| `// checkData checks the data.` | No comment. Give the function a name that says what it checks, such as `checkCoverage`. |

Many of these ideas come from
[Coding and Comment Style](https://mitcommlab.mit.edu/broad/commkit/coding-and-comment-style/) by the
Broad Research Communication Lab. To format your code, use the commands in
[Development](development.md).
