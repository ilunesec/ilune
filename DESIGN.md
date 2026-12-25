---
name: Ilune
description: A survey sheet of non-human identities in navy and gold, light by default with a dark theme of the same sheet.
colors:
  paper: "#f7f5ef"
  sheet: "#ffffff"
  ink: "#0b1220"
  ink-2: "#4a5163"
  structure: "#1c2b4a"
  rule: "#d9d5ca"
  rule-soft: "#ece9e0"
  edge: "#8f8d85"
  row-hover: "#f2efe6"
  active: "#7a4f00"
  active-wash: "#fff1c7"
  high: "#b42318"
  medium: "#c87507"
  medium-ink: "#b54708"
  low: "#5b6475"
  stipple: "#a7a294"
  band: "#efebdf"
  band-rule: "#e0dbcc"
  band-stipple: "#8f8a7b"
  top: "#0b1220"
  top-ink: "#ffffff"
  top-ink-2: "#b8bfcc"
  top-rule: "#26314a"
  top-edge: "#6b7590"
  brand-gold: "#ffbe24"
  chart-good: "#13866f"
  chart-good-ink: "#117b66"
  chart-warn: "#c87507"
  chart-bad: "#c0392b"
  dark-paper: "#0b1220"
  dark-sheet: "#111a2c"
  dark-ink: "#e8eaf0"
  dark-ink-2: "#a3aabb"
  dark-structure: "#c9d3ea"
  dark-rule: "#26314a"
  dark-rule-soft: "#1a2438"
  dark-edge: "#5e6779"
  dark-row-hover: "#152038"
  dark-active: "#ffbe24"
  dark-active-wash: "#3a2f0f"
  dark-high: "#f07167"
  dark-medium: "#fb8c3c"
  dark-medium-ink: "#fb8c3c"
  dark-low: "#a0a7b6"
  dark-stipple: "#4b5670"
  dark-band: "#111a2c"
  dark-band-rule: "#26314a"
  dark-band-stipple: "#5d6884"
  dark-top: "#070c16"
  dark-top-ink-2: "#a3aabb"
  dark-top-rule: "#1f2940"
  dark-top-edge: "#5e6779"
  dark-chart-good: "#2fb8b0"
  dark-chart-good-ink: "#2fb8b0"
  dark-chart-warn: "#fb8c3c"
  dark-chart-bad: "#f07167"
typography:
  body:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.45
  page-title:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "30px"
    fontWeight: 600
    lineHeight: 1.15
    letterSpacing: "-0.01em"
  total:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "44px"
    fontWeight: 600
    lineHeight: 1
    letterSpacing: "-0.02em"
  caps-label:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "11.5px"
    fontWeight: 600
    letterSpacing: "0.12em"
  wordmark:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "23px"
    fontWeight: 700
    letterSpacing: "-0.035em"
  code:
    fontFamily: "IBM Plex Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "13.5px"
rounded:
  control: "3px"
  card: "6px"
  pill: "9px"
spacing:
  page: "28px"
  page-narrow: "16px"
  section: "18px"
  row: "7px"
  control-height: "38px"
components:
  button:
    backgroundColor: "{colors.sheet}"
    textColor: "{colors.ink}"
    borderColor: "{colors.edge}"
    rounded: "{rounded.control}"
    padding: "5px 12px"
  button-primary:
    backgroundColor: "{colors.structure}"
    textColor: "{colors.sheet}"
    rounded: "{rounded.control}"
  input:
    backgroundColor: "{colors.sheet}"
    borderColor: "{colors.edge}"
    rounded: "{rounded.control}"
    height: "{spacing.control-height}"
  header:
    backgroundColor: "{colors.top}"
    textColor: "{colors.top-ink}"
  overview-card:
    backgroundColor: "{colors.sheet}"
    rounded: "{rounded.card}"
    padding: "12px 14px"
  legend-key-selected:
    backgroundColor: "{colors.active-wash}"
    textColor: "{colors.ink}"
  graph-box:
    backgroundColor: "{colors.paper}"
    rounded: "{rounded.card}"
    padding: "8px 10px"
  graph-record:
    backgroundColor: "{colors.sheet}"
    rounded: "{rounded.card}"
    padding: "12px"
---

## Overview

Ilune reads as a surveyed sheet: each source is a sheet, the Identities list is its gazetteer, and
every area is marked read or not read, never implied. The background is a warm neutral paper with
navy ink and a navy header that carries the brand mark. Gold, the brand's color, marks whatever is
selected or active. Severity is the only other loud color, and it always has a word and a mark
beside it. The mode is Operate: people scan, filter and drill in. Because a person makes every
change, such as setting a filter or assigning an owner, the page does not move or change on a timer.
Data reloads when the person acts, asks for it or returns to the page.

The approved reference is the v1 mockup (`.impeccable/mocks/v1-web-ui-mockup.html`, version 31
and later, approved on 13 November 2026). Where this file and the mockup disagree, ask a maintainer
before you build.

## Brand

- The mark is Ilune's three-ray symbol in gold (`brand-gold`), as drawn in
  `web/src/shell/icons.tsx`. Its geometry is fixed: three rays aimed at one focus, each stroke 19
  units wide. Do not redraw it.
- The header shows the symbol and the word `ilune`, set as live text in the UI face (`wordmark`),
  so the word always matches the interface.
- Where the symbol is shown without the word (the sign-in pages, the favicon and app icons), center
  it on its outline, not its outer box: the rays meet at the lower right, and a mark centered on its
  box looks low and right.
- The favicon is the symbol on a navy tile.

## Colors

- **Paper** and **sheet** carry the page and its panels. **Ink** and **ink-2** carry text.
- **Structure** (navy) draws the frame: headings, table rules, the record's own box and primary
  buttons.
- The **header** (`top`) is navy in both themes, with white ink and a gold underline under the
  current page.
- **Active** is gold: focus, links, the selected filter and traced paths. In light it is a dark
  gold (`active`, 5.4:1 on paper) on a pale gold wash. In dark it is the brand gold. Do not use it
  for decoration.
- **Severity:** high is red with a triangle, medium is orange with a diamond (its text uses
  `medium-ink`) and low is slate with a circle. Every severity shows its word as well. Medium is
  orange, not ochre, so a gold selection never reads as a warning.
- **Edge** is the border of anything you click or type into that has a border, such as inputs,
  selects and buttons. It meets 3:1 against its background (WCAG 1.4.11). Borderless controls, such
  as legend keys, show their state with the active color instead. **Rule** and **rule-soft** are
  decorative lines between rows and panels and stay light.
- **Stipple** marks what was not read or not measured: dotted area cells and dashed boxes. It is
  never colored and always has words beside it, so it can be below 3:1.
- **Band** is the sheet index behind the total and the source tiles, and the title block behind
  a screen's heading.
- **Charts** use good (green), warn (orange) and bad (red). Text in the good color uses
  `chart-good-ink` (`dark-chart-good-ink` in dark, 7.1:1 on the dark sheet).
- The dark theme is the same sheet at night. In the web app the person chooses it
  (`data-theme="dark"`), and each `dark-*` value replaces its light partner. The sign-in pages
  follow the browser's light or dark setting.
- Every text pair is at least 4.5:1, and every control edge, focus ring and severity mark at least
  3:1, in both themes. axe-core checked this on every page of the mockup.

## Typography

Ilune uses IBM Plex Sans throughout and IBM Plex Mono for code, IDs and keys. The web app serves
both from `web/src/fonts` (Latin and Latin Extended subsets, SIL Open Font License 1.1), never
from a font host. The sign-in pages carry a smaller set of their own. Plex keeps I, l and 1
apart, and O and 0, which matters for generated names and IDs. The body sets
`font-size-adjust: 0.486`, which makes the sizes below render as approved.

- Body text is 15px with a 1.45 line height.
- A record's title is 30px semibold (`page-title`); the other pages' titles are 28px, and a
  screen's title block 32px.
- The sheet total is 44px.
- Section and column labels are spaced small caps (`caps-label`).
- The body sets tabular figures (`font-variant-numeric: tabular-nums`), so numbers in tables,
  counts, totals and dates line up.
- Use monospace only for real identifiers.

## Layout

- The Identities list has the band (the total and one tile per source) across the top, the
  legend in a 284px column on the left and the table on the right. Below 1000px the band stacks,
  and the legend opens from a **Legend and filters** button.
- The legend's **Sources** group has one key per source, with its source mark. The separate
  **Kind of record** group has two keys, **Identities** and **Secrets and keys in a store**.
- A record's page has crumbs, the title with its severity, one line naming its type and source,
  then tabs. The open tab is part of the address (`/identities/<id>?tab=history`); another record
  opens on **Overview**. The **Overview** tab is a row of four cards, then labeled bands with
  the label in a 200px column.
- The sign-in pages (sign in, password, authenticator setup, one-time code and sign-in errors)
  center one column in the viewport below the header: the symbol, a heading, then the form or
  the message.
- The web app's screens outside its pages show the header, then a title block on the band. The
  screens are **Ilune could not start**, **Waiting for access**, **Signed out**, **Ilune refused the
  sign-in**, **Sign-in did not finish**, **Ilune is not answering** and **The sign-in provider is
  not answering**. The block shows the heading and what happened, with the way out in the block or
  below it. A short wait, such as loading or signing in, shows one status line instead. A missing
  page shows **Page not found** inside the app.
- A rule with 18px above it separates bands, and a soft rule separates facts within a band.
- Form fields in a row align to the top and share one height (38px).
- Content is at most 1280px wide. Page padding is 28px, and 16px below 900px.

## Elevation & Depth

Flat by default. Depth is used only where something floats above the page: the graph's details
drawer, a graph in full screen and the account menu carry a soft offset shadow. Cards and tables
use rules, not shadows.

## Shapes

Controls and inputs have 3px corners; cards, graph boxes and panels 6px. Flags on graph boxes are
9px pills. The record's box in a graph has a 2px structure border. A dashed border means missing
or not recorded. A 3px inset bar on the left marks a box with a finding.

## Components

- **Legend key:** a label and a count. The whole key is the filter. It has no border. A selected
  key takes the active wash and a 2px inset bar in the active color (6.3:1 on the wash in light,
  7.9:1 in dark), which is what marks its state. A key with no matches dims but stays
  selectable.
- **Sentence:** restates the active filters in words above the table, each filter in the active
  color.
- **Severity label:** a mark and a word, never color alone.
- **Source mark:** the integration's logo beside its name, unmodified, with the owner's dark-theme
  version where there is one. The logos come from theSVG, and Entra ID's from Wikimedia Commons.
  `web/src/logos/SOURCES.txt` records where each came from and its license. An integration without
  a logo shows Ilune's neutral mark: a drawing or a two-letter monogram in the ink color. Every
  mark goes through one component (`SourceMark`), so any logo can switch to the neutral mark in
  one place.
- **Overview card:** an icon tile, a value and a label. The value turns red or orange only for a
  real finding.
- **Access graph:** columns of boxes joined by wires, one arrowhead per wire, pointing from who
  acts to what it acts on. For an identity, owners and credentials point in and grants point out.
  For a stored entry or a resource, everything points in. Hover or focus traces a path; selecting
  a box opens its details.
- **Owner picker:** choose from the people the sources name, then **Assign**. The picker leaves
  out current owners and disabled accounts. With nobody to choose, it says to add the owner in the
  source. A manual owner shows **Assigned in Ilune by … on …** with **Remove**.
- **Alert:** a note with an orange edge for what needs action now, shown only to people who can
  act on it. Everyone else sees the same state as a status in its row.
- **Confirmation:** a destructive action (disable, delete, retire, purge) opens an inline panel
  that says what happens and what stays. To delete a source, the person also types its name.
- **Integration picker:** a grid of buttons, at least 190px wide, one per integration: its source
  mark at 22px, then its name. An integration that cannot be chosen yet stays in the grid,
  disabled and dimmed, with **Not yet supported** under its name. Each button has an `edge`
  border; the chosen one takes the active wash, with the active color as its border and a 1px
  inset ring.
- **Permission rows:** one row per permission or set of permissions. The permission is in bold,
  with **Required** or **Optional** in `ink-2` on the right. Below them, across the full width,
  smaller `ink-2` text names the areas it reads. `rule-soft` divides the rows.
- **Code block:** text to copy, such as a scanner entry, in Plex Mono 13px on the sheet, with a
  `rule` border and a **Copy** button in its top right corner. The block leaves room above the
  first line for the button, which then never covers the text. The **Copy** button shows only
  while the text shown is the one to copy.
- **Tab explainer:** under a row of tabs, one sentence in `ink-2` says what the open tab holds.
- **Destructive action:** the **Delete**, **Retire**, **Revoke** and **Purge** buttons set their
  text in the high color (`btn danger`, or `linkbtn danger` inside a row) wherever they appear.
  **Disable** does so in its confirmation. **Cancel** beside it stays a plain button, and so do
  actions that are easy to undo, such as removing an owner assigned in Ilune.
- **Running state:** anything in progress, such as a running scan or a requested scan waiting for
  its scanner, shows in the active color with a hollow dot. It reads as current, not as good or bad.
- **Shown once:** a new token or password is shown once, in a highlighted box with its name, and
  never again. This is the only time Ilune shows a secret.

## Do's and Don'ts

- Do say what was not read or not measured, in words and with stipple. Never show it as zero or
  stale.
- Do lead with what needs attention, worst first, and explain each finding and what to do.
- Do keep gold for the active path and the brand mark. Do not use it as an accent.
- Do give every control edge 3:1 against its background.
- Do not use red or orange unless a check flags a finding or a state needs action.
- Do not use "cybersecurity mission-control" tropes: neon-on-black themes, glowing threat
  maps, radar animations, or decorative AI sparkles.
- Do not show stored secret values, risk scores, "critical" or competitor names. The one secret
  Ilune shows is a token or password it has just created, once.
- Don't draw an arrow out of something that cannot act, such as a stored entry or a storage
  account.
- Don't poll or refresh anything on a timer; give the page a **Refresh** action instead.
  Reloading data when the person returns (window focus, reconnect, opening the page again) is
  intended.
