---
version: 1
slug: "web-src-pages-identities-tsx"
primary_target: "web/src/pages/Identities.tsx"
related_targets: ["web/src/pages/Identity.tsx","web/src/pages/Overview.tsx"]
---

# Ilune v1 web UI (all v1 pages; first build surface: shell + identity list and detail)

**Scope:** the whole v1 web app, approved as a clickable mockup on 2 Nov 2026, and again as
version 31 on 13 Nov 2026: `.impeccable/mocks/v1-web-ui-mockup.html`, a single HTML file to
open in a browser. This file and DESIGN.md record what it decided. Mode: **Operate**.

**Decisions this surface depends on:**

- The lineage graph on the identity page is required for v1, not a stretch goal. The
  relationships table stays below it as the full list.
- A run's details show where its scan came from in two labelled groups: "Seen by Ilune" (IP
  address and client) and "Reported by the scanner" (host and CI job link), so a value the
  scanner reports is never presented as evidence.
- Administrators manage sign-in providers on User management → Sign-in. A provider's client
  secret is write-only: entered once, relayed to the sign-in service, never shown again.

**Pages:** Overview · Identities (sub-tabs Identities | People; identity page; person page) ·
Scans · Reports · Sources (+ Add a source) · User management (Users | Sign-in | Tokens).

**Audience and job:** generalist admins and security engineers equally (PRODUCT.md). One-minute
test for the list: "everything is here, and I can filter it any way I need".

**Constraints:** light theme by default, dark first-class. Plain language first. No risk scores,
threats, "critical", exposed secrets, geography or AI insights. Scanner token / API token
terminology. Decided 16 Nov 2026 (target; the app still draws its own marks): all provider
logos, Microsoft Entra ID, Azure, AWS and Google included, ship from theSVG; every source mark
goes through one component with a neutral mark per provider as fallback; README.md carries a
trademark notice for them.

## Direction contract

THESIS: Each source is a surveyed sheet and Ilune is its gazetteer: every identity listed,
every area marked read or not read, never implied. Refuses the generic SaaS card grid and the
monospace record log; panels earn their place with numbers and shapes, not prose.

OWN-WORLD: Navy and gold, from the brand pack (decided 13 Nov 2026; DESIGN.md holds the values).
Light: paper `#f7f5ef`, ink `#0b1220`, structure navy `#1c2b4a`, navy header with the gold mark,
active dark gold `#7a4f00` on a `#fff1c7` wash. Dark: `#0b1220` ground, active gold `#ffbe24`.
Severity marks: red triangle high, orange diamond medium, slate low, always with the word.
Charts use traffic light: good `#13866f`/`#2fb8b0`, warn `#c87507`/`#fb8c3c`, bad
`#c0392b`/`#f07167`; sources blue `#2a78d6`, pink `#e87ba4`, violet `#6250d6`, grey Other.
Control edges at 3:1 (`edge`). Stipple for "not read" and "not measured". IBM Plex Sans, IBM Plex
Mono for IDs (target; the app loads Source Sans 3 until the first v1 page build); tabular
figures; spaced small caps for labels. Logos from theSVG, unmodified, owner light/dark variants.

STORY: The visitor sees what Ilune holds and how complete each source's scan was, finds what
needs attention, opens an identity, traces who owns it, how it signs in and what it can reach,
and acts on a plain "What to do".

FIRST VIEWPORT: Identities list: sheet strip (total, one tile per source with area cells,
compact grid past three sources, Add a source with coming-soon icons), legend column
where every mark is a filter with its count, gazetteer table (name, source, type, owners linked
to their graph, credentials, last used, needs attention) with a sentence restating the filters.
Overview: headline strip with 7-day changes, then panels (trend with Total/Severity/Source,
top issues, credentials, stored secrets, source health, idle by source, ownership, age bars,
identities needing attention, top owners, by source).

FORM: The Survey Sheet (seed key b7155ba7), evolved through the mockup rounds into a panelled
dashboard and tabbed identity page. Signature interactions: **the legend is the filter**, and
the **interactive lineage graph** (owned by + signs in with → identity → can access; bus
connectors; hover traces a path; select opens a details drawer; issues only; full screen;
keyboard reachable). The person graph uses the same grammar: person → owned identities →
combined reach.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
