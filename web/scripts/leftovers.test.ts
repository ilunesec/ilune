import { globSync, readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { repeated, unusedClasses } from "./leftovers.ts";

const read = (file: string) => readFileSync(file, "utf8");
const generated = new Set(["src/api/schema.d.ts", "src/api/roles.gen.ts"]);
const code = globSync("src/**/*.{ts,tsx}").filter(
  (file) => !file.includes(".test.") && !generated.has(file),
);

describe("the web app", () => {
  it("has no CSS class that nothing uses", () => {
    const css = globSync("src/**/*.css").map(read).join("\n");
    const source = [...code, "index.html", "public/theme.js"].map(read).join("\n");
    expect(unusedClasses(css, source), "Delete these CSS classes: nothing uses them.").toEqual([]);
  });

  it("has no function written out three times", () => {
    const files = new Map(code.map((file) => [file, read(file)]));
    expect(repeated(files), "Keep one copy of each, and import it.").toEqual([]);
  });
});

describe("unusedClasses", () => {
  it("finds a class that is only part of a longer name in the source", () => {
    const css = ".chip { color: red } .chips, .pill:hover { gap: 1px }";
    expect(unusedClasses(css, `<b className="chip pill-box" />`)).toEqual(["chips", "pill"]);
  });

  it("ignores comments, file names and names built at run time", () => {
    const css =
      '/* .old { } */ .a { background: url(x.svg) } .ev-absent { } .s12 { content: ".b" }';
    expect(unusedClasses(css, 'className="a"')).toEqual([]);
  });
});

describe("repeated", () => {
  const first = "export function nameOf(ref: Ref): string {\n  return ref.name ?? ref.key;\n}";
  const second = "// The name.\nconst title = (item: Item) => item.name ?? item.key;";

  it("finds the third copy, whatever its name, form and parameter names", () => {
    const two = new Map([
      ["a.ts", first],
      ["b.tsx", second],
    ]);
    expect(repeated(two)).toEqual([]);
    expect(repeated(new Map([...two, ["c.ts", second]]))).toEqual([
      "a.ts nameOf, b.tsx title, c.ts title",
    ]);
  });

  it("keeps functions apart that use their parameters differently, and very short ones", () => {
    const files = new Map([
      ["a.ts", "const f = (a, b) => first(a) - first(b);\nconst yes = () => true;"],
      ["b.ts", "const g = (a, b) => first(b) - first(a);\nconst on = () => true;"],
      ["c.ts", "const h = (a, b) => first(a) - second(b);\nconst ok = () => true;"],
    ]);
    expect(repeated(files)).toEqual([]);
  });
});
