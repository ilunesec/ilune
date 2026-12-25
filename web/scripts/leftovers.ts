// Finds two kinds of leftovers that the linters and Knip do not see: CSS classes that nothing uses,
// and small functions written out again in several files.
import ts from "typescript";

/** Class names that the app builds while it runs, so the source never has them in full. */
const BUILT_NAMES = [
  /^ev-/, // identity/IssuesTab.tsx: ev-<event>
  /^s\d+$/, // overview/panels.tsx: s<columns>
];

/** Returns the classes in the stylesheet that the source never names. */
export function unusedClasses(css: string, source: string): string[] {
  const rules = css.replace(/\/\*[\s\S]*?\*\//g, "").replace(/url\([^)]*\)|"[^"]*"/g, "");
  const names = new Set<string>();
  for (const [, selector = ""] of rules.matchAll(/([^{};]+)\{/g)) {
    for (const [, name = ""] of selector.matchAll(/\.([A-Za-z][\w-]*)/g)) names.add(name);
  }
  const words = new Set(source.match(/[A-Za-z][\w-]*/g));
  return [...names]
    .filter((name) => !words.has(name) && !BUILT_NAMES.some((built) => built.test(name)))
    .toSorted();
}

/** Copies up to this many are fine. Sharing two can tie together things that only look alike. */
const ALLOWED_COPIES = 2;
/** Shorter bodies, such as `() => true`, are alike by chance. */
const SHORTEST_BODY = 12;

/**
 * Returns the functions and constants that have the same body in too many places, one line for each
 * group. Names, comments, spacing and parameter names do not matter.
 */
export function repeated(files: ReadonlyMap<string, string>): string[] {
  const places = new Map<string, string[]>();
  for (const [file, text] of files) {
    const kind = file.endsWith("x") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
    const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    for (const { name, body } of source.statements.flatMap((node) => declared(node, source))) {
      if (body.length > SHORTEST_BODY) {
        places.set(body, [...(places.get(body) ?? []), `${file} ${name}`]);
      }
    }
  }
  return [...places.values()]
    .filter((group) => group.length > ALLOWED_COPIES)
    .map((group) => group.join(", "));
}

interface Declared {
  name: string;
  body: string;
}

function declared(node: ts.Statement, source: ts.SourceFile): Declared[] {
  if (ts.isFunctionDeclaration(node) && node.body !== undefined) {
    const name = node.name?.text ?? "default";
    return [{ name, body: bodyOf(node.body, node.parameters, source) }];
  }
  if (!ts.isVariableStatement(node)) return [];
  return node.declarationList.declarations.flatMap((variable) => {
    const value = variable.initializer;
    if (value === undefined) return [];
    const body = ts.isArrowFunction(value)
      ? bodyOf(value.body, value.parameters, source)
      : bodyOf(value, [], source);
    return [{ name: variable.name.getText(source), body }];
  });
}

/** The code of a body, written so that `(a) => a.id` and `function (b) { return b.id; }` match. */
function bodyOf(
  body: ts.Node,
  parameters: readonly ts.ParameterDeclaration[],
  source: ts.SourceFile,
): string {
  const names = parameters.map((parameter) => parameter.name.getText(source));
  const words: string[] = [];
  const visit = (node: ts.Node) => {
    const children = node.getChildren(source);
    if (children.length > 0) return children.forEach(visit);
    const text = node.getText(source);
    const position = ts.isIdentifier(node) ? names.indexOf(text) : -1;
    if (text !== "") words.push(position === -1 ? text : `$${position}`);
  };
  visit(body);
  return words.join(" ").replace(/^\{ return (.*) ; \}$/, "$1");
}
