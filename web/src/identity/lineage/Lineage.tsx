import {
  type CSSProperties,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { Link } from "react-router";

import {
  COLUMN_LIMIT,
  type Graph,
  type GraphGroup,
  type GraphNode,
  type Tone,
  groupsOf,
  traced,
  wireEnds,
} from "@/identity/lineage/model";

interface Wire {
  key: string;
  ends: [string, string];
  tone: Tone;
  line: string;
  head: string;
}

interface Point {
  x: number;
  y: number;
}

/** A wire with rounded corners between two box edges, with an arrowhead at the far end. */
function curve(from: Point, to: Point): { line: string; head: string } {
  const sx = to.x > from.x ? 1 : -1;
  const end = to.x - sx * 6;
  const head = `M${to.x},${to.y} L${to.x - sx * 8},${to.y - 4.5} L${to.x - sx * 8},${to.y + 4.5} Z`;
  if (Math.abs(to.y - from.y) < 1) return { line: `M${from.x},${from.y} H${end}`, head };
  const mid = (from.x + to.x) / 2;
  const r = Math.min(8, Math.abs(to.y - from.y) / 2);
  const dir = to.y > from.y ? 1 : -1;
  const line =
    `M${from.x},${from.y} H${mid - sx * r} Q${mid},${from.y} ${mid},${from.y + dir * r} ` +
    `V${to.y - dir * r} Q${mid},${to.y} ${mid + sx * r},${to.y} H${end}`;
  return { line, head };
}

/** The two box edges a wire joins. Each faces the other box. */
function join(fromBox: HTMLElement, toBox: HTMLElement, frame: DOMRect): [Point, Point] {
  const a = fromBox.getBoundingClientRect();
  const b = toBox.getBoundingClientRect();
  const rightward = a.left + a.width / 2 <= b.left + b.width / 2;
  const point = (rect: DOMRect, right: boolean) => ({
    x: (right ? rect.right : rect.left) - frame.left,
    y: rect.top - frame.top + rect.height / 2,
  });
  return [point(a, rightward), point(b, !rightward)];
}

interface Edge {
  key: string;
  ends: [string, string];
  tone: Tone;
}

/** A wire between the record and each shown box, then one for each link between shown boxes. */
function edgesOf(graph: Graph, shown: (group: GraphGroup) => GraphNode[]): Edge[] {
  const edges: Edge[] = [];
  const visible = new Set<string>();
  for (const group of groupsOf(graph)) {
    for (const node of shown(group)) {
      visible.add(node.id);
      if (group.direction !== "none") {
        edges.push({ key: node.id, ends: wireEnds(group, node.id), tone: node.tone });
      }
    }
  }
  for (const link of graph.links) {
    if (visible.has(link.from) && visible.has(link.to)) {
      edges.push({ key: `${link.from} ${link.to}`, ends: [link.from, link.to], tone: link.tone });
    }
  }
  return edges;
}

function wiresFor(edges: Edge[], boxes: Map<string, HTMLElement>, container: HTMLElement): Wire[] {
  const frame = container.getBoundingClientRect();
  const wires: Wire[] = [];
  for (const edge of edges) {
    const from = boxes.get(edge.ends[0]);
    const to = boxes.get(edge.ends[1]);
    if (from === undefined || to === undefined) continue;
    wires.push({ ...edge, ...curve(...join(from, to, frame)) });
  }
  return wires;
}

function nodeClass(node: GraphNode, extra: string): string {
  return ["nb", node.tone, node.dashed ? "dash" : undefined, extra].filter(Boolean).join(" ");
}

function NodeBox(props: {
  node: GraphNode;
  self?: boolean;
  lit: boolean;
  selected: boolean;
  register: (id: string, element: HTMLElement | null) => void;
  onTrace: (id: string | undefined) => void;
  onSelect: (id: string) => void;
}) {
  const { node } = props;
  const extra = [props.self ? "self" : "", props.lit ? "on" : "", props.selected ? "sel" : ""].join(
    " ",
  );
  return (
    <button
      type="button"
      ref={(element) => props.register(node.id, element)}
      className={nodeClass(node, extra)}
      aria-label={`${node.kind}: ${node.value}. Show details`}
      aria-pressed={props.selected}
      onMouseEnter={() => props.onTrace(node.id)}
      onMouseLeave={() => props.onTrace(undefined)}
      onFocus={() => props.onTrace(node.id)}
      onBlur={() => props.onTrace(undefined)}
      onClick={() => props.onSelect(node.id)}
    >
      <span className="ic">{node.icon}</span>
      <span className="k">{node.kind}</span>
      <span className="v" title={node.value}>
        {node.value}
      </span>
      {node.sub === undefined ? null : <span className="s">{node.sub}</span>}
      {node.flag === undefined ? null : (
        <span className={`flag ${node.tone ?? ""}`}>{node.flag}</span>
      )}
    </button>
  );
}

interface View {
  lit: Set<string> | undefined;
  selected: string | undefined;
  register: (id: string, element: HTMLElement | null) => void;
  onTrace: (id: string | undefined) => void;
  onSelect: (id: string) => void;
}

function Column(props: {
  groups: GraphGroup[];
  shown: (group: GraphGroup) => GraphNode[];
  onMore: (id: string) => void;
  view: View;
}) {
  const { view } = props;
  return (
    <div className="lin-col">
      {props.groups.map((group) => (
        <div className="lin-grp" key={group.id}>
          <h3>{group.title}</h3>
          {props.shown(group).map((node) => (
            <NodeBox
              key={node.id}
              node={node}
              lit={view.lit?.has(node.id) ?? false}
              selected={view.selected === node.id}
              register={view.register}
              onTrace={view.onTrace}
              onSelect={view.onSelect}
            />
          ))}
          {group.nodes.length > props.shown(group).length ? (
            <button type="button" className="nb more" onClick={() => props.onMore(group.id)}>
              Show {group.nodes.length - props.shown(group).length} more
            </button>
          ) : null}
        </div>
      ))}
    </div>
  );
}

function SelfColumn({ graph, view }: { graph: Graph; view: View }) {
  return (
    <div className="lin-col mid">
      <NodeBox
        node={graph.self}
        self
        lit={view.lit?.has("self") ?? false}
        selected={view.selected === "self"}
        register={view.register}
        onTrace={view.onTrace}
        onSelect={view.onSelect}
      />
      <div className="selffacts">
        {graph.facts.map((fact) => (
          <div key={fact.label}>
            <span>{fact.label}</span>
            {fact.value}
          </div>
        ))}
      </div>
    </div>
  );
}

function Drawer(props: { node: GraphNode | undefined; onClose: () => void }) {
  if (props.node === undefined) return null;
  return (
    <aside className="ldrawer" aria-label={`Details of ${props.node.value}`}>
      <button type="button" className="linkbtn dclose" onClick={props.onClose}>
        Close
      </button>
      <h3>{props.node.kind}</h3>
      <p className="dvalue">{props.node.value}</p>
      {props.node.details}
      {props.node.href === undefined ? null : (
        <p className="dlink">
          <Link to={props.node.href}>Open its page</Link>
        </p>
      )}
    </aside>
  );
}

function Key(props: {
  issuesOnly: boolean;
  onIssuesOnly: (on: boolean) => void;
  full: boolean;
  onFull: () => void;
}) {
  return (
    <div className="lin-head">
      <h2>Access graph</h2>
      <label className="only">
        <input
          type="checkbox"
          checked={props.issuesOnly}
          onChange={(e) => props.onIssuesOnly(e.currentTarget.checked)}
        />
        Findings only
      </label>
      <button type="button" className="btn fsbtn" onClick={props.onFull}>
        {props.full ? "Exit full screen" : "Full screen"}
      </button>
      <div className="lin-key">
        <span>Red: high · orange: medium</span>
        <span>Dashed: missing or not recorded</span>
        <span className="dir">
          <svg width="22" height="10" aria-hidden="true">
            <path d="M1 5h14" stroke="var(--stipple)" strokeWidth="1.5" />
            <path d="M21 5l-8-4.5v9Z" fill="var(--stipple)" />
          </svg>
          Arrows point from who acts to what they act on
        </span>
      </div>
    </div>
  );
}

function useGraphState(graph: Graph) {
  const [trace, setTrace] = useState<string | undefined>();
  const [selected, setSelected] = useState<string | undefined>();
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [issuesOnly, setIssuesOnly] = useState(false);
  const [full, setFull] = useState(false);
  const shown = useCallback(
    (group: GraphGroup) =>
      expanded.has(group.id) ? group.nodes : group.nodes.slice(0, COLUMN_LIMIT),
    [expanded],
  );
  const lit = trace === undefined ? undefined : traced(graph, trace);
  return {
    trace,
    setTrace,
    selected,
    setSelected,
    expanded,
    setExpanded,
    issuesOnly,
    setIssuesOnly,
    full,
    setFull,
    shown,
    lit,
  };
}

function Wires(props: { wires: Wire[]; lit: Set<string> | undefined }) {
  return (
    <svg className="wires" aria-hidden="true">
      {props.wires.map((wire) => {
        const on = props.lit !== undefined && wire.ends.every((end) => props.lit?.has(end));
        const cls = [wire.tone, on ? "on" : ""].filter(Boolean).join(" ");
        return (
          <g key={wire.key}>
            <path className={cls} d={wire.line} />
            <path className={`ah ${cls}`} d={wire.head} />
          </g>
        );
      })}
    </svg>
  );
}

/** Keeps Tab and Shift+Tab inside the graph while it covers the page. */
function trapTab(event: KeyboardEvent, host: HTMLElement) {
  if (event.key !== "Tab") return;
  const focusable = [...host.querySelectorAll<HTMLElement>("button, input, a[href]")];
  const first = focusable[0];
  const last = focusable.at(-1);
  const at = document.activeElement;
  // Focus starts on the graph itself, so Shift+Tab from there wraps to the last control too.
  const backPastFirst = event.shiftKey && (at === host || at === first);
  const onPastLast = !event.shiftKey && at === last;
  const wrapTo = backPastFirst ? last : onPastLast ? first : undefined;
  if (wrapTo === undefined) return;
  event.preventDefault();
  wrapTo.focus();
}

/** In full screen the graph is a modal. Focus moves in, stays in and returns on leaving. */
function useFullScreenFocus(full: boolean, container: { current: HTMLElement | null }) {
  useEffect(() => {
    const host = container.current;
    if (!full || host === null) return undefined;
    const before = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    host.focus();
    const onKey = (event: KeyboardEvent) => trapTab(event, host);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      before?.focus();
    };
  }, [full, container]);
}

/**
 * Escape closes the drawer first, then leaves full screen. The page behind full screen does not
 * scroll.
 */
function useEscapeAndScrollLock(
  selected: string | undefined,
  full: boolean,
  setFull: (on: boolean) => void,
  setSelected: (id: string | undefined) => void,
) {
  useEffect(() => {
    if (selected === undefined && !full) return undefined;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      if (selected === undefined) setFull(false);
      else setSelected(undefined);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [selected, full, setFull, setSelected]);
  useEffect(() => {
    if (!full) return undefined;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = "";
    };
  }, [full]);
}

/** The access graph: who owns the record, how it is reached and what it reaches. */
export function Lineage({ graph, footer }: { graph: Graph; footer?: ReactNode }) {
  const state = useGraphState(graph);
  const container = useRef<HTMLElement>(null);
  const boxes = useRef(new Map<string, HTMLElement>());
  const [wires, setWires] = useState<Wire[]>([]);
  const register = useCallback((id: string, element: HTMLElement | null) => {
    if (element === null) boxes.current.delete(id);
    else boxes.current.set(id, element);
  }, []);
  const { shown, full, setFull, setSelected } = state;
  useLayoutEffect(() => {
    const host = container.current;
    if (host === null) return undefined;
    const draw = () => setWires(wiresFor(edgesOf(graph, shown), boxes.current, host));
    draw();
    // Older browsers and the test runner have no ResizeObserver, so the wires stay as drawn.
    if (typeof ResizeObserver === "undefined") return undefined;
    const observer = new ResizeObserver(draw);
    observer.observe(host);
    return () => observer.disconnect();
  }, [graph, shown]);
  useEscapeAndScrollLock(state.selected, full, setFull, setSelected);
  useFullScreenFocus(full, container);
  const view: View = {
    lit: state.lit,
    selected: state.selected,
    register,
    onTrace: state.setTrace,
    onSelect: setSelected,
  };
  const all = [graph.self, ...groupsOf(graph).flatMap((g) => g.nodes)];
  const className = [
    "lin",
    state.lit ? "tracing" : "",
    state.issuesOnly ? "issues-only" : "",
    full ? "full" : "",
  ].join(" ");
  const onMore = (id: string) => state.setExpanded(new Set([...state.expanded, id]));
  return (
    <section
      ref={container}
      className={className}
      aria-label="Access graph"
      tabIndex={-1}
      {...(full ? { role: "dialog", "aria-modal": true } : {})}
    >
      <Key
        issuesOnly={state.issuesOnly}
        onIssuesOnly={state.setIssuesOnly}
        full={full}
        onFull={() => setFull(!full)}
      />
      <div className="lin-cols" style={{ "--columns": graph.columns.length } as CSSProperties}>
        {graph.columns.map((column) =>
          column === "self" ? (
            <SelfColumn key="self" graph={graph} view={view} />
          ) : (
            <Column
              key={column.map((group) => group.id).join(" ")}
              groups={column}
              shown={shown}
              onMore={onMore}
              view={view}
            />
          ),
        )}
      </div>
      <Wires wires={wires} lit={state.lit} />
      <Drawer
        node={all.find((node) => node.id === state.selected)}
        onClose={() => setSelected(undefined)}
      />
      {footer ?? <p className="lhint">Hover or focus a box to trace it. Select it for details.</p>}
    </section>
  );
}
