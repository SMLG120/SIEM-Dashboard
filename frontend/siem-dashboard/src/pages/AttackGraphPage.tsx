import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import type { EntityAlerts, GraphEdge, GraphNode } from "../api";
import { formatTime, SeverityBadge, timelineHref } from "../components";
import { isInternalIp, layoutGraph } from "../graphLayout";
import { useAttackGraph, type GraphQuery } from "../hooks";

const KINDS = ["ip", "user", "host"] as const;
type Kind = (typeof KINDS)[number];
const WINDOWS = { "1h": 3_600_000, "24h": 86_400_000, "7d": 7 * 86_400_000, "30d": 30 * 86_400_000 } as const;
type WindowKey = keyof typeof WINDOWS;
const COL = 250;
const ROW = 58;
const NODE_W = 180;
const NODE_H = 40;
const EDGE_LABEL: Record<GraphEdge["kind"], string> = { NETWORK: "connected to", ACTED_AS: "acted as", ON_HOST: "active on" };

export function AttackGraphPage() {
  const [params, setParams] = useSearchParams();
  const seeds = KINDS.flatMap((kind) => params.getAll(kind).map((value) => ({ kind, value })));
  const windowKey = (params.get("window") ?? "24h") in WINDOWS ? ((params.get("window") ?? "24h") as WindowKey) : "24h";
  const hops = params.get("hops") === "2" ? 2 : 1;
  const to = params.get("to") ?? undefined;
  const seedKey = seeds.map((s) => `${s.kind}:${s.value}`).join(",");
  const query: GraphQuery | undefined = useMemo(() => {
    if (!seedKey) return undefined;
    const end = to ? new Date(to) : new Date();
    return {
      seeds: seedKey.split(",").map((id) => ({ kind: id.slice(0, id.indexOf(":")) as Kind, value: id.slice(id.indexOf(":") + 1) })),
      from: new Date(end.getTime() - WINDOWS[windowKey]).toISOString(),
      to: end.toISOString(),
      hops
    };
  }, [seedKey, windowKey, hops, to]);
  const { graph, alerts } = useAttackGraph(query);
  const [selectedId, setSelectedId] = useState<string>();
  const [draft, setDraft] = useState({ kind: "ip" as Kind, value: "" });

  const update = (next: { seeds?: { kind: Kind; value: string }[]; window?: string; hops?: number }) => {
    const q = new URLSearchParams({ window: next.window ?? windowKey, hops: String(next.hops ?? hops), to: new Date().toISOString() });
    (next.seeds ?? seeds).forEach((s) => q.append(s.kind, s.value));
    setSelectedId(undefined);
    setParams(q);
  };

  const alertBy = useMemo(() => new Map((alerts.data ?? []).map((a) => [`${a.kind}:${a.value}`, a])), [alerts.data]);
  const data = graph.data;
  const layout = useMemo(() => (data ? layoutGraph(data.nodes, data.edges) : undefined), [data]);
  const selected = data?.nodes.find((n) => n.id === selectedId);

  return (
    <div className="page-stack">
      <section className="panel">
        <form
          className="toolbar-row"
          aria-label="Graph seeds"
          onSubmit={(e) => {
            e.preventDefault();
            const value = draft.value.trim();
            if (value && !seeds.some((s) => s.kind === draft.kind && s.value === value)) {
              update({ seeds: [...seeds, { kind: draft.kind, value }] });
              setDraft({ ...draft, value: "" });
            }
          }}
        >
          <label className="inline-field">
            Add seed
            <select value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value as Kind })}>
              {KINDS.map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>
          </label>
          <input aria-label="Seed value" value={draft.value} maxLength={128} placeholder="203.0.113.50" onChange={(e) => setDraft({ ...draft, value: e.target.value })} />
          <button type="submit" className="secondary-action">
            Add
          </button>
          <label className="inline-field">
            Window
            <select value={windowKey} onChange={(e) => update({ window: e.target.value })}>
              {(Object.keys(WINDOWS) as WindowKey[]).map((w) => (
                <option key={w} value={w}>
                  last {w}
                </option>
              ))}
            </select>
          </label>
          <label className="inline-field">
            Depth
            <select value={hops} onChange={(e) => update({ hops: Number(e.target.value) })}>
              <option value={1}>1 hop</option>
              <option value={2}>2 hops</option>
            </select>
          </label>
        </form>
        {seeds.length ? (
          <div className="chip-row" aria-label="Seeds">
            {seeds.map((s) => (
              <button
                key={`${s.kind}:${s.value}`}
                type="button"
                className="id-chip"
                title="Remove seed"
                onClick={() => update({ seeds: seeds.filter((x) => x !== s) })}
              >
                {s.kind} {s.value} ×
              </button>
            ))}
          </div>
        ) : null}
      </section>

      {!query ? (
        <div className="empty-state">Add an IP, user or host to see what it is connected to.</div>
      ) : graph.isError ? (
        <div className="empty-state error">{graph.error.message}</div>
      ) : !data || !layout ? (
        <div className="empty-state" aria-busy="true">Building graph…</div>
      ) : data.edges.length === 0 ? (
        <div className="empty-state">No events link these seeds to anything in this window.</div>
      ) : (
        <section className="split-grid graph-split">
          <article className="panel">
            <div className="panel-heading">
              <h2>
                {data.nodes.length} entities, {data.edges.length} links
              </h2>
              <span>
                {formatTime(query.from)} → {formatTime(query.to)}
              </span>
            </div>
            <p className="muted">
              Links are what the events show (connections, logins, activity on hosts), not proven attack steps. Red borders are entities with
              alerts in the window.
            </p>
            {data.truncated ? <p className="form-error">Showing the strongest links only; narrow the window or use 1 hop.</p> : null}
            {alerts.isError ? <p className="form-error">Alert overlay: {alerts.error.message}</p> : null}
            <GraphSvg layout={layout} edges={data.edges} alertBy={alertBy} selectedId={selectedId} onSelect={setSelectedId} />
          </article>
          <article className="panel" aria-label="Entity details">
            {selected ? (
              <NodeDetail
                node={selected}
                edges={data.edges}
                alert={alertBy.get(selected.id)}
                isSeed={seeds.some((s) => `${s.kind}:${s.value}` === selected.id)}
                onAddSeed={() => update({ seeds: [...seeds, { kind: selected.kind, value: selected.value }] })}
                onReseed={() => update({ seeds: [{ kind: selected.kind, value: selected.value }] })}
                windowKey={windowKey}
              />
            ) : (
              <p className="muted">Select an entity to see its links and alerts.</p>
            )}
          </article>
        </section>
      )}
    </div>
  );
}

function GraphSvg(props: {
  layout: ReturnType<typeof layoutGraph>;
  edges: GraphEdge[];
  alertBy: Map<string, EntityAlerts>;
  selectedId?: string;
  onSelect: (id: string) => void;
}) {
  const { placed, layers, maxRows } = props.layout;
  const width = layers * COL + 20;
  const height = maxRows * ROW + 20;
  const pos = (id: string) => {
    const p = placed.get(id)!;
    return { x: 10 + p.layer * COL, y: 10 + p.row * ROW };
  };
  const maxEvents = Math.max(1, ...props.edges.map((e) => e.events));
  return (
    <div className="graph-scroll">
      <svg width={width} height={height} role="img" aria-label="Attack graph">
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="10" refY="5" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#5b6b88" />
          </marker>
        </defs>
        {props.edges.map((e) => {
          if (!placed.has(e.source) || !placed.has(e.target)) return null;
          const a = pos(e.source);
          const b = pos(e.target);
          const forward = b.x > a.x;
          const x1 = a.x + NODE_W;
          const y1 = a.y + NODE_H / 2;
          const x2 = forward ? b.x : b.x + NODE_W;
          const y2 = b.y + NODE_H / 2;
          const d = forward
            ? `M ${x1} ${y1} C ${x1 + 40} ${y1}, ${x2 - 40} ${y2}, ${x2} ${y2}`
            : `M ${x1} ${y1} C ${x1 + 60} ${y1 - 40}, ${x2 + 60} ${y2 - 40}, ${x2} ${y2}`;
          const active = props.selectedId === e.source || props.selectedId === e.target;
          return (
            <path
              key={`${e.kind}|${e.source}|${e.target}`}
              d={d}
              className={`graph-edge ${e.kind.toLowerCase()} ${active ? "active" : ""}`}
              strokeWidth={1 + 3 * Math.sqrt(e.events / maxEvents)}
              markerEnd="url(#arrow)"
            >
              <title>
                {`${e.source} ${EDGE_LABEL[e.kind]} ${e.target}: ${e.events} events (${Object.keys(e.eventTypes).join(", ")})`}
              </title>
            </path>
          );
        })}
        {[...placed.values()].map(({ node }) => {
          const { x, y } = pos(node.id);
          const alert = props.alertBy.get(node.id);
          const external = node.kind === "ip" && !isInternalIp(node.value);
          return (
            <g
              key={node.id}
              transform={`translate(${x} ${y})`}
              className={`graph-node ${node.kind} ${alert ? `alerted ${alert.maxSeverity.toLowerCase()}` : ""} ${node.seed ? "seed" : ""} ${props.selectedId === node.id ? "selected" : ""}`}
              role="button"
              tabIndex={0}
              aria-label={`${node.kind} ${node.value}${alert ? `, ${alert.alerts} alerts` : ""}`}
              onClick={() => props.onSelect(node.id)}
              onKeyDown={(ev) => (ev.key === "Enter" || ev.key === " ") && props.onSelect(node.id)}
            >
              <rect width={NODE_W} height={NODE_H} rx={6} />
              <text x={8} y={16} className="graph-kind">
                {node.kind}
                {external ? " · external" : ""}
                {node.seed ? " · seed" : ""}
              </text>
              <text x={8} y={32} className="graph-label">
                {node.value.length > 24 ? `${node.value.slice(0, 23)}…` : node.value}
              </text>
              {alert ? (
                <text x={NODE_W - 8} y={16} textAnchor="end" className="graph-alerts">
                  {alert.alerts}⚠
                </text>
              ) : null}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function NodeDetail(props: {
  node: GraphNode;
  edges: GraphEdge[];
  alert?: EntityAlerts;
  isSeed: boolean;
  onAddSeed: () => void;
  onReseed: () => void;
  windowKey: WindowKey;
}) {
  const { node, alert } = props;
  const links = props.edges.filter((e) => e.source === node.id || e.target === node.id).sort((a, b) => b.events - a.events);
  return (
    <>
      <div className="panel-heading">
        <h2>
          {node.kind} <span className="mono">{node.value}</span>
        </h2>
        {alert ? <SeverityBadge severity={alert.maxSeverity} /> : null}
      </div>
      <p className="muted">
        {node.events.toLocaleString()} events in the shown links · {node.seed ? "seed" : `found at hop ${node.hop}`}
        {node.kind === "ip" ? (isInternalIp(node.value) ? " · internal address" : " · external address") : ""}
      </p>
      {alert ? (
        <p>
          {alert.alerts} alert{alert.alerts > 1 ? "s" : ""} in the window, last {formatTime(alert.lastAlert)}
        </p>
      ) : node.kind !== "host" ? (
        <p className="muted">No alerts in the window.</p>
      ) : null}
      <div className="chip-row">
        <Link className="inline-link" to={timelineHref(node.kind, node.value, props.windowKey)}>
          Timeline
        </Link>
        {!props.isSeed ? (
          <>
            <button type="button" className="ghost-action" onClick={props.onAddSeed}>
              Expand from here
            </button>
            <button type="button" className="ghost-action" onClick={props.onReseed}>
              Make it the only seed
            </button>
          </>
        ) : null}
      </div>
      <h3>Links</h3>
      <ul className="plain-list" aria-label="Links">
        {links.map((e) => {
          const outgoing = e.source === node.id;
          const other = outgoing ? e.target : e.source;
          return (
            <li key={`${e.kind}|${e.source}|${e.target}`}>
              {outgoing ? EDGE_LABEL[e.kind] : `${EDGE_LABEL[e.kind].replace("connected to", "connected from").replace("acted as", "was used from").replace("active on", "had activity by")}`}{" "}
              <span className="mono">{other.slice(other.indexOf(":") + 1)}</span> · {e.events} event{e.events > 1 ? "s" : ""}
              {e.ports.length ? <> · port{e.ports.length > 1 ? "s" : ""} {e.ports.join(", ")}</> : null}
              <div className="muted">
                {Object.entries(e.eventTypes)
                  .map(([t, n]) => `${t} ×${n}`)
                  .join(", ")}{" "}
                · {formatTime(e.firstSeen)} → {formatTime(e.lastSeen)}
              </div>
            </li>
          );
        })}
      </ul>
    </>
  );
}
