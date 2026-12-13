import type { GraphEdge, GraphNode } from "./api";

export type Placed = { node: GraphNode; layer: number; row: number };

/**
 * Layered ("Sugiyama-style") layout, small enough to read:
 * 1. Break cycles: depth-first search from the sources; edges that point back up the DFS stack are ignored.
 * 2. Layer = longest path from a source over the remaining edges, so a path reads left to right.
 * 3. Order rows in each layer by the average row of their predecessors (one barycenter sweep), which
 *    removes most edge crossings.
 */
export function layoutGraph(nodes: GraphNode[], edges: GraphEdge[]): { placed: Map<string, Placed>; layers: number; maxRows: number } {
  const out = new Map<string, string[]>();
  const indegree = new Map<string, number>();
  nodes.forEach((n) => {
    out.set(n.id, []);
    indegree.set(n.id, 0);
  });
  for (const e of edges) {
    if (!out.has(e.source) || !out.has(e.target)) continue;
    out.get(e.source)!.push(e.target);
    indegree.set(e.target, (indegree.get(e.target) ?? 0) + 1);
  }
  // Start from true sources, then seeds, then anything left, so every node is visited.
  const order = [...nodes].sort(
    (a, b) => Number(indegree.get(a.id)! > 0) - Number(indegree.get(b.id)! > 0) || Number(b.seed) - Number(a.seed) || a.hop - b.hop
  );
  const state = new Map<string, 1 | 2>(); // 1 = on stack, 2 = done
  const dag = new Map<string, string[]>(nodes.map((n) => [n.id, []]));
  const topo: string[] = [];
  const visit = (id: string) => {
    state.set(id, 1);
    for (const next of out.get(id)!) {
      if (state.get(next) === 1) continue; // back edge: breaks a cycle
      dag.get(id)!.push(next);
      if (!state.has(next)) visit(next);
    }
    state.set(id, 2);
    topo.push(id);
  };
  order.forEach((n) => state.has(n.id) || visit(n.id));
  topo.reverse();

  const layer = new Map<string, number>(nodes.map((n) => [n.id, 0]));
  for (const id of topo) for (const next of dag.get(id)!) layer.set(next, Math.max(layer.get(next)!, layer.get(id)! + 1));

  const byLayer = new Map<number, GraphNode[]>();
  nodes.forEach((n) => byLayer.set(layer.get(n.id)!, [...(byLayer.get(layer.get(n.id)!) ?? []), n]));
  const layers = Math.max(0, ...byLayer.keys()) + 1;
  const row = new Map<string, number>();
  const preds = new Map<string, string[]>(nodes.map((n) => [n.id, []]));
  for (const [from, tos] of dag) for (const to of tos) preds.get(to)!.push(from);
  for (let l = 0; l < layers; l++) {
    const members = byLayer.get(l) ?? [];
    const key = (n: GraphNode) => {
      const p = preds.get(n.id)!.filter((id) => row.has(id));
      return p.length ? p.reduce((s, id) => s + row.get(id)!, 0) / p.length : -1 + 1 / (1 + n.events);
    };
    members.sort((a, b) => key(a) - key(b) || b.events - a.events);
    members.forEach((n, i) => row.set(n.id, i));
  }
  const placed = new Map<string, Placed>(nodes.map((n) => [n.id, { node: n, layer: layer.get(n.id)!, row: row.get(n.id)! }]));
  return { placed, layers, maxRows: Math.max(1, ...[...byLayer.values()].map((m) => m.length)) };
}

/** RFC 1918, loopback, link-local, CGNAT and IPv6 ULA / link-local count as internal. */
export function isInternalIp(ip: string) {
  if (ip.includes(":")) return /^(fc|fd|fe8|fe9|fea|feb|::1$)/i.test(ip);
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}
