import React, { useMemo, useState } from "react";
import { ZoomIn, ZoomOut, RotateCcw } from "lucide-react";
import type { AttackPath } from "../types";

interface Props {
  graph: {
    nodes: Array<Record<string, any>>;
    edges: Array<{ source: string; target: string; relation: string }>;
  };
  highlightedPath?: AttackPath | null;
  onClearHighlight?: () => void;
  onSelectNode: (node: Record<string, any>) => void;
}

type LayerFilter = "all" | "shadow" | "supply" | "cve";

const COL_X: Record<string, number> = {
  Organisation: 105,
  Host: 345,
  ShadowHost: 345,
  UndocAPI: 620,
  ThirdParty: 620,
  OSS: 620,
  CVE: 880,
};

function nodeTheme(node: Record<string, any>) {
  switch (node.kind) {
    case "Organisation":
      return { fill: "#0a1c30", stroke: "#22d3ee", accent: "#22d3ee", tag: "SCOPE ROOT" };
    case "ShadowHost":
      return { fill: "#1e1017", stroke: "#f43f5e", accent: "#fda4af", tag: `SHADOW · ${node.env || "PROD"}` };
    case "Host":
      return { fill: "#0d1726", stroke: "#3b82f6", accent: "#93c5fd", tag: `${node.env || "HOST"}` };
    case "UndocAPI":
      return { fill: "#1b160d", stroke: "#f59e0b", accent: "#fcd34d", tag: "UNDOC API" };
    case "OSS":
      return { fill: "#171126", stroke: "#818cf8", accent: "#c7d2fe", tag: "OSS SBOM" };
    case "ThirdParty":
      return { fill: "#18140d", stroke: node.cname_status === "Potential Dangling CNAME" ? "#f43f5e" : "#f59e0b", accent: "#fcd34d", tag: node.cname_status === "Potential Dangling CNAME" ? "DANGLING CNAME?" : node.dep_kind || "3RD PARTY" };
    case "CVE":
      return { fill: "#240d14", stroke: "#f43f5e", accent: "#fda4af", tag: node.kev ? "CISA KEV" : "CVE" };
    default:
      return { fill: "#0f172a", stroke: "#475569", accent: "#cbd5e1", tag: "NODE" };
  }
}

export const AttackGraph: React.FC<Props> = ({ graph, highlightedPath, onClearHighlight, onSelectNode }) => {
  const [layerFilter, setLayerFilter] = useState<LayerFilter>("all");
  const [zoom, setZoom] = useState<number>(1.0);
  const [hoverEdge, setHoverEdge] = useState<string | null>(null);

  const filtered = useMemo(() => {
    if (layerFilter === "all") return graph;
    const allowedKinds = new Set<string>(["Organisation", "Host", "ShadowHost"]);
    if (layerFilter === "shadow") {
      allowedKinds.delete("Host");
      allowedKinds.add("UndocAPI");
      allowedKinds.add("CVE");
    } else if (layerFilter === "supply") {
      allowedKinds.add("ThirdParty");
      allowedKinds.add("OSS");
    } else if (layerFilter === "cve") {
      allowedKinds.add("CVE");
    }
    const validNodes = graph.nodes.filter((n) => allowedKinds.has(n.kind));
    const validIds = new Set(validNodes.map((n) => n.id));
    const validEdges = graph.edges.filter((e) => validIds.has(e.source) && validIds.has(e.target));
    return { nodes: validNodes, edges: validEdges };
  }, [graph, layerFilter]);

  const positioned = useMemo(() => {
    const layers: Record<number, Array<Record<string, any>>> = { 0: [], 1: [], 2: [], 3: [] };
    for (const n of filtered.nodes) {
      const x = COL_X[n.kind] ?? 620;
      const colIdx = x < 200 ? 0 : x < 480 ? 1 : x < 750 ? 2 : 3;
      layers[colIdx].push(n);
    }

    const maxRows = Math.max(1, ...Object.values(layers).map((arr) => arr.length));
    const height = Math.max(430, maxRows * 74 + 44);
    const coords: Record<string, { x: number; y: number; node: Record<string, any> }> = {};

    for (const [colStr, arr] of Object.entries(layers)) {
      const col = Number(colStr);
      const x = [105, 345, 620, 880][col];
      const spacing = height / (arr.length + 1);
      arr.forEach((n, idx) => {
        coords[n.id] = { x, y: spacing * (idx + 1), node: n };
      });
    }
    return { coords, height };
  }, [filtered]);

  const highlightNodeSet = useMemo(() => {
    if (!highlightedPath) return null;
    return new Set(highlightedPath.nodes);
  }, [highlightedPath]);

  const highlightEdgeSet = useMemo(() => {
    if (!highlightedPath) return null;
    return new Set(highlightedPath.edges.map((e) => `${e.from}->${e.to}`));
  }, [highlightedPath]);

  return (
    <div>
      {/* Graph Toolbar */}
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 10 }}>
        <div className="subtabs">
          {(
            [
              ["all", "All Nodes"],
              ["shadow", "Shadow & Undoc"],
              ["supply", "3rd-Party & SBOM"],
              ["cve", "CVE Links"],
            ] as Array<[LayerFilter, string]>
          ).map(([k, lbl]) => (
            <button key={k} className={`subtab ${layerFilter === k ? "active" : ""}`} onClick={() => setLayerFilter(k)}>
              {lbl}
            </button>
          ))}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          {highlightedPath && (
            <button className="btn btn-amber" onClick={onClearHighlight} style={{ padding: "4px 9px", fontSize: 11 }}>
              Clear Highlight ({highlightedPath.path_id})
            </button>
          )}
          <button className="btn" onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.1).toFixed(1))))} title="Zoom Out" style={{ padding: "5px 8px" }}>
            <ZoomOut size={13} />
          </button>
          <span className="mono tabular" style={{ fontSize: 11, color: "#94a3b8", minWidth: 38, textAlign: "center" }}>
            {Math.round(zoom * 100)}%
          </span>
          <button className="btn" onClick={() => setZoom((z) => Math.min(1.35, Number((z + 0.1).toFixed(1))))} title="Zoom In" style={{ padding: "5px 8px" }}>
            <ZoomIn size={13} />
          </button>
          <button className="btn" onClick={() => { setZoom(1.0); setLayerFilter("all"); onClearHighlight?.(); }} title="Reset View" style={{ padding: "5px 8px" }}>
            <RotateCcw size={13} />
          </button>
        </div>
      </div>

      {/* Interactive SVG Canvas */}
      <div
        style={{
          width: "100%",
          overflow: "auto",
          background: "#080d18",
          borderRadius: 8,
          border: "1px solid rgba(148,163,184,0.16)",
          padding: 10,
          maxHeight: 560,
        }}
      >
        <svg
          viewBox={`0 0 1010 ${positioned.height}`}
          style={{ width: `${Math.round(zoom * 100)}%`, minWidth: 780, height: "auto", display: "block" }}
        >
          <defs>
            <marker id="arrowMute" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6 Z" fill="#475569" />
            </marker>
            <marker id="arrowHot" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#f43f5e" />
            </marker>
          </defs>

          {filtered.edges.map((e, i) => {
            const src = positioned.coords[e.source];
            const dst = positioned.coords[e.target];
            if (!src || !dst) return null;
            const x1 = src.x + 86;
            const y1 = src.y;
            const x2 = dst.x - 88;
            const y2 = dst.y;
            const cx = (x1 + x2) / 2;

            const isPathHit = highlightEdgeSet ? highlightEdgeSet.has(`${e.source}->${e.target}`) : false;
            const isDanger = isPathHit || e.relation.includes("Applicable") || e.relation.includes("Dangling") || e.relation.includes("UNDOC");
            const dimmed = highlightEdgeSet ? !isPathHit : false;
            const edgeKey = `${e.source}->${e.target}-${i}`;

            return (
              <g
                key={edgeKey}
                style={{ opacity: dimmed ? 0.14 : 1, transition: "opacity 0.2s ease" }}
                onMouseEnter={() => setHoverEdge(`${e.relation} (${e.source.split(":")[1]} -> ${e.target.split(":")[1]})`)}
                onMouseLeave={() => setHoverEdge(null)}
              >
                <path
                  d={`M${x1},${y1} C${cx},${y1} ${cx},${y2} ${x2},${y2}`}
                  fill="none"
                  stroke={isPathHit ? "#22d3ee" : isDanger ? "#f43f5e" : "#334155"}
                  strokeWidth={isPathHit ? 2.6 : isDanger ? 1.8 : 1.2}
                  strokeDasharray={e.relation.includes("DEPENDS_ON") ? "4 3" : undefined}
                  markerEnd={isDanger || isPathHit ? "url(#arrowHot)" : "url(#arrowMute)"}
                />
              </g>
            );
          })}

          {Object.values(positioned.coords).map(({ x, y, node }) => {
            const st = nodeTheme(node);
            const label = String(node.label || node.id);
            const shortLabel = label.length > 24 ? `${label.slice(0, 22)}..` : label;
            const isDimmed = highlightNodeSet ? !highlightNodeSet.has(node.id) : false;
            const isSelected = highlightNodeSet ? highlightNodeSet.has(node.id) : false;

            return (
              <g
                key={node.id}
                transform={`translate(${x - 86}, ${y - 28})`}
                style={{ cursor: "pointer", opacity: isDimmed ? 0.22 : 1, transition: "opacity 0.2s ease" }}
                onClick={() => onSelectNode(node)}
              >
                <rect
                  width="172"
                  height="56"
                  rx="7"
                  fill={st.fill}
                  stroke={isSelected ? "#22d3ee" : st.stroke}
                  strokeWidth={isSelected ? "2.4" : "1.4"}
                />
                <text x="10" y="16" fill={st.accent} fontSize="8.2" fontWeight="800" letterSpacing="0.04em">
                  {st.tag}
                </text>
                {node.risk !== undefined && (
                  <text x="162" y="16" textAnchor="end" fill={node.risk >= 75 ? "#fda4af" : "#67e8f9"} fontSize="9" fontWeight="800">
                    {node.risk}
                  </text>
                )}
                <text x="10" y="34" fill="#f8fafc" fontSize="10.5" fontWeight="700">
                  {shortLabel}
                </text>
                <text x="10" y="47" fill="#94a3b8" fontSize="8.5">
                  {node.role ? node.role : node.state || node.auth || "Inspect raw proof"}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 8, fontSize: 11, color: "#64748b" }}>
        <span>{hoverEdge ? `Edge: ${hoverEdge}` : "Click any node to open Raw Evidence Drawer, or select an Attack Path card to trace its blast radius."}</span>
        <span className="mono">{filtered.nodes.length} nodes · {filtered.edges.length} edges</span>
      </div>
    </div>
  );
};
