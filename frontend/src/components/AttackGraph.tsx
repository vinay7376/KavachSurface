import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Maximize2, RotateCcw, ZoomIn, ZoomOut } from "lucide-react";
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
  Organisation: 120,
  Host: 400,
  ShadowHost: 400,
  UndocAPI: 720,
  ThirdParty: 720,
  OSS: 720,
  CVE: 1030,
};

function nodeTheme(node: Record<string, any>) {
  switch (node.kind) {
    case "Organisation":
      return { fill: "#0c1b30", stroke: "#22d3ee", accent: "#67e8f9", bar: "#22d3ee", tag: "SCOPE ROOT" };
    case "ShadowHost":
      return { fill: "#21101a", stroke: "#f43f5e", accent: "#fda4af", bar: "#f43f5e", tag: `SHADOW · ${node.env || "PROD"}` };
    case "Host":
      return { fill: "#101b30", stroke: "#3b82f6", accent: "#93c5fd", bar: "#3b82f6", tag: `${node.env || "HOST"}` };
    case "UndocAPI":
      return { fill: "#1f180e", stroke: "#f59e0b", accent: "#fde68a", bar: "#f59e0b", tag: "UNDOC API" };
    case "OSS":
      return { fill: "#17142e", stroke: "#818cf8", accent: "#c7d2fe", bar: "#818cf8", tag: "OSS SBOM" };
    case "ThirdParty":
      return {
        fill: "#1b160e",
        stroke: node.cname_status === "Potential Dangling CNAME" ? "#f43f5e" : "#f59e0b",
        accent: "#fde68a",
        bar: node.cname_status === "Potential Dangling CNAME" ? "#f43f5e" : "#f59e0b",
        tag: node.cname_status === "Potential Dangling CNAME" ? "DANGLING CNAME?" : node.dep_kind || "3RD PARTY",
      };
    case "CVE":
      return { fill: "#240f17", stroke: "#f43f5e", accent: "#fda4af", bar: "#ef4444", tag: node.kev ? "CISA KEV" : "CVE" };
    default:
      return { fill: "#101829", stroke: "#475569", accent: "#cbd5e1", bar: "#64748b", tag: "NODE" };
  }
}

export const AttackGraph: React.FC<Props> = ({ graph, highlightedPath, onClearHighlight, onSelectNode }) => {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef<{ active: boolean; sx: number; sy: number; ox: number; oy: number; moved: boolean }>({
    active: false,
    sx: 0,
    sy: 0,
    ox: 0,
    oy: 0,
    moved: false,
  });

  const [layerFilter, setLayerFilter] = useState<LayerFilter>("all");
  const [scale, setScale] = useState<number>(0.85);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 18, y: 12 });
  const [dragging, setDragging] = useState(false);
  const [hoverNodeId, setHoverNodeId] = useState<string | null>(null);
  const [hoverEdgeLabel, setHoverEdgeLabel] = useState<string | null>(null);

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
      const x = COL_X[n.kind] ?? 720;
      const colIdx = x < 240 ? 0 : x < 550 ? 1 : x < 880 ? 2 : 3;
      layers[colIdx].push(n);
    }

    const maxRows = Math.max(1, ...Object.values(layers).map((arr) => arr.length));
    const worldW = 1170;
    const worldH = Math.max(520, maxRows * 78 + 48);
    const coords: Record<string, { x: number; y: number; node: Record<string, any> }> = {};

    for (const [colStr, arr] of Object.entries(layers)) {
      const col = Number(colStr);
      const x = [125, 400, 720, 1025][col];
      const spacing = worldH / (arr.length + 1);
      arr.forEach((n, idx) => {
        coords[n.id] = { x, y: spacing * (idx + 1), node: n };
      });
    }
    return { coords, worldW, worldH };
  }, [filtered]);

  const fitView = useCallback(() => {
    const vp = viewportRef.current;
    const vpW = vp?.clientWidth || 880;
    const vpH = vp?.clientHeight || 560;
    const nextScale = Math.max(0.42, Math.min(1.05, Math.min((vpW - 24) / positioned.worldW, (vpH - 24) / positioned.worldH)));
    const nextX = (vpW - positioned.worldW * nextScale) / 2;
    const nextY = Math.max(8, (vpH - positioned.worldH * nextScale) / 2);
    setScale(Number(nextScale.toFixed(2)));
    setPan({ x: Math.round(nextX), y: Math.round(nextY) });
  }, [positioned.worldW, positioned.worldH]);

  useEffect(() => {
    const id = requestAnimationFrame(() => fitView());
    return () => cancelAnimationFrame(id);
  }, [fitView]);

  const highlightNodeSet = useMemo(() => {
    if (highlightedPath) return new Set(highlightedPath.nodes);
    if (hoverNodeId) {
      const nbrs = new Set<string>([hoverNodeId]);
      for (const e of filtered.edges) {
        if (e.source === hoverNodeId) nbrs.add(e.target);
        if (e.target === hoverNodeId) nbrs.add(e.source);
      }
      return nbrs;
    }
    return null;
  }, [highlightedPath, hoverNodeId, filtered.edges]);

  const highlightEdgeSet = useMemo(() => {
    if (highlightedPath) return new Set(highlightedPath.edges.map((e) => `${e.from}->${e.to}`));
    if (hoverNodeId) {
      const set = new Set<string>();
      for (const e of filtered.edges) {
        if (e.source === hoverNodeId || e.target === hoverNodeId) {
          set.add(`${e.source}->${e.target}`);
        }
      }
      return set;
    }
    return null;
  }, [highlightedPath, hoverNodeId, filtered.edges]);

  return (
    <div>
      {/* Graph Toolbar */}
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10, marginBottom: 12 }}>
        <div className="subtabs" role="tablist" aria-label="2D Graph Layer Filters">
          {(
            [
              ["all", "All Nodes"],
              ["shadow", "Shadow & Undoc"],
              ["supply", "3rd-Party & SBOM"],
              ["cve", "CVE Links"],
            ] as Array<[LayerFilter, string]>
          ).map(([k, lbl]) => (
            <button
              type="button"
              key={k}
              role="tab"
              aria-selected={layerFilter === k}
              className={`subtab ${layerFilter === k ? "active" : ""}`}
              onClick={() => setLayerFilter(k)}
            >
              {lbl}
            </button>
          ))}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          {highlightedPath && (
            <button type="button" className="btn btn-sm btn-amber" onClick={onClearHighlight}>
              Clear Trace ({highlightedPath.path_id})
            </button>
          )}
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setScale((s) => Math.max(0.35, Number((s - 0.12).toFixed(2))))}
            title="Zoom Out"
            aria-label="Zoom out graph"
          >
            <ZoomOut size={14} />
          </button>
          <span className="mono tabular" style={{ fontSize: 12, color: "#334155", fontWeight: 700, minWidth: 44, textAlign: "center" }}>
            {Math.round(scale * 100)}%
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setScale((s) => Math.min(1.8, Number((s + 0.12).toFixed(2))))}
            title="Zoom In"
            aria-label="Zoom in graph"
          >
            <ZoomIn size={14} />
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={fitView}
            title="Fit entire graph to screen"
          >
            <Maximize2 size={13} /> Fit
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setLayerFilter("all");
              onClearHighlight?.();
              fitView();
            }}
            title="Reset filter and view"
            aria-label="Reset graph view"
          >
            <RotateCcw size={14} />
          </button>
        </div>
      </div>

      {/* Interactive Pan/Zoom Canvas (Zero Ugly Scrollbars) */}
      <div
        ref={viewportRef}
        style={{
          position: "relative",
          width: "100%",
          height: 560,
          overflow: "hidden",
          background: "#070b14",
          backgroundImage: "radial-gradient(rgba(34,211,238,0.12) 1px, transparent 1px)",
          backgroundSize: "24px 24px",
          borderRadius: 10,
          border: "1px solid var(--border-default)",
          cursor: dragging ? "grabbing" : "grab",
          userSelect: "none",
        }}
        onMouseDown={(e) => {
          dragRef.current = { active: true, sx: e.clientX, sy: e.clientY, ox: pan.x, oy: pan.y, moved: false };
          setDragging(true);
        }}
        onMouseMove={(e) => {
          if (!dragRef.current.active) return;
          const dx = e.clientX - dragRef.current.sx;
          const dy = e.clientY - dragRef.current.sy;
          if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragRef.current.moved = true;
          setPan({ x: dragRef.current.ox + dx, y: dragRef.current.oy + dy });
        }}
        onMouseUp={() => {
          dragRef.current.active = false;
          setDragging(false);
        }}
        onMouseLeave={() => {
          dragRef.current.active = false;
          setDragging(false);
        }}
        onWheel={(e) => {
          e.preventDefault();
          const factor = e.deltaY < 0 ? 0.08 : -0.08;
          setScale((s) => Math.max(0.35, Math.min(1.85, Number((s + factor).toFixed(2)))));
        }}
      >
        {/* Tier Column Header Overlay */}
        <div
          style={{
            position: "absolute",
            top: 10,
            left: 14,
            right: 14,
            display: "flex",
            justifyContent: "space-between",
            pointerEvents: "none",
            fontSize: 10.5,
            fontWeight: 700,
            textTransform: "uppercase",
            letterSpacing: "0.08em",
            color: "#64748b",
            zIndex: 5,
          }}
        >
          <span>1. Scope Root</span>
          <span>2. Exposed &amp; Known Hosts</span>
          <span>3. APIs · Vendors · SBOM</span>
          <span>4. CVE &amp; KEV Impact</span>
        </div>

        <svg width="100%" height="100%" style={{ display: "block", background: "#070b14" }}>
          <defs>
            <marker id="arrowMute" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6 Z" fill="#475569" />
            </marker>
            <marker id="arrowHot" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#f43f5e" />
            </marker>
            <marker id="arrowCyan" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#22d3ee" />
            </marker>
          </defs>

          <g transform={`translate(${pan.x}, ${pan.y}) scale(${scale})`}>
            {filtered.edges.map((e, i) => {
              const src = positioned.coords[e.source];
              const dst = positioned.coords[e.target];
              if (!src || !dst) return null;
              const x1 = src.x + 98;
              const y1 = src.y;
              const x2 = dst.x - 100;
              const y2 = dst.y;
              const cx = (x1 + x2) / 2;

              const isPathHit = highlightEdgeSet ? highlightEdgeSet.has(`${e.source}->${e.target}`) : false;
              const isDanger = e.relation.includes("Applicable") || e.relation.includes("Dangling") || e.relation.includes("UNDOC");
              const dimmed = highlightEdgeSet ? !isPathHit : false;
              const edgeKey = `${e.source}->${e.target}-${i}`;

              return (
                <g
                  key={edgeKey}
                  style={{ opacity: dimmed ? 0.1 : 1, transition: "opacity 0.16s ease" }}
                  onMouseEnter={() => setHoverEdgeLabel(`${e.relation}: ${e.source.split(":")[1]} -> ${e.target.split(":")[1]}`)}
                  onMouseLeave={() => setHoverEdgeLabel(null)}
                >
                  <path
                    d={`M${x1},${y1} C${cx},${y1} ${cx},${y2} ${x2},${y2}`}
                    fill="none"
                    stroke={isPathHit ? "#22d3ee" : isDanger ? "#f43f5e" : "#475569"}
                    strokeWidth={isPathHit ? 2.6 : isDanger ? 1.8 : 1.25}
                    strokeDasharray={e.relation.includes("DEPENDS_ON") ? "5 4" : undefined}
                    markerEnd={isPathHit ? "url(#arrowCyan)" : isDanger ? "url(#arrowHot)" : "url(#arrowMute)"}
                  />
                </g>
              );
            })}

            {Object.values(positioned.coords).map(({ x, y, node }) => {
              const st = nodeTheme(node);
              const label = String(node.label || node.id);
              const shortLabel = label.length > 26 ? `${label.slice(0, 24)}..` : label;
              const isDimmed = highlightNodeSet ? !highlightNodeSet.has(node.id) : false;
              const isSelected = highlightNodeSet ? highlightNodeSet.has(node.id) : false;

              return (
                <g
                  key={node.id}
                  transform={`translate(${x - 98}, ${y - 31})`}
                  style={{ cursor: "pointer", opacity: isDimmed ? 0.2 : 1, transition: "opacity 0.16s ease" }}
                  onMouseEnter={() => setHoverNodeId(node.id)}
                  onMouseLeave={() => setHoverNodeId(null)}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    if (!dragRef.current.moved) onSelectNode(node);
                  }}
                >
                  <rect
                    width="196"
                    height="62"
                    rx="8"
                    fill={st.fill}
                    stroke={isSelected ? "#22d3ee" : st.stroke}
                    strokeWidth={isSelected ? "2.4" : "1.3"}
                  />
                  <rect x="0" y="0" width="4" height="62" rx="2" fill={st.bar} />
                  <text x="12" y="18" fill={st.accent} fontSize="9" fontWeight="800" letterSpacing="0.05em">
                    {st.tag}
                  </text>
                  {node.risk !== undefined && (
                    <text x="184" y="18" textAnchor="end" fill={node.risk >= 75 ? "#fda4af" : "#67e8f9"} fontSize="10" fontWeight="800">
                      {node.risk}
                    </text>
                  )}
                  <text x="12" y="38" fill="#f8fafc" fontSize="11.5" fontWeight="700">
                    {shortLabel}
                  </text>
                  <text x="12" y="53" fill="#94a3b8" fontSize="9.5">
                    {node.role ? node.role : node.state || node.auth || "Click for raw proof"}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginTop: 10, fontSize: 12, color: "#64748b" }}>
        <span>
          {hoverEdgeLabel
            ? hoverEdgeLabel
            : "Drag to pan · Mouse-wheel or +/- to zoom · Hover any node to isolate blast links · Click to inspect proof."}
        </span>
        <span className="mono">{filtered.nodes.length} nodes · {filtered.edges.length} edges</span>
      </div>
    </div>
  );
};
