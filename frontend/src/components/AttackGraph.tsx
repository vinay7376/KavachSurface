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

function nodeTheme(node: Record<string, any>) {
  switch (node.kind) {
    case "Organisation":
      return { fill: "#0F2933", stroke: "#12B8A6", accent: "#5EEAD4", dot: "#12B8A6", tag: "SCOPE ROOT" };
    case "ShadowHost":
      return { fill: "#281520", stroke: "#F05252", accent: "#FCA5A5", dot: "#F05252", tag: `SHADOW · ${node.env || "PROD"}` };
    case "Host":
      return { fill: "#12263C", stroke: "#38BDF8", accent: "#7DD3FC", dot: "#38BDF8", tag: `${node.env || "HOST"}` };
    case "UndocAPI":
      return { fill: "#251F14", stroke: "#F5A524", accent: "#FCD34D", dot: "#F5A524", tag: "UNDOC API" };
    case "OSS":
      return { fill: "#102825", stroke: "#22C58B", accent: "#6EE7B7", dot: "#22C58B", tag: "OSS SBOM" };
    case "ThirdParty":
      return {
        fill: "#231D14",
        stroke: node.cname_status === "Potential Dangling CNAME" ? "#F05252" : "#F5A524",
        accent: node.cname_status === "Potential Dangling CNAME" ? "#FCA5A5" : "#FCD34D",
        dot: node.cname_status === "Potential Dangling CNAME" ? "#F05252" : "#F5A524",
        tag: node.cname_status === "Potential Dangling CNAME" ? "DANGLING CNAME?" : node.dep_kind || "3RD PARTY",
      };
    case "CVE":
      return { fill: "#2A141C", stroke: "#F05252", accent: "#FCA5A5", dot: "#F05252", tag: node.kev ? "CISA KEV" : "CVE" };
    default:
      return { fill: "#172A3D", stroke: "#6C8399", accent: "#9AAFC1", dot: "#9AAFC1", tag: "NODE" };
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

  // Split dense Tier-3 (APIs/Vendors vs OSS SBOM) into two sub-lanes so vertical stacking stays compact & legible
  const positioned = useMemo(() => {
    const col0: Array<Record<string, any>> = [];
    const col1: Array<Record<string, any>> = [];
    const col2a: Array<Record<string, any>> = [];
    const col2b: Array<Record<string, any>> = [];
    const col3: Array<Record<string, any>> = [];

    for (const n of filtered.nodes) {
      if (n.kind === "Organisation") col0.push(n);
      else if (n.kind === "Host" || n.kind === "ShadowHost") col1.push(n);
      else if (n.kind === "OSS") col2b.push(n);
      else if (n.kind === "UndocAPI" || n.kind === "ThirdParty") col2a.push(n);
      else if (n.kind === "CVE") col3.push(n);
      else col2a.push(n);
    }

    const activeCols: Array<{ x: number; nodes: Array<Record<string, any>> }> = [];
    if (col0.length) activeCols.push({ x: 118, nodes: col0 });
    if (col1.length) activeCols.push({ x: 365, nodes: col1 });
    if (col2a.length) activeCols.push({ x: 635, nodes: col2a });
    if (col2b.length) activeCols.push({ x: col2a.length ? 895 : 635, nodes: col2b });
    if (col3.length) activeCols.push({ x: col2a.length && col2b.length ? 1145 : 895, nodes: col3 });

    const maxRows = Math.max(1, ...activeCols.map((c) => c.nodes.length));
    const worldW = activeCols.length > 0 ? activeCols[activeCols.length - 1].x + 125 : 1040;
    const worldH = Math.max(460, maxRows * 74 + 56);
    const coords: Record<string, { x: number; y: number; node: Record<string, any> }> = {};

    for (const col of activeCols) {
      const spacing = worldH / (col.nodes.length + 1);
      col.nodes.forEach((n, idx) => {
        coords[n.id] = { x: col.x, y: spacing * (idx + 1), node: n };
      });
    }
    return { coords, worldW, worldH };
  }, [filtered]);

  const fitView = useCallback(() => {
    const vp = viewportRef.current;
    const vpW = vp?.clientWidth || 880;
    const vpH = vp?.clientHeight || 560;
    const nextScale = Math.max(0.5, Math.min(1.05, Math.min((vpW - 28) / positioned.worldW, (vpH - 44) / positioned.worldH)));
    const nextX = (vpW - positioned.worldW * nextScale) / 2;
    const nextY = Math.max(24, (vpH - positioned.worldH * nextScale) / 2);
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
      {/* Unified Capsule Graph Toolbar */}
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

        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {highlightedPath && (
            <button type="button" className="btn btn-sm btn-amber" onClick={onClearHighlight}>
              Clear Trace
            </button>
          )}
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setScale((s) => Math.max(0.4, Number((s - 0.12).toFixed(2))))}
            title="Zoom Out"
            aria-label="Zoom out graph"
            style={{ padding: "0 10px" }}
          >
            <ZoomOut size={14} />
          </button>
          <span className="mono tabular" style={{ fontSize: 12, color: "#E8F0F6", fontWeight: 700, minWidth: 42, textAlign: "center" }}>
            {Math.round(scale * 100)}%
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setScale((s) => Math.min(1.85, Number((s + 0.12).toFixed(2))))}
            title="Zoom In"
            aria-label="Zoom in graph"
            style={{ padding: "0 10px" }}
          >
            <ZoomIn size={14} />
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={fitView}
            title="Fit entire graph to viewport"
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
            style={{ padding: "0 10px" }}
          >
            <RotateCcw size={14} />
          </button>
        </div>
      </div>

      {/* Interactive Pan/Zoom Vector Stage */}
      <div
        ref={viewportRef}
        style={{
          position: "relative",
          width: "100%",
          height: 560,
          overflow: "hidden",
          background: "#0B1422",
          backgroundImage: "radial-gradient(rgba(154, 175, 193, 0.14) 1px, transparent 1px)",
          backgroundSize: "24px 24px",
          borderRadius: 12,
          border: "1px solid var(--border-subtle)",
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
          setScale((s) => Math.max(0.4, Math.min(1.85, Number((s + factor).toFixed(2)))));
        }}
      >
        {/* Tier Column Header Overlay */}
        <div
          style={{
            position: "absolute",
            top: 10,
            left: 16,
            right: 16,
            display: "flex",
            justifyContent: "space-between",
            pointerEvents: "none",
            fontSize: 10,
            fontWeight: 700,
            textTransform: "uppercase",
            letterSpacing: "0.08em",
            color: "#9AAFC1",
            zIndex: 5,
          }}
        >
          <span>1. Scope Root</span>
          <span>2. Exposed &amp; Known Hosts</span>
          <span>3. APIs · Vendors · SBOM</span>
          <span>4. CVE &amp; KEV Impact</span>
        </div>

        <svg width="100%" height="100%" style={{ display: "block", background: "transparent" }}>
          <defs>
            <marker id="arrowMute" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6 Z" fill="#4E677E" />
            </marker>
            <marker id="arrowHot" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#F05252" />
            </marker>
            <marker id="arrowTeal" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#12B8A6" />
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
                  style={{ opacity: dimmed ? 0.12 : 1, transition: "opacity 0.16s ease" }}
                  onMouseEnter={() => setHoverEdgeLabel(`${e.relation}: ${e.source.split(":")[1]} -> ${e.target.split(":")[1]}`)}
                  onMouseLeave={() => setHoverEdgeLabel(null)}
                >
                  <path
                    d={`M${x1},${y1} C${cx},${y1} ${cx},${y2} ${x2},${y2}`}
                    fill="none"
                    stroke={isPathHit ? "#12B8A6" : isDanger ? "#F05252" : "#4E677E"}
                    strokeWidth={isPathHit ? 2.5 : isDanger ? 1.8 : 1.25}
                    strokeDasharray={e.relation.includes("DEPENDS_ON") ? "5 4" : undefined}
                    markerEnd={isPathHit ? "url(#arrowTeal)" : isDanger ? "url(#arrowHot)" : "url(#arrowMute)"}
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
              const isDirectHover = hoverNodeId === node.id;

              return (
                <g
                  key={node.id}
                  transform={`translate(${x - 98}, ${y - 29})`}
                  style={{ cursor: "pointer", opacity: isDimmed ? 0.22 : 1, transition: "opacity 0.16s ease" }}
                  onMouseEnter={() => setHoverNodeId(node.id)}
                  onMouseLeave={() => setHoverNodeId(null)}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    if (!dragRef.current.moved) onSelectNode(node);
                  }}
                >
                  {isDirectHover && (
                    <rect
                      x="-4"
                      y="-4"
                      width="204"
                      height="66"
                      rx="14"
                      fill="none"
                      stroke="#5EEAD4"
                      strokeOpacity="0.48"
                      strokeWidth="2"
                    />
                  )}
                  <rect
                    width="196"
                    height="58"
                    rx="11"
                    fill={isDirectHover ? "#1A3248" : st.fill}
                    stroke={isDirectHover ? "#5EEAD4" : isSelected ? "#12B8A6" : st.stroke}
                    strokeWidth={isDirectHover ? "2.4" : isSelected ? "2.2" : "1.25"}
                  />
                  <circle cx="15" cy="17" r="3.5" fill={st.dot} />
                  <text x="24" y="20" fill={st.accent} fontSize="8.8" fontWeight="700" letterSpacing="0.05em">
                    {st.tag}
                  </text>
                  {node.risk !== undefined && (
                    <text x="184" y="20" textAnchor="end" fill={node.risk >= 75 ? "#FCA5A5" : "#7DD3FC"} fontSize="10" fontWeight="800">
                      {node.risk}
                    </text>
                  )}
                  <text x="12" y="37" fill="#E8F0F6" fontSize="11.5" fontWeight="700">
                    {shortLabel}
                  </text>
                  <text x="12" y="50" fill="#9AAFC1" fontSize="9.2">
                    {node.role ? node.role : node.state || node.auth || "Click to inspect proof"}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>

        {/* Bottom HUD Legend + Node Count */}
        <div
          style={{
            position: "absolute",
            left: 12,
            right: 12,
            bottom: 10,
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 8,
            pointerEvents: "none",
          }}
        >
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: 12,
              background: "rgba(14, 27, 44, 0.92)",
              border: "1px solid rgba(154, 175, 193, 0.22)",
              borderRadius: 9999,
              padding: "5px 13px",
              fontSize: 11,
              color: "#9AAFC1",
            }}
          >
            <span><span style={{ color: "#12B8A6" }}>●</span> Scope Core</span>
            <span><span style={{ color: "#38BDF8" }}>●</span> Prod</span>
            <span><span style={{ color: "#F05252" }}>●</span> Shadow / KEV</span>
            <span><span style={{ color: "#F5A524" }}>●</span> API / Vendor</span>
            <span><span style={{ color: "#22C58B" }}>●</span> OSS SBOM</span>
          </div>

          <div
            className="mono tabular"
            style={{
              background: "rgba(14, 27, 44, 0.92)",
              border: "1px solid rgba(154, 175, 193, 0.22)",
              borderRadius: 9999,
              padding: "5px 12px",
              fontSize: 11,
              color: "#E8F0F6",
            }}
          >
            {filtered.nodes.length} nodes · {filtered.edges.length} edges
          </div>
        </div>
      </div>

      <div style={{ marginTop: 9, fontSize: 12, color: "#9AAFC1", minHeight: 18 }}>
        {hoverNodeId ? (
          <span className="mono" style={{ color: "#5EEAD4" }}>
            Hovering: {String(positioned.coords[hoverNodeId]?.node?.label || hoverNodeId)} · Click node to inspect raw proof
          </span>
        ) : hoverEdgeLabel ? (
          <span className="mono" style={{ color: "#5EEAD4" }}>{hoverEdgeLabel}</span>
        ) : (
          "Drag canvas to pan · Scroll or +/- to zoom · Hover any node to trace links · Click node to inspect proof"
        )}
      </div>
    </div>
  );
};
