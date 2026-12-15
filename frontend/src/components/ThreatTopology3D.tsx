import React, { useEffect, useMemo, useRef, useState } from "react";
import { Pause, Play, RotateCcw, ZoomIn, ZoomOut } from "lucide-react";
import type { AttackPath } from "../types";

type LayerFilter = "all" | "shadow" | "supply" | "cve";

interface Props {
  graph: {
    nodes: Array<Record<string, any>>;
    edges: Array<{ source: string; target: string; relation: string }>;
  };
  highlightedPath?: AttackPath | null;
  onClearHighlight?: () => void;
  onSelectNode: (node: Record<string, any>) => void;
  compact?: boolean;
}

interface Node3D {
  id: string;
  raw: Record<string, any>;
  x: number;
  y: number;
  z: number;
  radius: number;
  color: string;
  glow: string;
  label: string;
  tag: string;
}

function getKindVisual(node: Record<string, any>) {
  switch (node.kind) {
    case "Organisation":
      return { ring: 0, radius: 18, color: "#22d3ee", glow: "rgba(34,211,238,0.55)", tag: "CORE PERIMETER" };
    case "Host":
      return { ring: 145, radius: 11, color: "#3b82f6", glow: "rgba(59,130,246,0.45)", tag: node.env || "PROD" };
    case "ShadowHost":
      return { ring: 190, radius: 13, color: "#f43f5e", glow: "rgba(244,63,94,0.65)", tag: `SHADOW · ${node.env || "UAT"}` };
    case "UndocAPI":
      return { ring: 255, radius: 9.5, color: "#f59e0b", glow: "rgba(245,158,11,0.55)", tag: "UNDOC API" };
    case "OSS":
      return { ring: 275, radius: 9.5, color: "#818cf8", glow: "rgba(129,140,248,0.55)", tag: "OSS SBOM" };
    case "ThirdParty":
      return {
        ring: 265,
        radius: 10,
        color: node.cname_status === "Potential Dangling CNAME" ? "#fb7185" : "#fbbf24",
        glow: "rgba(251,191,36,0.5)",
        tag: node.cname_status === "Potential Dangling CNAME" ? "DANGLING CNAME?" : node.dep_kind || "VENDOR",
      };
    case "CVE":
      return { ring: 335, radius: 11, color: "#ef4444", glow: "rgba(239,68,68,0.72)", tag: node.kev ? "CISA KEV" : "CVE" };
    default:
      return { ring: 220, radius: 8, color: "#94a3b8", glow: "rgba(148,163,184,0.35)", tag: "NODE" };
  }
}

export const ThreatTopology3D: React.FC<Props> = ({
  graph,
  highlightedPath,
  onClearHighlight,
  onSelectNode,
  compact = false,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [autoSpin, setAutoSpin] = useState(true);
  const [layerFilter, setLayerFilter] = useState<LayerFilter>("all");
  const [zoom, setZoom] = useState(compact ? 0.88 : 1.0);
  const [dragging, setDragging] = useState(false);
  const [hovered, setHovered] = useState<{ label: string; tag: string; risk?: number; x: number; y: number } | null>(null);

  const rotRef = useRef({ rx: 0.34, ry: 0.4 });
  const dragRef = useRef<{ active: boolean; lx: number; ly: number; moved: boolean }>({
    active: false,
    lx: 0,
    ly: 0,
    moved: false,
  });
  const projectedRef = useRef<Array<{ node: Node3D; sx: number; sy: number; sr: number; depth: number }>>([]);

  const highlightNodes = useMemo(() => (highlightedPath ? new Set(highlightedPath.nodes) : null), [highlightedPath]);
  const highlightEdges = useMemo(
    () => (highlightedPath ? new Set(highlightedPath.edges.map((e) => `${e.from}->${e.to}`)) : null),
    [highlightedPath]
  );

  const filteredGraph = useMemo(() => {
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

  // Build deterministic 3D orbital coordinates
  const nodes3D = useMemo(() => {
    const groups: Record<number, Array<Record<string, any>>> = {};
    for (const n of filteredGraph.nodes) {
      const vis = getKindVisual(n);
      groups[vis.ring] = groups[vis.ring] || [];
      groups[vis.ring].push(n);
    }

    const list: Node3D[] = [];
    for (const [ringStr, items] of Object.entries(groups)) {
      const r = Number(ringStr);
      const count = items.length;
      items.forEach((n, idx) => {
        const vis = getKindVisual(n);
        if (r === 0) {
          list.push({
            id: n.id,
            raw: n,
            x: 0,
            y: 0,
            z: 0,
            radius: vis.radius,
            color: vis.color,
            glow: vis.glow,
            label: String(n.label || n.id),
            tag: vis.tag,
          });
        } else {
          const theta = (idx / Math.max(1, count)) * Math.PI * 2 + r * 0.013;
          const elev = Math.sin(idx * 1.9 + r * 0.1) * (r * 0.24);
          list.push({
            id: n.id,
            raw: n,
            x: Math.cos(theta) * r,
            y: elev,
            z: Math.sin(theta) * r,
            radius: vis.radius,
            color: vis.color,
            glow: vis.glow,
            label: String(n.label || n.id),
            tag: vis.tag,
          });
        }
      });
    }
    return list;
  }, [filteredGraph.nodes]);

  const nodeMap3D = useMemo(() => {
    const m: Record<string, Node3D> = {};
    for (const n of nodes3D) m[n.id] = n;
    return m;
  }, [nodes3D]);

  useEffect(() => {
    let raf = 0;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const project = (x: number, y: number, z: number, w: number, h: number) => {
      const { rx, ry } = rotRef.current;
      const cosY = Math.cos(ry);
      const sinY = Math.sin(ry);
      const x1 = x * cosY - z * sinY;
      const z1 = x * sinY + z * cosY;

      const cosX = Math.cos(rx);
      const sinX = Math.sin(rx);
      const y2 = y * cosX - z1 * sinX;
      const z2 = y * sinX + z1 * cosX;

      const fov = 720 * zoom;
      const viewerDist = 660;
      const scale = fov / Math.max(140, viewerDist + z2);
      return { sx: w / 2 + x1 * scale, sy: h / 2 - 12 + y2 * scale, scale, z2 };
    };

    const drawFrame = (timeMs: number) => {
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        const targetW = Math.round(rect.width * dpr);
        const targetH = Math.round(rect.height * dpr);
        if (canvas.width !== targetW || canvas.height !== targetH) {
          canvas.width = targetW;
          canvas.height = targetH;
        }
      }
      const w = rect.width || 900;
      const h = rect.height || (compact ? 320 : 500);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      if (autoSpin && !dragRef.current.active) {
        rotRef.current.ry += 0.0028;
      }

      // Deep space cyber backdrop
      ctx.fillStyle = "#04070e";
      ctx.fillRect(0, 0, w, h);

      const bgGrad = ctx.createRadialGradient(w * 0.5, h * 0.5, 10, w * 0.5, h * 0.5, w * 0.55);
      bgGrad.addColorStop(0, "rgba(14, 116, 144, 0.16)");
      bgGrad.addColorStop(0.55, "rgba(30, 41, 59, 0.07)");
      bgGrad.addColorStop(1, "rgba(4, 7, 14, 0)");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, w, h);

      // Draw 3D orbital rings
      [145, 190, 265, 335].forEach((ringR, rIdx) => {
        ctx.beginPath();
        const segs = 64;
        for (let i = 0; i <= segs; i++) {
          const ang = (i / segs) * Math.PI * 2;
          const p = project(Math.cos(ang) * ringR, 0, Math.sin(ang) * ringR, w, h);
          if (i === 0) ctx.moveTo(p.sx, p.sy);
          else ctx.lineTo(p.sx, p.sy);
        }
        ctx.strokeStyle = rIdx === 1 ? "rgba(244, 63, 94, 0.16)" : "rgba(56, 189, 248, 0.11)";
        ctx.lineWidth = 1;
        ctx.stroke();
      });

      // Rotating defense wireframe meridian around core
      const spinPhase = timeMs * 0.0008;
      for (let m = 0; m < 3; m++) {
        ctx.beginPath();
        const tilt = (m * Math.PI) / 3 + spinPhase;
        for (let i = 0; i <= 40; i++) {
          const a = (i / 40) * Math.PI * 2;
          const cx = Math.cos(a) * 52 * Math.cos(tilt);
          const cy = Math.sin(a) * 52;
          const cz = Math.cos(a) * 52 * Math.sin(tilt);
          const p = project(cx, cy, cz, w, h);
          if (i === 0) ctx.moveTo(p.sx, p.sy);
          else ctx.lineTo(p.sx, p.sy);
        }
        ctx.strokeStyle = "rgba(34, 211, 238, 0.25)";
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // Draw 3D Edges & Animated Energy Packets
      const tNorm = (timeMs * 0.00055) % 1;
      for (let idx = 0; idx < filteredGraph.edges.length; idx++) {
        const e = filteredGraph.edges[idx];
        const src = nodeMap3D[e.source];
        const dst = nodeMap3D[e.target];
        if (!src || !dst) continue;

        const isHit = highlightEdges ? highlightEdges.has(`${e.source}->${e.target}`) : false;
        const dimmed = highlightEdges ? !isHit : false;
        const isDanger = isHit || e.relation.includes("Applicable") || e.relation.includes("Dangling") || e.relation.includes("UNDOC");

        const p1 = project(src.x, src.y, src.z, w, h);
        const p2 = project(dst.x, dst.y, dst.z, w, h);
        const mx = (src.x + dst.x) * 0.5;
        const my = (src.y + dst.y) * 0.5 - 32;
        const mz = (src.z + dst.z) * 0.5;
        const pm = project(mx, my, mz, w, h);

        ctx.beginPath();
        ctx.moveTo(p1.sx, p1.sy);
        ctx.quadraticCurveTo(pm.sx, pm.sy, p2.sx, p2.sy);
        ctx.strokeStyle = isHit
          ? "rgba(34, 211, 238, 0.92)"
          : dimmed
            ? "rgba(71, 85, 105, 0.12)"
            : isDanger
              ? "rgba(244, 63, 94, 0.52)"
              : "rgba(56, 189, 248, 0.22)";
        ctx.lineWidth = isHit ? 2.4 : isDanger ? 1.5 : 1;
        ctx.stroke();

        // Moving threat/telemetry particle along quadratic spline
        if (!dimmed && (isDanger || idx % 2 === 0)) {
          const u = (tNorm + idx * 0.17) % 1;
          const inv = 1 - u;
          const px = inv * inv * p1.sx + 2 * inv * u * pm.sx + u * u * p2.sx;
          const py = inv * inv * p1.sy + 2 * inv * u * pm.sy + u * u * p2.sy;

          ctx.beginPath();
          ctx.arc(px, py, isHit ? 3.2 : 2.1, 0, Math.PI * 2);
          ctx.fillStyle = isHit ? "#67e8f9" : isDanger ? "#fb7185" : "#38bdf8";
          ctx.fill();
        }
      }

      // Project & depth-sort nodes (back to front)
      const projected = nodes3D
        .map((n) => {
          const p = project(n.x, n.y, n.z, w, h);
          return { node: n, sx: p.sx, sy: p.sy, sr: Math.max(4, n.radius * p.scale), depth: p.z2 };
        })
        .sort((a, b) => b.depth - a.depth);

      projectedRef.current = projected;

      // Render 3D spheres + telemetry labels
      const pulse = 0.5 + 0.5 * Math.sin(timeMs * 0.005);
      for (const item of projected) {
        const { node, sx, sy, sr } = item;
        const isDimmed = highlightNodes ? !highlightNodes.has(node.id) : false;
        const isHi = highlightNodes ? highlightNodes.has(node.id) : false;

        ctx.save();
        ctx.globalAlpha = isDimmed ? 0.18 : 1;

        // Volumetric halo glow for critical/core/highlighted nodes
        if (isHi || node.raw.kind === "Organisation" || node.raw.kind === "ShadowHost" || node.raw.kind === "CVE") {
          const haloR = sr * (isHi ? 2.4 : 1.7 + pulse * 0.35);
          const g = ctx.createRadialGradient(sx, sy, sr * 0.2, sx, sy, haloR);
          g.addColorStop(0, isHi ? "rgba(34,211,238,0.55)" : node.glow);
          g.addColorStop(1, "rgba(0,0,0,0)");
          ctx.fillStyle = g;
          ctx.beginPath();
          ctx.arc(sx, sy, haloR, 0, Math.PI * 2);
          ctx.fill();
        }

        // Specular 3D Sphere Gradient
        const sg = ctx.createRadialGradient(sx - sr * 0.32, sy - sr * 0.32, sr * 0.12, sx, sy, sr);
        sg.addColorStop(0, "#ffffff");
        sg.addColorStop(0.32, node.color);
        sg.addColorStop(1, "#090d16");

        ctx.beginPath();
        ctx.arc(sx, sy, sr, 0, Math.PI * 2);
        ctx.fillStyle = sg;
        ctx.fill();
        ctx.strokeStyle = isHi ? "#67e8f9" : "rgba(255,255,255,0.45)";
        ctx.lineWidth = isHi ? 2 : 0.9;
        ctx.stroke();

        // Concise crisp labels for foreground or highlighted nodes
        if (sr >= 8.5 || isHi || node.raw.kind === "Organisation") {
          const shortLbl = node.label.length > 22 ? `${node.label.slice(0, 20)}..` : node.label;
          ctx.font = `600 ${compact ? 10 : 10.5}px "JetBrains Mono", monospace`;
          ctx.textAlign = "center";
          ctx.fillStyle = isHi ? "#67e8f9" : "#e2e8f0";
          ctx.fillText(shortLbl, sx, sy + sr + 13);
        }

        ctx.restore();
      }

      raf = requestAnimationFrame(drawFrame);
    };

    raf = requestAnimationFrame(drawFrame);
    return () => cancelAnimationFrame(raf);
  }, [nodes3D, nodeMap3D, filteredGraph.edges, autoSpin, zoom, highlightNodes, highlightEdges, compact]);

  function findHit(clientX: number, clientY: number) {
    const canvas = canvasRef.current;
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const mx = clientX - rect.left;
    const my = clientY - rect.top;
    // Search top-most first (reverse depth order)
    const items = [...projectedRef.current].reverse();
    for (const it of items) {
      const dx = mx - it.sx;
      const dy = my - it.sy;
      if (dx * dx + dy * dy <= (it.sr + 8) * (it.sr + 8)) {
        return { ...it, mx, my };
      }
    }
    return null;
  }

  return (
    <div>
      {!compact && (
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 10 }}>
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
                Clear Path ({highlightedPath.path_id})
              </button>
            )}
            <button className="btn" onClick={() => setAutoSpin((s) => !s)} style={{ padding: "5px 9px" }}>
              {autoSpin ? <Pause size={13} /> : <Play size={13} />} {autoSpin ? "Pause Orbit" : "Auto Orbit"}
            </button>
            <button className="btn" onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.1).toFixed(2))))} style={{ padding: "5px 8px" }}>
              <ZoomOut size={13} />
            </button>
            <button className="btn" onClick={() => setZoom((z) => Math.min(1.45, Number((z + 0.1).toFixed(2))))} style={{ padding: "5px 8px" }}>
              <ZoomIn size={13} />
            </button>
            <button
              className="btn"
              onClick={() => {
                rotRef.current = { rx: 0.34, ry: 0.4 };
                setLayerFilter("all");
                setZoom(1.0);
                onClearHighlight?.();
              }}
              style={{ padding: "5px 8px" }}
            >
              <RotateCcw size={13} />
            </button>
          </div>
        </div>
      )}

      <div style={{ position: "relative", borderRadius: 8, overflow: "hidden", border: "1px solid rgba(148,163,184,0.18)", background: "#080d18" }}>
        <canvas
          ref={canvasRef}
          style={{ width: "100%", height: compact ? 310 : 510, display: "block", cursor: dragging ? "grabbing" : "grab" }}
          onMouseDown={(e) => {
            dragRef.current = { active: true, lx: e.clientX, ly: e.clientY, moved: false };
            setDragging(true);
          }}
          onMouseMove={(e) => {
            if (dragRef.current.active) {
              const dx = e.clientX - dragRef.current.lx;
              const dy = e.clientY - dragRef.current.ly;
              if (Math.abs(dx) > 2 || Math.abs(dy) > 2) dragRef.current.moved = true;
              rotRef.current.ry += dx * 0.008;
              rotRef.current.rx = Math.max(-1.1, Math.min(1.1, rotRef.current.rx + dy * 0.006));
              dragRef.current.lx = e.clientX;
              dragRef.current.ly = e.clientY;
            }
            const hit = findHit(e.clientX, e.clientY);
            if (hit) {
              setHovered({ label: hit.node.label, tag: hit.node.tag, risk: hit.node.raw.risk, x: hit.mx, y: hit.my });
            } else if (hovered) {
              setHovered(null);
            }
          }}
          onMouseUp={(e) => {
            const wasClick = !dragRef.current.moved;
            dragRef.current.active = false;
            setDragging(false);
            if (wasClick) {
              const hit = findHit(e.clientX, e.clientY);
              if (hit) onSelectNode(hit.node.raw);
            }
          }}
          onMouseLeave={() => {
            dragRef.current.active = false;
            setDragging(false);
            setHovered(null);
          }}
        />

        {hovered && (
          <div
            style={{
              position: "absolute",
              left: Math.min(hovered.x + 14, 620),
              top: Math.max(10, hovered.y - 38),
              pointerEvents: "none",
              background: "rgba(9, 13, 22, 0.94)",
              border: "1px solid rgba(34,211,238,0.45)",
              borderRadius: 7,
              padding: "6px 9px",
              fontSize: 11,
              boxShadow: "0 8px 24px rgba(0,0,0,0.6)",
            }}
          >
            <div style={{ fontSize: 9.5, fontWeight: 800, color: "#22d3ee" }}>{hovered.tag}</div>
            <div className="mono" style={{ color: "#f8fafc", fontWeight: 700 }}>{hovered.label}</div>
            {hovered.risk !== undefined && <div style={{ color: "#fda4af", fontSize: 10 }}>Composite Risk: {hovered.risk}/100</div>}
          </div>
        )}

        <div
          style={{
            position: "absolute",
            left: 12,
            bottom: 10,
            display: "flex",
            gap: 10,
            background: "rgba(7, 10, 18, 0.8)",
            border: "1px solid rgba(148,163,184,0.16)",
            borderRadius: 6,
            padding: "4px 9px",
            fontSize: 10,
            color: "#94a3b8",
          }}
        >
          <span><span style={{ color: "#22d3ee" }}>●</span> Scope Core</span>
          <span><span style={{ color: "#3b82f6" }}>●</span> Prod</span>
          <span><span style={{ color: "#f43f5e" }}>●</span> Shadow / KEV</span>
          <span><span style={{ color: "#f59e0b" }}>●</span> API / Vendor</span>
          <span><span style={{ color: "#818cf8" }}>●</span> OSS SBOM</span>
        </div>
      </div>
    </div>
  );
};
