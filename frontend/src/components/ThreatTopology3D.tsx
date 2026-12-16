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
  halo: string;
  label: string;
  tag: string;
  priority: number;
}

function getKindVisual(node: Record<string, any>) {
  switch (node.kind) {
    case "Organisation":
      return { ring: 0, radius: 19, color: "#12B8A6", halo: "rgba(18, 184, 166, 0.36)", tag: "CORE PERIMETER", priority: 100 };
    case "ShadowHost":
      return { ring: 185, radius: 13.5, color: "#F05252", halo: "rgba(240, 82, 82, 0.34)", tag: `SHADOW · ${node.env || "UAT"}`, priority: 85 + Number(node.risk || 0) * 0.1 };
    case "CVE":
      return { ring: 320, radius: 11.5, color: "#F05252", halo: "rgba(240, 82, 82, 0.38)", tag: node.kev ? "CISA KEV" : "CVE", priority: node.kev ? 88 : 65 };
    case "Host":
      return { ring: 140, radius: 11.5, color: "#38BDF8", halo: "rgba(56, 189, 248, 0.28)", tag: node.env || "PROD", priority: 55 + Number(node.risk || 0) * 0.1 };
    case "ThirdParty":
      return {
        ring: 255,
        radius: 10,
        color: node.cname_status === "Potential Dangling CNAME" ? "#F05252" : "#F5A524",
        halo: "rgba(245, 165, 36, 0.3)",
        tag: node.cname_status === "Potential Dangling CNAME" ? "DANGLING CNAME?" : node.dep_kind || "VENDOR",
        priority: node.cname_status === "Potential Dangling CNAME" ? 80 : 40,
      };
    case "UndocAPI":
      return { ring: 245, radius: 9.5, color: "#F5A524", halo: "rgba(245, 165, 36, 0.3)", tag: "UNDOC API", priority: 45 };
    case "OSS":
      return { ring: 270, radius: 9.5, color: "#22C58B", halo: "rgba(34, 197, 139, 0.3)", tag: "OSS SBOM", priority: 35 };
    default:
      return { ring: 215, radius: 8.5, color: "#9AAFC1", halo: "rgba(154, 175, 193, 0.25)", tag: "NODE", priority: 10 };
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
  const [zoom, setZoom] = useState(compact ? 0.85 : 1.0);
  const [dragging, setDragging] = useState(false);
  const [hovered, setHovered] = useState<{ id: string; label: string; tag: string; risk?: number; x: number; y: number } | null>(null);

  const rotRef = useRef({ rx: 0.36, ry: 0.4 });
  const hoveredIdRef = useRef<string | null>(null);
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
            halo: vis.halo,
            label: String(n.label || n.id),
            tag: vis.tag,
            priority: vis.priority,
          });
        } else {
          const theta = (idx / Math.max(1, count)) * Math.PI * 2 + r * 0.017;
          const elev = Math.sin(idx * 2.1 + r * 0.13) * (r * 0.22);
          list.push({
            id: n.id,
            raw: n,
            x: Math.cos(theta) * r,
            y: elev,
            z: Math.sin(theta) * r,
            radius: vis.radius,
            color: vis.color,
            halo: vis.halo,
            label: String(n.label || n.id),
            tag: vis.tag,
            priority: vis.priority,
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
      return { sx: w / 2 + x1 * scale, sy: h / 2 - 14 + y2 * scale, scale, z2 };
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
      const h = rect.height || (compact ? 340 : 540);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      if (autoSpin && !dragRef.current.active && !hoveredIdRef.current) {
        rotRef.current.ry += 0.0022;
      }

      ctx.fillStyle = "#0B1422";
      ctx.fillRect(0, 0, w, h);

      const bgGrad = ctx.createRadialGradient(w * 0.5, h * 0.48, 12, w * 0.5, h * 0.48, w * 0.52);
      bgGrad.addColorStop(0, "rgba(18, 184, 166, 0.09)");
      bgGrad.addColorStop(0.6, "rgba(23, 42, 61, 0.08)");
      bgGrad.addColorStop(1, "rgba(11, 20, 34, 0)");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, w, h);

      // Orbital depth rings
      [140, 185, 255, 320].forEach((ringR, rIdx) => {
        ctx.beginPath();
        const segs = 64;
        for (let i = 0; i <= segs; i++) {
          const ang = (i / segs) * Math.PI * 2;
          const p = project(Math.cos(ang) * ringR, 0, Math.sin(ang) * ringR, w, h);
          if (i === 0) ctx.moveTo(p.sx, p.sy);
          else ctx.lineTo(p.sx, p.sy);
        }
        ctx.strokeStyle = rIdx === 1 ? "rgba(240, 82, 82, 0.16)" : "rgba(56, 189, 248, 0.14)";
        ctx.lineWidth = 1;
        ctx.stroke();
      });

      // Core perimeter meridian
      const spinPhase = timeMs * 0.0006;
      for (let m = 0; m < 3; m++) {
        ctx.beginPath();
        const tilt = (m * Math.PI) / 3 + spinPhase;
        for (let i = 0; i <= 40; i++) {
          const a = (i / 40) * Math.PI * 2;
          const cx = Math.cos(a) * 50 * Math.cos(tilt);
          const cy = Math.sin(a) * 50;
          const cz = Math.cos(a) * 50 * Math.sin(tilt);
          const p = project(cx, cy, cz, w, h);
          if (i === 0) ctx.moveTo(p.sx, p.sy);
          else ctx.lineTo(p.sx, p.sy);
        }
        ctx.strokeStyle = "rgba(18, 184, 166, 0.22)";
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      const activeHover = hoveredIdRef.current;

      // Edges
      const tNorm = (timeMs * 0.0005) % 1;
      for (let idx = 0; idx < filteredGraph.edges.length; idx++) {
        const e = filteredGraph.edges[idx];
        const src = nodeMap3D[e.source];
        const dst = nodeMap3D[e.target];
        if (!src || !dst) continue;

        const isPathHit = highlightEdges ? highlightEdges.has(`${e.source}->${e.target}`) : false;
        const isHoverHit = activeHover ? e.source === activeHover || e.target === activeHover : false;
        const isHit = isPathHit || isHoverHit;
        const dimmed = highlightEdges ? !isPathHit : activeHover ? !isHoverHit : false;
        const isDanger = isHit || e.relation.includes("Applicable") || e.relation.includes("Dangling") || e.relation.includes("UNDOC");

        const p1 = project(src.x, src.y, src.z, w, h);
        const p2 = project(dst.x, dst.y, dst.z, w, h);
        const pm = project((src.x + dst.x) * 0.5, (src.y + dst.y) * 0.5 - 30, (src.z + dst.z) * 0.5, w, h);

        ctx.beginPath();
        ctx.moveTo(p1.sx, p1.sy);
        ctx.quadraticCurveTo(pm.sx, pm.sy, p2.sx, p2.sy);
        ctx.strokeStyle = isHit
          ? "rgba(18, 184, 166, 0.9)"
          : dimmed
            ? "rgba(108, 131, 153, 0.1)"
            : isDanger
              ? "rgba(240, 82, 82, 0.45)"
              : "rgba(56, 189, 248, 0.2)";
        ctx.lineWidth = isHit ? 2.2 : isDanger ? 1.4 : 1;
        ctx.stroke();

        if (!dimmed && (isHit || isDanger)) {
          const u = (tNorm + idx * 0.17) % 1;
          const inv = 1 - u;
          const px = inv * inv * p1.sx + 2 * inv * u * pm.sx + u * u * p2.sx;
          const py = inv * inv * p1.sy + 2 * inv * u * pm.sy + u * u * p2.sy;

          ctx.beginPath();
          ctx.arc(px, py, isHit ? 3.1 : 2.0, 0, Math.PI * 2);
          ctx.fillStyle = isHit ? "#5EEAD4" : "#FCA5A5";
          ctx.fill();
        }
      }

      // Depth-sorted nodes
      const projected = nodes3D
        .map((n) => {
          const p = project(n.x, n.y, n.z, w, h);
          return { node: n, sx: p.sx, sy: p.sy, sr: Math.max(4.5, n.radius * p.scale), depth: p.z2 };
        })
        .sort((a, b) => b.depth - a.depth);

      projectedRef.current = projected;

      // Render crisp enterprise spheres with restrained depth shading
      const pulse = 0.5 + 0.5 * Math.sin(timeMs * 0.004);
      for (const item of projected) {
        const { node, sx, sy, sr } = item;
        const isHi = (highlightNodes ? highlightNodes.has(node.id) : false) || activeHover === node.id;
        const isDimmed = highlightNodes ? !highlightNodes.has(node.id) : false;

        ctx.save();
        ctx.globalAlpha = isDimmed ? 0.2 : 1;

        if (isHi || node.raw.kind === "Organisation") {
          const haloR = sr * (isHi ? 2.1 : 1.55 + pulse * 0.2);
          const g = ctx.createRadialGradient(sx, sy, sr * 0.25, sx, sy, haloR);
          g.addColorStop(0, isHi ? "rgba(18, 184, 166, 0.36)" : node.halo);
          g.addColorStop(1, "rgba(11, 20, 34, 0)");
          ctx.fillStyle = g;
          ctx.beginPath();
          ctx.arc(sx, sy, haloR, 0, Math.PI * 2);
          ctx.fill();
        }

        const sg = ctx.createRadialGradient(sx - sr * 0.32, sy - sr * 0.32, sr * 0.14, sx, sy, sr);
        sg.addColorStop(0, "#E8F0F6");
        sg.addColorStop(0.35, node.color);
        sg.addColorStop(1, "#0B1422");

        ctx.beginPath();
        ctx.arc(sx, sy, sr, 0, Math.PI * 2);
        ctx.fillStyle = sg;
        ctx.fill();
        ctx.strokeStyle = isHi ? "#5EEAD4" : "rgba(232, 240, 246, 0.38)";
        ctx.lineWidth = isHi ? 2.1 : 0.9;
        ctx.stroke();
        ctx.restore();
      }

      // Collision-free capsule pill labels with category status dot
      const labelCandidates = [...projected]
        .filter((item) => {
          const isHi = (highlightNodes ? highlightNodes.has(item.node.id) : false) || activeHover === item.node.id;
          return isHi || item.node.raw.kind === "Organisation" || item.depth < 90;
        })
        .sort((a, b) => {
          const aHi = (highlightNodes?.has(a.node.id) || activeHover === a.node.id) ? 1000 : 0;
          const bHi = (highlightNodes?.has(b.node.id) || activeHover === b.node.id) ? 1000 : 0;
          return bHi + b.node.priority - b.depth * 0.05 - (aHi + a.node.priority - a.depth * 0.05);
        });

      const placedBoxes: Array<{ x1: number; y1: number; x2: number; y2: number }> = [];
      const maxLabels = compact ? 7 : 13;
      let drawn = 0;

      ctx.font = `600 10.5px "JetBrains Mono", monospace`;
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";

      for (const item of labelCandidates) {
        if (drawn >= maxLabels) break;
        const { node, sx, sy, sr } = item;
        const isHi = (highlightNodes ? highlightNodes.has(node.id) : false) || activeHover === node.id;
        const shortLbl = node.label.length > 21 ? `${node.label.slice(0, 19)}..` : node.label;
        const textW = ctx.measureText(shortLbl).width;
        const pw = textW + 24;
        const ph = 19;
        const lx = Math.max(pw / 2 + 8, Math.min(w - pw / 2 - 8, sx));
        const ly = Math.max(ph / 2 + 8, Math.min(h - ph / 2 - 34, sy + sr + 14));

        const box = { x1: lx - pw / 2 - 4, y1: ly - ph / 2 - 3, x2: lx + pw / 2 + 4, y2: ly + ph / 2 + 3 };
        const overlaps = placedBoxes.some(
          (b) => !(box.x2 < b.x1 || box.x1 > b.x2 || box.y2 < b.y1 || box.y1 > b.y2)
        );
        if (overlaps && !isHi) continue;

        placedBoxes.push(box);
        drawn += 1;

        ctx.save();
        ctx.fillStyle = isHi ? "rgba(23, 42, 61, 0.96)" : "rgba(14, 27, 44, 0.92)";
        ctx.strokeStyle = isHi ? "#12B8A6" : "rgba(154, 175, 193, 0.28)";
        ctx.lineWidth = isHi ? 1.3 : 1;
        ctx.beginPath();
        ctx.roundRect(lx - pw / 2, ly - ph / 2, pw, ph, 9.5);
        ctx.fill();
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(lx - pw / 2 + 9, ly, 2.8, 0, Math.PI * 2);
        ctx.fillStyle = node.color;
        ctx.fill();

        ctx.fillStyle = isHi ? "#5EEAD4" : "#E8F0F6";
        ctx.fillText(shortLbl, lx - pw / 2 + 16, ly + 0.5);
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
    const items = [...projectedRef.current].reverse();
    for (const it of items) {
      const dx = mx - it.sx;
      const dy = my - it.sy;
      if (dx * dx + dy * dy <= (it.sr + 9) * (it.sr + 9)) {
        return { ...it, mx, my };
      }
    }
    return null;
  }

  return (
    <div>
      {!compact && (
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
          <div className="subtabs" role="tablist" aria-label="3D Graph Layer Filters">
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
            <button type="button" className="btn btn-sm" onClick={() => setAutoSpin((s) => !s)}>
              {autoSpin ? <Pause size={13} /> : <Play size={13} />} {autoSpin ? "Pause Orbit" : "Auto Orbit"}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.12).toFixed(2))))}
              aria-label="Zoom out 3D"
              style={{ padding: "0 10px" }}
            >
              <ZoomOut size={13} />
            </button>
            <span className="mono tabular" style={{ fontSize: 12, color: "#E8F0F6", fontWeight: 700, minWidth: 42, textAlign: "center" }}>
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setZoom((z) => Math.min(1.65, Number((z + 0.12).toFixed(2))))}
              aria-label="Zoom in 3D"
              style={{ padding: "0 10px" }}
            >
              <ZoomIn size={13} />
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                rotRef.current = { rx: 0.36, ry: 0.4 };
                setLayerFilter("all");
                setZoom(compact ? 0.85 : 1.0);
                onClearHighlight?.();
              }}
              aria-label="Reset 3D view"
              style={{ padding: "0 10px" }}
            >
              <RotateCcw size={13} />
            </button>
          </div>
        </div>
      )}

      <div style={{ position: "relative", borderRadius: 12, overflow: "hidden", border: "1px solid var(--border-subtle)", background: "#0B1422" }}>
        <canvas
          ref={canvasRef}
          style={{
            width: "100%",
            height: compact ? 330 : 540,
            display: "block",
            cursor: dragging ? "grabbing" : hovered ? "pointer" : "grab",
          }}
          onWheel={(e) => {
            e.preventDefault();
            const delta = e.deltaY < 0 ? 0.08 : -0.08;
            setZoom((z) => Math.max(0.55, Math.min(1.65, Number((z + delta).toFixed(2)))));
          }}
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
              hoveredIdRef.current = hit.node.id;
              setHovered({ id: hit.node.id, label: hit.node.label, tag: hit.node.tag, risk: hit.node.raw.risk, x: hit.mx, y: hit.my });
            } else if (hovered) {
              hoveredIdRef.current = null;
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
            hoveredIdRef.current = null;
            setDragging(false);
            setHovered(null);
          }}
        />

        {hovered && (
          <div
            style={{
              position: "absolute",
              left: Math.min(hovered.x + 14, 580),
              top: Math.max(10, hovered.y - 42),
              pointerEvents: "none",
              background: "#0E1B2C",
              border: "1px solid rgba(18, 184, 166, 0.55)",
              borderRadius: 12,
              padding: "8px 12px",
              fontSize: 12,
              boxShadow: "0 12px 30px rgba(4, 10, 20, 0.72)",
            }}
          >
            <div style={{ fontSize: 10, fontWeight: 800, color: "#12B8A6" }}>{hovered.tag}</div>
            <div className="mono" style={{ color: "#E8F0F6", fontWeight: 700 }}>{hovered.label}</div>
            {hovered.risk !== undefined && <div style={{ color: "#FCA5A5", fontSize: 11 }}>Composite Risk: {hovered.risk}/100</div>}
          </div>
        )}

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

          {!compact && (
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
              {filteredGraph.nodes.length} nodes · {filteredGraph.edges.length} edges
            </div>
          )}
        </div>
      </div>

      {!compact && (
        <div style={{ marginTop: 9, fontSize: 12, color: "#9AAFC1" }}>
          Drag to orbit 3D twin · Scroll wheel to zoom · Hover any sphere for quick telemetry · Click sphere to inspect forensic proof
        </div>
      )}
    </div>
  );
};
