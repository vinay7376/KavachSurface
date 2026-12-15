import React from "react";
import { ArrowRight, Network } from "lucide-react";
import type { AttackPath, ScanSnapshot } from "../../types";
import { AttackGraph } from "../AttackGraph";
import { ThreatTopology3D } from "../ThreatTopology3D";
import { EmptyState } from "../UiPrimitives";
import type { DrawerPayload } from "../EvidenceDrawer";

interface Props {
  snapshot: ScanSnapshot;
  graphMode: "3d" | "2d";
  highlightedPath: AttackPath | null;
  onChangeMode: (mode: "3d" | "2d") => void;
  onClearHighlight: () => void;
  onTogglePath: (p: AttackPath) => void;
  onSelectGraphNode: (drawer: DrawerPayload) => void;
}

export const GraphScreen: React.FC<Props> = ({
  snapshot,
  graphMode,
  highlightedPath,
  onChangeMode,
  onClearHighlight,
  onTogglePath,
  onSelectGraphNode,
}) => {
  const handleNodeSelect = (node: Record<string, any>) => {
    const evIds: string[] = node.evidence_ids || [];
    onSelectGraphNode({
      title: String(node.label || node.id),
      subtitle: `Node Kind: ${node.kind}`,
      confidence: node.confidence,
      badge: node.state || node.env || node.dep_kind || node.kind,
      details: [
        {
          label: "Node Telemetry",
          value: JSON.stringify({
            env: node.env,
            role: node.role,
            risk: node.risk,
            auth: node.auth,
            cname_status: node.cname_status,
          }),
        },
      ],
      evidenceList: evIds.map((id) => snapshot.evidence_store[id]).filter(Boolean),
    });
  };

  return (
    <div className="split-graph">
      <div className="surface">
        <div className="surface-head">
          <div>
            <div className="surface-title">Interactive Attack Surface &amp; Supply-Chain Graph</div>
            <div className="surface-sub">
              Switch cleanly between live 3D Cyber-Twin Orbit &amp; 2D Interactive Pan/Zoom DAG
            </div>
          </div>
          <div className="subtabs" role="tablist" aria-label="Graph Visualization Mode">
            <button
              type="button"
              role="tab"
              aria-selected={graphMode === "3d"}
              className={`subtab ${graphMode === "3d" ? "active" : ""}`}
              onClick={() => onChangeMode("3d")}
            >
              3D Cyber-Twin Orbit
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={graphMode === "2d"}
              className={`subtab ${graphMode === "2d" ? "active" : ""}`}
              onClick={() => onChangeMode("2d")}
            >
              2D Forensic DAG
            </button>
          </div>
        </div>
        {graphMode === "3d" ? (
          <ThreatTopology3D
            graph={snapshot.graph}
            highlightedPath={highlightedPath}
            onClearHighlight={onClearHighlight}
            onSelectNode={handleNodeSelect}
          />
        ) : (
          <AttackGraph
            graph={snapshot.graph}
            highlightedPath={highlightedPath}
            onClearHighlight={onClearHighlight}
            onSelectNode={handleNodeSelect}
          />
        )}
      </div>

      <div className="surface" style={{ display: "flex", flexDirection: "column", gap: 10, maxHeight: 700, overflowY: "auto" }}>
        <div className="surface-head" style={{ marginBottom: 4 }}>
          <div className="surface-title">Attack Paths ({snapshot.attack_paths.length})</div>
          <span className="badge b-red">Click to Trace</span>
        </div>
        {snapshot.attack_paths.length === 0 ? (
          <EmptyState
            icon={<Network size={18} />}
            title="No High-Risk Attack Paths"
            description="No exploitable exposure chains or supply-chain paths were flagged for this target snapshot."
          />
        ) : (
          snapshot.attack_paths.map((p) => {
            const active = highlightedPath?.path_id === p.path_id;
            const sevAccent = p.severity === "Critical" ? "#e11d48" : p.severity === "High" ? "#d97706" : "#2563eb";
            const hops = p.nodes.map((n) => n.replace(/^(org|host|dep|cve|api):/, ""));
            return (
              <button
                type="button"
                key={p.path_id}
                onClick={() => onTogglePath(p)}
                className="surface-inset interactive-card"
                style={{
                  textAlign: "left",
                  cursor: "pointer",
                  borderColor: active ? "#2563eb" : "var(--border-subtle)",
                  borderLeft: `3px solid ${active ? "#2563eb" : sevAccent}`,
                  background: active ? "#eff6ff" : "#f8fafc",
                  padding: "12px 13px",
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 5, gap: 8 }}>
                  <strong style={{ fontSize: 13, color: "#0f172a", lineHeight: 1.35 }}>{p.title}</strong>
                  <span className={`badge ${p.severity === "Critical" ? "b-red" : p.severity === "High" ? "b-amber" : "b-blue"}`}>
                    {p.severity}
                  </span>
                </div>
                <div style={{ fontSize: 12, color: "#475569", marginBottom: 8, lineHeight: 1.45 }}>{p.ai_explanation}</div>
                <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 4 }}>
                  {hops.map((hop, idx) => (
                    <React.Fragment key={`${hop}-${idx}`}>
                      <span
                        className="mono"
                        style={{
                          fontSize: 10.5,
                          padding: "2px 6px",
                          borderRadius: 5,
                          background: "#ffffff",
                          border: "1px solid #cbd5e1",
                          color: "#1e293b",
                          fontWeight: 600,
                        }}
                      >
                        {hop}
                      </span>
                      {idx < hops.length - 1 && <ArrowRight size={10} color="#94a3b8" />}
                    </React.Fragment>
                  ))}
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
};
