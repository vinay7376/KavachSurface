import React from "react";
import { ArrowRight, Network, ShieldAlert, X } from "lucide-react";
import type { AttackPath, ScanSnapshot } from "../../types";
import { AttackGraph } from "../AttackGraph";
import { ThreatTopology3D } from "../ThreatTopology3D";
import { EmptyState } from "../UiPrimitives";
import { buildGraphNodeDrawerPayload } from "../EvidenceDrawer";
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

function formatHopLabel(raw: string): string {
  const clean = raw.replace(/^(org|host|dep|cve|api):/, "");
  const slashIdx = clean.indexOf("/");
  if (slashIdx > 0 && clean.includes(".")) {
    return clean.slice(slashIdx);
  }
  return clean;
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
    onSelectGraphNode(buildGraphNodeDrawerPayload(snapshot, node));
  };

  return (
    <div className="split-graph">
      <div className="surface">
        <div className="surface-head" style={{ marginBottom: 14 }}>
          <div>
            <div className="surface-title">Attack Surface &amp; Supply-Chain Topology</div>
            <div className="surface-sub">
              Explore live orbital relationships in 3D or trace step-by-step exposure paths in the 2D DAG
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

      {/* Attack Paths Side Panel — Automatically Stretches to Match Left Card Height */}
      <div className="surface split-graph-paths-panel">
        <div className="surface-head" style={{ marginBottom: 2 }}>
          <div>
            <div className="surface-title">Prioritised Attack Paths ({snapshot.attack_paths.length})</div>
            <div className="surface-sub">Click any path below to isolate its kill chain on the graph</div>
          </div>
          {highlightedPath ? (
            <button
              type="button"
              className="btn btn-sm btn-amber"
              onClick={onClearHighlight}
              title="Clear highlighted attack path"
            >
              <X size={12} /> Tracing
            </button>
          ) : (
            <span className="badge b-cyan">Interactive</span>
          )}
        </div>

        <div className="split-graph-paths-scroll">
          {snapshot.attack_paths.length === 0 ? (
            <EmptyState
              icon={<Network size={18} />}
              title="No High-Risk Attack Paths"
              description="No exploitable exposure chains or supply-chain paths were flagged for this target snapshot."
            />
          ) : (
            snapshot.attack_paths.map((p, pIdx) => {
              const active = highlightedPath?.path_id === p.path_id;
              const sevColor = p.severity === "Critical" ? "#F05252" : p.severity === "High" ? "#F5A524" : "#38BDF8";
              return (
                <button
                  type="button"
                  key={p.path_id}
                  onClick={() => onTogglePath(p)}
                  className="surface-inset interactive-card"
                  style={{
                    textAlign: "left",
                    cursor: "pointer",
                    borderColor: active ? "#12B8A6" : "rgba(154, 175, 193, 0.16)",
                    borderRadius: 12,
                    background: active ? "rgba(18, 184, 166, 0.14)" : "#101C2E",
                    padding: "13px 14px",
                    display: "flex",
                    flexDirection: "column",
                    gap: 9,
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span
                        style={{
                          width: 8,
                          height: 8,
                          borderRadius: "50%",
                          background: active ? "#12B8A6" : sevColor,
                          flexShrink: 0,
                        }}
                      />
                      <span className="mono" style={{ fontSize: 10.5, fontWeight: 700, color: "#9AAFC1" }}>
                        PATH {String(pIdx + 1).padStart(2, "0")}
                      </span>
                      <span className="mono tabular" style={{ fontSize: 10.5, color: "#6C8399" }}>
                        · {Math.round(p.confidence * 100)}% conf
                      </span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span className="path-hover-cue mono" style={{ fontSize: 10.5, fontWeight: 700 }}>
                        {active ? "Active" : "Trace →"}
                      </span>
                      <span className={`badge ${p.severity === "Critical" ? "b-red" : p.severity === "High" ? "b-amber" : "b-cyan"}`}>
                        {p.severity}
                      </span>
                    </div>
                  </div>

                  <strong style={{ fontSize: 13.5, color: "#E8F0F6", lineHeight: 1.35 }}>{p.title}</strong>

                  <div style={{ fontSize: 12, color: "#9AAFC1", lineHeight: 1.48 }}>{p.ai_explanation}</div>

                  {p.blast_radius_summary &&
                    p.blast_radius_summary.trim() !== p.ai_explanation?.trim() && (
                      <div
                        style={{
                          display: "flex",
                          alignItems: "flex-start",
                          gap: 6,
                          fontSize: 11.5,
                          color: "#CBD5E1",
                          background: "rgba(23, 42, 61, 0.72)",
                          borderRadius: 8,
                          padding: "6px 9px",
                        }}
                      >
                        <ShieldAlert size={13} color={sevColor} style={{ marginTop: 1, flexShrink: 0 }} />
                        <span>{p.blast_radius_summary}</span>
                      </div>
                    )}

                  <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 5, paddingTop: 4 }}>
                    {p.nodes.map((rawHop, idx) => {
                      const fullLabel = rawHop.replace(/^(org|host|dep|cve|api):/, "");
                      const shortLabel = formatHopLabel(rawHop);
                      return (
                        <React.Fragment key={`${rawHop}-${idx}`}>
                          <span
                            className="mono"
                            title={fullLabel}
                            style={{
                              fontSize: 10.5,
                              padding: "3px 9px",
                              borderRadius: 9999,
                              background: active ? "rgba(18, 184, 166, 0.18)" : "#172A3D",
                              border: active ? "1px solid rgba(18, 184, 166, 0.45)" : "1px solid rgba(154, 175, 193, 0.22)",
                              color: active ? "#5EEAD4" : "#E8F0F6",
                              fontWeight: 600,
                              maxWidth: "100%",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {shortLabel}
                          </span>
                          {idx < p.nodes.length - 1 && <ArrowRight size={11} color="#6C8399" />}
                        </React.Fragment>
                      );
                    })}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
