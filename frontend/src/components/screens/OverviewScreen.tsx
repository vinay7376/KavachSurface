import React from "react";
import { motion } from "framer-motion";
import { ShieldCheck } from "lucide-react";
import type { AssetRecord, AttackPath, ScanSnapshot } from "../../types";
import {
  CveTriageFunnelChart,
  EnvironmentExposureChart,
  RiskPostureGauge,
  SecurityPostureRadar,
} from "../AnalyticsCharts";
import { ThreatTopology3D } from "../ThreatTopology3D";
import { InfoTooltip, StatCard } from "../UiPrimitives";
import type { DrawerPayload } from "../EvidenceDrawer";

export type NavSection = "overview" | "graph" | "inventories" | "drift" | "ai_sim" | "governance";
export type InventoryTab = "assets" | "infra" | "apis" | "tech" | "cves" | "deps" | "shadow";

interface Props {
  snapshot: ScanSnapshot;
  highlightedPath: AttackPath | null;
  onSelectSection: (s: NavSection) => void;
  onJumpInventory: (tab: InventoryTab, resetCve?: boolean) => void;
  onOpenAssetDrawer: (a: AssetRecord) => void;
  onSelectGraphNode: (drawer: DrawerPayload) => void;
  onTracePath: (p: AttackPath) => void;
}

export const OverviewScreen: React.FC<Props> = ({
  snapshot,
  highlightedPath,
  onSelectSection,
  onJumpInventory,
  onOpenAssetDrawer,
  onSelectGraphNode,
  onTracePath,
}) => {
  const s = snapshot.summary || {};

  const openGraphNodeDrawer = (node: Record<string, any>) => {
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
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* 5 Executive KPI Cards */}
      <section className="q5-grid" aria-label="Executive Risk KPIs">
        <StatCard
          label="1. What is Exposed?"
          value={`${s.total_assets ?? 0} Hosts`}
          meta={`${s.shadow_assets ?? 0} Shadow IT · ${s.total_apis ?? 0} APIs (${s.undocumented_apis ?? 0} Undoc)`}
          accentColor="#14b8a6"
          onClick={() => onJumpInventory("assets")}
        />
        <StatCard
          label="2. What Do We Depend On?"
          value={`${(s.third_party_deps ?? 0) + (s.oss_packages ?? 0)} Deps`}
          meta={`${s.third_party_deps ?? 0} 3rd-Party SaaS/JS · ${s.oss_packages ?? 0} OSS SBOM`}
          accentColor="#38bdf8"
          onClick={() => onJumpInventory("deps")}
        />
        <StatCard
          label="3. What is Vulnerable?"
          value={`${s.applicable_p0_cves ?? 0} P0s`}
          valueColor="#fca5a5"
          meta={`From ${s.total_cves ?? 0} raw (${s.cve_state_breakdown?.["Unknown / Requires Validation"] ?? 0} Unknown)`}
          accentColor="#ef4444"
          onClick={() => onJumpInventory("cves", true)}
        />
        <StatCard
          label="4. What Has Changed?"
          value={`${s.drift_events_count ?? 0} Drifts`}
          valueColor="#fcd34d"
          meta="Host, TLS, API, SBOM & Tech Version diffs"
          accentColor="#f59e0b"
          onClick={() => onSelectSection("drift")}
        />
        <StatCard
          label="5. Where is Top Risk?"
          value={`${s.highest_risk_score ?? 0} / 100`}
          valueColor="#67e8f9"
          meta={String(s.highest_risk_asset || "None")}
          monoMeta
          accentColor="#3b82f6"
          onClick={() => snapshot.assets[0] && onOpenAssetDrawer(snapshot.assets[0])}
        />
      </section>

      {/* Live 3D Twin + 6-Axis Radar */}
      <section className="hero-3d-stage">
        <div className="surface" style={{ padding: "14px 16px" }}>
          <div className="surface-head" style={{ marginBottom: 8 }}>
            <div>
              <div className="surface-title">Live 3D Attack Surface &amp; Supply-Chain Twin</div>
              <div className="surface-sub">
                Interactive orbital telemetry · Drag to rotate, click any sphere for raw proof
              </div>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => onSelectSection("graph")}>
              Expand 3D Lab
            </button>
          </div>
          <ThreatTopology3D
            graph={snapshot.graph}
            highlightedPath={highlightedPath}
            compact
            onSelectNode={openGraphNodeDrawer}
          />
        </div>
        <SecurityPostureRadar snapshot={snapshot} />
      </section>

      {/* 3-Column Posture & Funnel Charts */}
      <section className="charts-3col">
        <RiskPostureGauge
          avgRisk={Number(s.avg_risk_score || 0)}
          peakRisk={Number(s.highest_risk_score || 0)}
          topAsset={snapshot.assets[0]}
        />
        <CveTriageFunnelChart cves={snapshot.cves} ablation={snapshot.ai_ablation} />
        <EnvironmentExposureChart assets={snapshot.assets} />
      </section>

      {/* AU Bank / RBI CSF Control Coverage */}
      {s.rbi_csf_posture && (
        <section className="surface" style={{ padding: "14px 16px" }}>
          <div className="surface-head" style={{ marginBottom: 10 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
              <div>
                <div className="surface-title" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  AU Bank / RBI Cyber Security Framework (RBI CSF) Control Coverage
                  <InfoTooltip text="Calculated strictly from observed passive telemetry (WAF edge presence, CMDB match, OpenAPI/Swagger documentation, clean OSS dependencies, and TLS/DMARC posture)." />
                </div>
                <div className="surface-sub">
                  Real-time compliance posture derived strictly from observed passive telemetry
                </div>
              </div>
            </div>
            <span className="badge b-cyan">
              <ShieldCheck size={11} /> RBI Cyber Audit Ready
            </span>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(195px, 1fr))", gap: 10 }}>
            {Object.entries(s.rbi_csf_posture as Record<string, number>).map(([controlName, pct]) => {
              const barColor = pct >= 75 ? "#10b981" : pct >= 50 ? "#f59e0b" : "#ef4444";
              return (
                <div key={controlName} className="surface-inset" style={{ padding: "10px 12px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 11, marginBottom: 7, gap: 6 }}>
                    <span style={{ color: "#cbd5e1", fontWeight: 600 }}>{controlName}</span>
                    <span className="mono tabular" style={{ color: barColor, fontWeight: 800 }}>
                      {pct}%
                    </span>
                  </div>
                  <div style={{ height: 5, background: "#1e293b", borderRadius: 99, overflow: "hidden" }}>
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${Math.min(100, Math.max(0, pct))}%` }}
                      transition={{ duration: 0.35, ease: "easeOut" }}
                      style={{ height: "100%", background: barColor, borderRadius: 99 }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Top Prioritised Attack Paths */}
      <section className="surface">
        <div className="surface-head">
          <div>
            <div className="surface-title">Top Prioritised Attack Paths &amp; Blast Radius</div>
            <div className="surface-sub">
              Click any attack path card to trace its exact blast radius in the interactive graph
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={() => onSelectSection("graph")}>
            Open Full Graph
          </button>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(310px, 1fr))", gap: 10 }}>
          {snapshot.attack_paths.slice(0, 6).map((p) => (
            <button
              type="button"
              key={p.path_id}
              onClick={() => onTracePath(p)}
              className="surface-inset"
              style={{ textAlign: "left", cursor: "pointer", padding: "11px 13px", borderColor: "var(--border-subtle)" }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 5, gap: 8 }}>
                <strong style={{ fontSize: 12.2, color: "#f8fafc" }}>{p.title}</strong>
                <span className={`badge ${p.severity === "Critical" ? "b-red" : p.severity === "High" ? "b-amber" : "b-blue"}`}>
                  {p.severity}
                </span>
              </div>
              <div style={{ fontSize: 11.5, color: "#94a3b8", marginBottom: 6, lineHeight: 1.45 }}>
                {p.ai_explanation}
              </div>
              <div className="mono" style={{ fontSize: 10, color: "#22d3ee" }}>
                {p.edges
                  .map((e) => `${e.from.replace(/^(org|host|dep|cve|api):/, "")} -> ${e.to.replace(/^(org|host|dep|cve|api):/, "")}`)
                  .join("  |  ")}
              </div>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
};
