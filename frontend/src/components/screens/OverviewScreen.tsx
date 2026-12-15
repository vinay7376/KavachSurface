import React from "react";
import { motion } from "framer-motion";
import {
  Activity,
  ArrowRight,
  Boxes,
  Flame,
  Globe,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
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
  const topAsset = snapshot.assets[0];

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
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Executive Header Strip */}
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <h1 style={{ fontSize: 20, fontWeight: 800, letterSpacing: "-0.02em", color: "#0f172a" }}>
            External Attack Surface Posture
          </h1>
          <span className="badge b-blue">
            <ShieldCheck size={12} /> Passive Mode · {snapshot.target_domain}
          </span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <button type="button" className="btn btn-sm" onClick={() => onJumpInventory("shadow")}>
            Shadow IT ({s.shadow_assets ?? 0})
          </button>
          <button type="button" className="btn btn-sm" onClick={() => onJumpInventory("apis")}>
            Undocumented APIs ({s.undocumented_apis ?? 0})
          </button>
          <button type="button" className="btn btn-sm btn-primary" onClick={() => onSelectSection("ai_sim")}>
            What-If Simulator <ArrowRight size={13} />
          </button>
        </div>
      </div>

      {/* 5 Executive KPI Cards */}
      <section className="q5-grid" aria-label="Executive Risk KPIs">
        <StatCard
          label="1. What is Exposed?"
          value={`${s.total_assets ?? 0} Hosts`}
          meta={`${s.shadow_assets ?? 0} Shadow · ${s.total_apis ?? 0} APIs (${s.undocumented_apis ?? 0} Undoc)`}
          icon={<Globe size={16} />}
          accentColor="#2563eb"
          onClick={() => onJumpInventory("assets")}
        />
        <StatCard
          label="2. What Do We Depend On?"
          value={`${(s.third_party_deps ?? 0) + (s.oss_packages ?? 0)} Deps`}
          meta={`${s.third_party_deps ?? 0} 3rd-Party SaaS · ${s.oss_packages ?? 0} OSS SBOM`}
          icon={<Boxes size={16} />}
          accentColor="#059669"
          onClick={() => onJumpInventory("deps")}
        />
        <StatCard
          label="3. What is Vulnerable?"
          value={`${s.applicable_p0_cves ?? 0} P0s`}
          valueColor="#be123c"
          meta={`From ${s.total_cves ?? 0} raw (${s.cve_state_breakdown?.["Unknown / Requires Validation"] ?? 0} Unknown)`}
          icon={<ShieldAlert size={16} />}
          accentColor="#e11d48"
          onClick={() => onJumpInventory("cves", true)}
        />
        <StatCard
          label="4. What Has Changed?"
          value={`${s.drift_events_count ?? 0} Drifts`}
          valueColor="#b45309"
          meta="Host, TLS, API, SBOM & Tech diffs"
          icon={<Activity size={16} />}
          accentColor="#d97706"
          onClick={() => onSelectSection("drift")}
        />
        <StatCard
          label="5. Where is Top Risk?"
          value={`${s.highest_risk_score ?? 0} / 100`}
          valueColor="#1d4ed8"
          meta={String(s.highest_risk_asset || "None")}
          monoMeta
          icon={<Flame size={16} />}
          accentColor="#4f46e5"
          onClick={() => topAsset && onOpenAssetDrawer(topAsset)}
        />
      </section>

      {/* Live 3D Twin (Dark Aerospace Stage) + 6-Axis Radar */}
      <section className="hero-3d-stage">
        <div className="surface" style={{ padding: "18px 20px" }}>
          <div className="surface-head" style={{ marginBottom: 10 }}>
            <div>
              <div className="surface-title">Live 3D Attack Surface &amp; Supply-Chain Twin</div>
              <div className="surface-sub">
                Interactive orbital telemetry · Drag to rotate, wheel to zoom, click any node for proof
              </div>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => onSelectSection("graph")}>
              Expand 2D / 3D Lab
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
          topAsset={topAsset}
        />
        <CveTriageFunnelChart cves={snapshot.cves} ablation={snapshot.ai_ablation} />
        <EnvironmentExposureChart assets={snapshot.assets} />
      </section>

      {/* AU Bank / RBI CSF Control Coverage */}
      {s.rbi_csf_posture && (
        <section className="surface">
          <div className="surface-head" style={{ marginBottom: 14 }}>
            <div>
              <div className="surface-title" style={{ display: "flex", alignItems: "center", gap: 7 }}>
                AU Bank / RBI Cyber Security Framework (RBI CSF) Control Coverage
                <InfoTooltip text="Calculated strictly from observed passive telemetry (WAF edge presence, CMDB match, OpenAPI/Swagger documentation, clean OSS dependencies, and TLS/DMARC posture)." />
              </div>
              <div className="surface-sub">
                Real-time compliance posture derived strictly from observed passive telemetry
              </div>
            </div>
            <span className="badge b-teal">
              <ShieldCheck size={12} /> RBI Cyber Audit Ready
            </span>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12 }}>
            {Object.entries(s.rbi_csf_posture as Record<string, number>).map(([controlName, pct]) => {
              const barColor = pct >= 75 ? "#059669" : pct >= 50 ? "#d97706" : "#e11d48";
              return (
                <div key={controlName} className="surface-inset" style={{ padding: "13px 15px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12.5, marginBottom: 8, gap: 8 }}>
                    <span style={{ color: "#1e293b", fontWeight: 600 }}>{controlName}</span>
                    <span className="mono tabular" style={{ color: barColor, fontWeight: 800, fontSize: 13 }}>
                      {pct}%
                    </span>
                  </div>
                  <div style={{ height: 6, background: "#e2e8f0", borderRadius: 99, overflow: "hidden" }}>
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
              Click any attack path card to highlight its complete kill chain in the interactive graph
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={() => onSelectSection("graph")}>
            Open Full Graph ({snapshot.attack_paths.length})
          </button>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))", gap: 12 }}>
          {snapshot.attack_paths.slice(0, 6).map((p) => {
            const sevAccent = p.severity === "Critical" ? "#e11d48" : p.severity === "High" ? "#d97706" : "#2563eb";
            const hops = p.nodes.map((n) => n.replace(/^(org|host|dep|cve|api):/, ""));
            return (
              <button
                type="button"
                key={p.path_id}
                onClick={() => onTracePath(p)}
                className="surface-inset interactive-card"
                style={{
                  textAlign: "left",
                  cursor: "pointer",
                  padding: "14px 16px",
                  borderLeft: `3px solid ${sevAccent}`,
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                  gap: 10,
                }}
              >
                <div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 6, gap: 10 }}>
                    <strong style={{ fontSize: 13.5, color: "#0f172a", lineHeight: 1.35 }}>{p.title}</strong>
                    <span className={`badge ${p.severity === "Critical" ? "b-red" : p.severity === "High" ? "b-amber" : "b-blue"}`}>
                      {p.severity}
                    </span>
                  </div>
                  <div style={{ fontSize: 12.5, color: "#475569", lineHeight: 1.5 }}>
                    {p.ai_explanation}
                  </div>
                </div>

                <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 5, paddingTop: 8, borderTop: "1px solid #e2e8f0" }}>
                  {hops.map((hop, idx) => (
                    <React.Fragment key={`${hop}-${idx}`}>
                      <span
                        className="mono"
                        style={{
                          fontSize: 11,
                          padding: "3px 8px",
                          borderRadius: 6,
                          background: "#eff6ff",
                          border: "1px solid #bfdbfe",
                          color: "#1d4ed8",
                          fontWeight: 600,
                        }}
                      >
                        {hop}
                      </span>
                      {idx < hops.length - 1 && <ArrowRight size={11} color="#94a3b8" />}
                    </React.Fragment>
                  ))}
                </div>
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
};
