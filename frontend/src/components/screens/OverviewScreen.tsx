import React from "react";
import { motion } from "framer-motion";
import {
  Activity,
  ArrowUpRight,
  ArrowRight,
  Boxes,
  Flame,
  Globe,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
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
import { buildGraphNodeDrawerPayload } from "../EvidenceDrawer";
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

function formatHopLabel(raw: string): string {
  const clean = raw.replace(/^(org|host|dep|cve|api):/, "");
  const slashIdx = clean.indexOf("/");
  if (slashIdx > 0 && clean.includes(".")) {
    return clean.slice(slashIdx);
  }
  return clean;
}

const RBI_CONTROL_HINTS: Record<string, string> = {
  "Perimeter WAF & DDoS Protection": "Edge WAF enforcement across external banking hosts",
  "Shadow IT & Asset Inventory (CMDB)": "Authorised CMDB reconciliation vs shadow domains",
  "API Governance & Documentation": "OpenAPI / Swagger specs & auth coverage",
  "Third-Party & SBOM Supply Chain": "Pinned vendor scripts, clean CNAMEs & SBOM CVEs",
  "TLS & Email Anti-Spoofing Hygiene": "TLS 1.2+ expiry margin & SPF/DMARC controls",
};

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
  const rbiEntries = Object.entries((s.rbi_csf_posture || {}) as Record<string, number>);
  const rbiAvg = rbiEntries.length
    ? Math.round(rbiEntries.reduce((acc, [, v]) => acc + Number(v || 0), 0) / rbiEntries.length)
    : 0;
  const riskScore = Number(s.highest_risk_score || 0);
  const riskTone = riskScore >= 75 ? "critical" : riskScore >= 55 ? "warning" : "healthy";

  const openGraphNodeDrawer = (node: Record<string, any>) => {
    onSelectGraphNode(buildGraphNodeDrawerPayload(snapshot, node));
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
          <h1 style={{ fontSize: 20, fontWeight: 700, letterSpacing: "-0.02em", color: "#E8F0F6" }}>
            External Attack Surface Posture
          </h1>
          <span className="badge b-cyan">
            <ShieldCheck size={12} /> Passive Mode · {snapshot.target_domain}
          </span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <button type="button" className="btn btn-sm" onClick={() => onJumpInventory("shadow")}>
            Shadow IT <span className="pill-count tabular">{s.shadow_assets ?? 0}</span>
          </button>
          <button type="button" className="btn btn-sm" onClick={() => onJumpInventory("apis")}>
            Undocumented APIs <span className="pill-count tabular">{s.undocumented_apis ?? 0}</span>
          </button>
          <button type="button" className="btn btn-sm btn-primary" onClick={() => onSelectSection("ai_sim")}>
            What-If Simulator <ArrowRight size={13} />
          </button>
        </div>
      </div>

      {/* Command-centre hero: a fast, presentation-friendly narrative before the detail panels */}
      <section className="command-hero" aria-label="Security command centre summary">
        <div className="command-hero-glow" aria-hidden="true" />
        <div className="command-hero-copy">
          <div className="command-kicker"><Sparkles size={13} /> LIVE SECURITY NARRATIVE</div>
          <h2>Know what matters <span>before it becomes an incident.</span></h2>
          <p>
            {s.shadow_assets ?? 0} ungoverned external surfaces and {s.undocumented_apis ?? 0} undocumented APIs are
            shaping the current exposure picture for <span className="mono">{snapshot.target_domain}</span>.
          </p>
          <div className="command-actions">
            <button type="button" className="btn btn-primary" onClick={() => onSelectSection("graph")}>
              Explore attack paths <ArrowRight size={14} />
            </button>
            <button type="button" className="command-link" onClick={() => onJumpInventory("shadow")}>
              Review shadow estate <ArrowUpRight size={14} />
            </button>
          </div>
        </div>
        <div className="risk-orbit" data-tone={riskTone}>
          <div className="risk-orbit-ring ring-one" />
          <div className="risk-orbit-ring ring-two" />
          <div className="risk-orbit-core">
            <span>TOP RISK</span>
            <strong>{riskScore.toFixed(1)}</strong>
            <small>/ 100</small>
          </div>
          <div className="risk-orbit-label"><Flame size={13} /> {riskScore >= 75 ? "Immediate attention" : "Under observation"}</div>
        </div>
        <div className="command-signals">
          <div className="command-signal"><span className="signal-icon cyan"><Radar size={15} /></span><div><b>Passive telemetry</b><small>Evidence-first discovery</small></div></div>
          <div className="command-signal"><span className="signal-icon teal"><ShieldCheck size={15} /></span><div><b>{rbiAvg}% control posture</b><small>RBI CSF mapped</small></div></div>
          <div className="command-signal"><span className="signal-icon amber"><Activity size={15} /></span><div><b>{s.drift_events_count ?? 0} new drifts</b><small>Latest baseline check</small></div></div>
        </div>
      </section>

      {/* 5 Executive KPI Cards */}
      <section className="q5-grid" aria-label="Executive Risk KPIs">
        <StatCard
          label="1. What is Exposed?"
          value={`${s.total_assets ?? 0} Hosts`}
          meta={`${s.shadow_assets ?? 0} Shadow · ${s.total_apis ?? 0} APIs (${s.undocumented_apis ?? 0} Undoc)`}
          icon={<Globe size={16} />}
          accentColor="#38BDF8"
          onClick={() => onJumpInventory("assets")}
        />
        <StatCard
          label="2. What Do We Depend On?"
          value={`${(s.third_party_deps ?? 0) + (s.oss_packages ?? 0)} Deps`}
          meta={`${s.third_party_deps ?? 0} 3rd-Party SaaS · ${s.oss_packages ?? 0} OSS SBOM`}
          icon={<Boxes size={16} />}
          accentColor="#22C58B"
          onClick={() => onJumpInventory("deps")}
        />
        <StatCard
          label="3. What is Vulnerable?"
          value={`${s.applicable_p0_cves ?? 0} P0s`}
          valueColor="#FCA5A5"
          meta={`From ${s.total_cves ?? 0} raw (${s.cve_state_breakdown?.["Unknown / Requires Validation"] ?? 0} Unknown)`}
          icon={<ShieldAlert size={16} />}
          accentColor="#F05252"
          onClick={() => onJumpInventory("cves", true)}
        />
        <StatCard
          label="4. What Has Changed?"
          value={`${s.drift_events_count ?? 0} Drifts`}
          valueColor="#FCD34D"
          meta="Host, TLS, API, SBOM & Tech diffs"
          icon={<Activity size={16} />}
          accentColor="#F5A524"
          onClick={() => onSelectSection("drift")}
        />
        <StatCard
          label="5. Where is Top Risk?"
          value={`${s.highest_risk_score ?? 0} / 100`}
          valueColor="#12B8A6"
          meta={String(s.highest_risk_asset || "None")}
          monoMeta
          icon={<Flame size={16} />}
          accentColor="#12B8A6"
          onClick={() => topAsset && onOpenAssetDrawer(topAsset)}
        />
      </section>

      {/* Live 3D Twin + 6-Axis Radar */}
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
        <EnvironmentExposureChart
          assets={snapshot.assets}
          onSelectEnv={() => onJumpInventory("assets")}
        />
      </section>

      {/* AU Bank / RBI CSF Control Coverage */}
      {rbiEntries.length > 0 && (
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
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span className="badge b-cyan tabular">Mean Score {rbiAvg}%</span>
              <span className="badge b-teal">
                <ShieldCheck size={12} /> RBI Cyber Audit Ready
              </span>
            </div>
          </div>
          <div className="rbi-grid">
            {rbiEntries.map(([controlName, pct]) => {
              const barColor = pct >= 75 ? "#22C58B" : pct >= 50 ? "#F5A524" : "#F05252";
              const statusLabel = pct >= 75 ? "Strong" : pct >= 50 ? "Attention" : "Action Needed";
              const statusBadge = pct >= 75 ? "b-teal" : pct >= 50 ? "b-amber" : "b-red";
              const hint = RBI_CONTROL_HINTS[controlName] || "Observed perimeter telemetry check";

              return (
                <div
                  key={controlName}
                  className="surface-inset"
                  style={{
                    padding: "14px 15px",
                    borderRadius: 12,
                    display: "flex",
                    flexDirection: "column",
                    justifyContent: "space-between",
                    gap: 10,
                  }}
                >
                  <div>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 7 }}>
                      <span className={`badge ${statusBadge}`} style={{ fontSize: 9.5, padding: "2px 8px" }}>
                        {statusLabel}
                      </span>
                      <span className="mono tabular" style={{ color: barColor, fontWeight: 800, fontSize: 15 }}>
                        {pct}%
                      </span>
                    </div>
                    <div style={{ fontSize: 13, color: "#E8F0F6", fontWeight: 700, lineHeight: 1.35 }}>
                      {controlName}
                    </div>
                    <div style={{ fontSize: 11.5, color: "#9AAFC1", marginTop: 4, lineHeight: 1.4 }}>
                      {hint}
                    </div>
                  </div>
                  <div style={{ height: 6, background: "#0B1422", border: "1px solid rgba(154,175,193,0.12)", borderRadius: 99, overflow: "hidden" }}>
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
              Click any attack path card to trace its exact kill chain in the 3D &amp; 2D graph lab
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={() => onSelectSection("graph")}>
            Open Full Graph <span className="pill-count tabular">{snapshot.attack_paths.length}</span>
          </button>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(330px, 1fr))", gap: 12 }}>
          {snapshot.attack_paths.slice(0, 6).map((p, idx) => {
            const sevColor = p.severity === "Critical" ? "#F05252" : p.severity === "High" ? "#F5A524" : "#38BDF8";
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
                  borderRadius: 12,
                  background: "#101C2E",
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                  gap: 11,
                }}
              >
                <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span style={{ width: 8, height: 8, borderRadius: "50%", background: sevColor, flexShrink: 0 }} />
                      <span className="mono" style={{ fontSize: 10.5, fontWeight: 700, color: "#9AAFC1" }}>
                        PATH {String(idx + 1).padStart(2, "0")}
                      </span>
                      <span className="mono tabular" style={{ fontSize: 10.5, color: "#6C8399" }}>
                        · {Math.round(p.confidence * 100)}% conf
                      </span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span className="path-hover-cue mono" style={{ fontSize: 10.5, fontWeight: 700 }}>
                        Trace →
                      </span>
                      <span className={`badge ${p.severity === "Critical" ? "b-red" : p.severity === "High" ? "b-amber" : "b-cyan"}`}>
                        {p.severity}
                      </span>
                    </div>
                  </div>

                  <strong style={{ fontSize: 13.5, color: "#E8F0F6", lineHeight: 1.35 }}>{p.title}</strong>

                  <div
                    style={{
                      fontSize: 12,
                      color: "#9AAFC1",
                      lineHeight: 1.5,
                      display: "-webkit-box",
                      WebkitLineClamp: 3,
                      WebkitBoxOrient: "vertical",
                      overflow: "hidden",
                    }}
                    title={p.ai_explanation}
                  >
                    {p.ai_explanation}
                  </div>
                </div>

                <div
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    alignItems: "center",
                    gap: 5,
                    paddingTop: 9,
                    borderTop: "1px solid rgba(154, 175, 193, 0.14)",
                  }}
                >
                  {p.nodes.map((rawHop, hIdx) => {
                    const fullLabel = rawHop.replace(/^(org|host|dep|cve|api):/, "");
                    const shortLabel = formatHopLabel(rawHop);
                    return (
                      <React.Fragment key={`${rawHop}-${hIdx}`}>
                        <span
                          className="mono"
                          title={fullLabel}
                          style={{
                            fontSize: 10.5,
                            padding: "3px 9px",
                            borderRadius: 9999,
                            background: "#172A3D",
                            border: "1px solid rgba(154, 175, 193, 0.22)",
                            color: "#E8F0F6",
                            fontWeight: 600,
                            maxWidth: 210,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {shortLabel}
                        </span>
                        {hIdx < p.nodes.length - 1 && <ArrowRight size={11} color="#6C8399" />}
                      </React.Fragment>
                    );
                  })}
                </div>
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
};
