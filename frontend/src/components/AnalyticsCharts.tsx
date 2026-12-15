import React from "react";
import { motion } from "framer-motion";
import type { AiAblationMetrics, AssetRecord, CveFinding, ScanSnapshot, SnapshotHistoryItem } from "../types";

export const SecurityPostureRadar: React.FC<{ snapshot: ScanSnapshot }> = ({ snapshot }) => {
  const assets = snapshot.assets || [];
  const apis = snapshot.apis || [];
  const deps = snapshot.dependencies || [];
  const totalAssets = Math.max(1, assets.length);

  // Real metrics derived deterministically from live snapshot telemetry (0-100 scale)
  const wafPct = Math.round((assets.filter((a) => Boolean(a.cdn_waf)).length / totalAssets) * 100);
  const apiDocPct = apis.length ? Math.round((apis.filter((a) => a.is_documented).length / apis.length) * 100) : 100;
  const shadowCtrl = Math.round((assets.filter((a) => !a.is_shadow).length / totalAssets) * 100);
  const noiseCut = snapshot.ai_ablation ? Math.round(snapshot.ai_ablation.ai_hybrid_fp_cut_pct) : 70;
  const supplySafe = deps.length
    ? Math.round((deps.filter((d) => !d.osv_cves.length && d.sri_present !== false && d.cname_status !== "Potential Dangling CNAME").length / deps.length) * 100)
    : 100;
  const tlsHealthy = Math.round((assets.filter((a) => (a.tls_days_remaining ?? 90) > 21).length / totalAssets) * 100);

  const axes = [
    { label: "WAF Edge", val: wafPct },
    { label: "API Docs", val: apiDocPct },
    { label: "CMDB Match", val: shadowCtrl },
    { label: "AI Precision", val: noiseCut },
    { label: "Supply-Chain", val: supplySafe },
    { label: "TLS Hygiene", val: tlsHealthy },
  ];

  const cx = 135;
  const cy = 112;
  const maxR = 72;

  const pt = (idx: number, ratio: number) => {
    const ang = -Math.PI / 2 + (idx * Math.PI * 2) / axes.length;
    return [cx + Math.cos(ang) * maxR * ratio, cy + Math.sin(ang) * maxR * ratio];
  };

  const polyPoints = axes.map((a, i) => pt(i, Math.max(0.12, a.val / 100)).join(",")).join(" ");

  return (
    <div className="surface" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
      <div className="surface-head" style={{ marginBottom: 4 }}>
        <div>
          <div className="surface-title">6-Axis Cyber Resilience Radar</div>
          <div className="surface-sub">Real-time control posture across perimeter domains</div>
        </div>
        <span className="badge b-indigo">Posture Index</span>
      </div>

      <div style={{ display: "flex", alignItems: "center", justifyContent: "center" }}>
        <svg viewBox="0 0 270 226" style={{ width: "100%", maxWidth: 268 }}>
          {[0.25, 0.5, 0.75, 1.0].map((lvl) => (
            <polygon
              key={lvl}
              points={axes.map((_, i) => pt(i, lvl).join(",")).join(" ")}
              fill="none"
              stroke="rgba(148,163,184,0.16)"
              strokeWidth="1"
            />
          ))}
          {axes.map((_, i) => {
            const [x2, y2] = pt(i, 1);
            return <line key={i} x1={cx} y1={cy} x2={x2} y2={y2} stroke="rgba(148,163,184,0.18)" strokeWidth="1" />;
          })}

          <polygon points={polyPoints} fill="rgba(34, 211, 238, 0.18)" stroke="#22d3ee" strokeWidth="2" />
          {axes.map((a, i) => {
            const [px, py] = pt(i, Math.max(0.12, a.val / 100));
            const [lx, ly] = pt(i, 1.24);
            return (
              <g key={a.label}>
                <circle cx={px} cy={py} r="3.5" fill={a.val < 50 ? "#f43f5e" : "#22d3ee"} />
                <text x={lx} y={ly} textAnchor="middle" dominantBaseline="middle" fill="#94a3b8" fontSize="8.8" fontWeight="700">
                  {a.label} ({a.val}%)
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};

export const RiskPostureGauge: React.FC<{
  avgRisk: number;
  peakRisk: number;
  topAsset?: AssetRecord;
}> = ({ avgRisk, peakRisk, topAsset }) => {
  const radius = 52;
  const circum = Math.PI * radius;
  const pct = Math.max(0, Math.min(100, avgRisk)) / 100;
  const dashOffset = circum * (1 - pct);
  const gaugeColor = peakRisk >= 80 ? "#f43f5e" : peakRisk >= 60 ? "#f59e0b" : "#10b981";
  const bk = topAsset?.risk_breakdown;

  const factors = bk
    ? [
        { label: "External Exposure (25%)", val: bk.exposure, color: "#38bdf8" },
        { label: "Business Criticality (20%)", val: bk.criticality, color: "#818cf8" },
        { label: "CVSS Severity (20%)", val: bk.severity, color: "#f59e0b" },
        { label: "EPSS / KEV Exploitability (25%)", val: bk.exploitability, color: "#f43f5e" },
        { label: "Supply-Chain Blast (10%)", val: bk.supply_chain_blast, color: "#2dd4bf" },
      ]
    : [];

  return (
    <div className="surface" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
      <div className="surface-head" style={{ marginBottom: 8 }}>
        <div>
          <div className="surface-title">Composite Risk Posture</div>
          <div className="surface-sub">Confidence-weighted deterministic model</div>
        </div>
        <span className={`badge ${peakRisk >= 75 ? "b-red" : "b-cyan"}`}>Peak {peakRisk}/100</span>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 10 }}>
        <svg viewBox="0 0 130 78" style={{ width: 132, flexShrink: 0 }}>
          <path d="M 13 66 A 52 52 0 0 1 117 66" fill="none" stroke="#1e293b" strokeWidth="10" strokeLinecap="round" />
          <path
            d="M 13 66 A 52 52 0 0 1 117 66"
            fill="none"
            stroke={gaugeColor}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circum}
            strokeDashoffset={dashOffset}
          />
          <text x="65" y="54" textAnchor="middle" fill="#f8fafc" fontSize="20" fontWeight="800" className="tabular">
            {avgRisk.toFixed(1)}
          </text>
          <text x="65" y="69" textAnchor="middle" fill="#64748b" fontSize="8.5" fontWeight="700">
            MEAN ORG SCORE
          </text>
        </svg>

        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 10.5, color: "#94a3b8", textTransform: "uppercase", fontWeight: 700, marginBottom: 4 }}>
            Top Risk Driver
          </div>
          <div className="mono" style={{ fontSize: 12, color: "#f8fafc", fontWeight: 700, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {topAsset?.hostname || "None"}
          </div>
          <div style={{ fontSize: 11, color: "#94a3b8", marginTop: 2 }}>
            {topAsset?.environment} · {topAsset?.asset_role}
          </div>
        </div>
      </div>

      {factors.length > 0 && (
        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          {factors.map((f) => (
            <div key={f.label}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10.5, marginBottom: 2 }}>
                <span style={{ color: "#94a3b8" }}>{f.label}</span>
                <span className="mono tabular" style={{ color: "#e2e8f0", fontWeight: 600 }}>{f.val.toFixed(0)}</span>
              </div>
              <div style={{ height: 5, background: "#161f30", borderRadius: 4, overflow: "hidden" }}>
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${Math.min(100, f.val)}%` }}
                  transition={{ duration: 0.35, ease: "easeOut" }}
                  style={{ height: "100%", background: f.color, borderRadius: 4 }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export const CveTriageFunnelChart: React.FC<{
  cves: CveFinding[];
  ablation?: AiAblationMetrics;
}> = ({ cves, ablation }) => {
  const counts = {
    Applicable: cves.filter((c) => c.applicability_state === "Applicable").length,
    Likely: cves.filter((c) => c.applicability_state === "Likely Applicable").length,
    Potential: cves.filter((c) => c.applicability_state === "Potentially Applicable").length,
    Unknown: cves.filter((c) => c.applicability_state === "Unknown / Requires Validation").length,
    NotApp: cves.filter((c) => c.applicability_state.startsWith("Not Applicable")).length,
  };
  const total = Math.max(1, cves.length);

  const bars = [
    { label: "Applicable (P0)", count: counts.Applicable, color: "#f43f5e" },
    { label: "Likely Applicable (P1)", count: counts.Likely, color: "#fb923c" },
    { label: "Potentially Applicable", count: counts.Potential, color: "#f59e0b" },
    { label: "Unknown / Requires Validation", count: counts.Unknown, color: "#818cf8" },
    { label: "Not Applicable (Evidence)", count: counts.NotApp, color: "#10b981" },
  ];

  return (
    <div className="surface" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
      <div className="surface-head" style={{ marginBottom: 8 }}>
        <div>
          <div className="surface-title">5-State CVE Applicability Funnel</div>
          <div className="surface-sub">{cves.length} raw candidates → {counts.Applicable + counts.Likely} immediate P0/P1</div>
        </div>
        {ablation && <span className="badge b-teal">{ablation.ai_hybrid_fp_cut_pct}% P0/P1 Queue Cut</span>}
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 12 }}>
        {bars.map((b) => (
          <div key={b.label}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, marginBottom: 3 }}>
              <span style={{ color: "#e2e8f0", fontWeight: 600 }}>{b.label}</span>
              <span className="mono tabular" style={{ color: "#94a3b8" }}>
                <strong style={{ color: b.color }}>{b.count}</strong> ({Math.round((b.count / total) * 100)}%)
              </span>
            </div>
            <div style={{ height: 7, background: "#141c2b", borderRadius: 4, overflow: "hidden" }}>
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${(b.count / total) * 100}%` }}
                transition={{ duration: 0.35, ease: "easeOut" }}
                style={{ minWidth: b.count > 0 ? 6 : 0, height: "100%", background: b.color, borderRadius: 4 }}
              />
            </div>
          </div>
        ))}
      </div>

      {ablation && (
        <div className="surface-inset" style={{ padding: "8px 10px", fontSize: 11 }}>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 3 }}>
            <span style={{ color: "#94a3b8" }}>Naive Rules-Only Alerts:</span>
            <span className="mono tabular" style={{ color: "#f59e0b" }}>{ablation.rules_only_p0_p1} / {ablation.raw_nvd_candidates}</span>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span style={{ color: "#94a3b8" }}>KavachSurface AI Triage P0/P1:</span>
            <span className="mono tabular" style={{ color: "#22d3ee", fontWeight: 700 }}>{ablation.ai_triage_p0_p1} / {ablation.raw_nvd_candidates} ({ablation.unknown_preserved} Unknown kept)</span>
          </div>
        </div>
      )}
    </div>
  );
};

export const EnvironmentExposureChart: React.FC<{ assets: AssetRecord[] }> = ({ assets }) => {
  const envs = ["Production", "UAT", "QA", "Development", "Testing", "Sandbox"];

  return (
    <div className="surface" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
      <div className="surface-head" style={{ marginBottom: 8 }}>
        <div>
          <div className="surface-title">6-Environment Exposure Matrix</div>
          <div className="surface-sub">Known WAF vs Shadow vs Exposed Non-Prod</div>
        </div>
        <span className="badge b-blue">6 Classes</span>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {envs.map((env) => {
          const matching = assets.filter((a) => a.environment === env);
          const exposed = matching.filter((a) => a.is_exposed_non_prod).length;
          const shadowProd = matching.filter((a) => a.is_shadow && !a.is_exposed_non_prod).length;
          const known = matching.length - exposed - shadowProd;
          const maxRisk = matching.length ? Math.max(...matching.map((a) => a.risk_score)) : 0;
          return (
            <div key={env} style={{ display: "grid", gridTemplateColumns: "88px 1fr 56px", alignItems: "center", gap: 10 }}>
              <span style={{ fontSize: 11.5, fontWeight: 600, color: matching.length ? "#e2e8f0" : "#475569" }}>{env}</span>
              <div style={{ height: 14, background: "#060913", border: "1px solid #1a2334", borderRadius: 4, display: "flex", overflow: "hidden" }}>
                {known > 0 && <div title={`${known} Known`} style={{ flex: known, background: "#0284c7" }} />}
                {shadowProd > 0 && <div title={`${shadowProd} Shadow`} style={{ flex: shadowProd, background: "#f59e0b" }} />}
                {exposed > 0 && <div title={`${exposed} Exposed Non-Prod`} style={{ flex: exposed, background: "#f43f5e" }} />}
              </div>
              <span className="mono tabular" style={{ fontSize: 10.5, textAlign: "right", color: maxRisk >= 75 ? "#fda4af" : "#94a3b8" }}>
                {matching.length} ({maxRisk > 0 ? maxRisk.toFixed(0) : "-"})
              </span>
            </div>
          );
        })}
      </div>

      <div style={{ display: "flex", gap: 12, marginTop: 12, fontSize: 10.5, color: "#94a3b8" }}>
        <span><span style={{ display: "inline-block", width: 8, height: 8, borderRadius: 2, background: "#0284c7", marginRight: 4 }} />Known</span>
        <span><span style={{ display: "inline-block", width: 8, height: 8, borderRadius: 2, background: "#f59e0b", marginRight: 4 }} />Shadow</span>
        <span><span style={{ display: "inline-block", width: 8, height: 8, borderRadius: 2, background: "#f43f5e", marginRight: 4 }} />Exposed Non-Prod</span>
      </div>
    </div>
  );
};

export const DriftTrendChart: React.FC<{ history: SnapshotHistoryItem[] }> = ({ history }) => {
  const items = [...history].slice(0, 8).reverse();
  if (items.length === 0) return null;

  return (
    <div className="surface" style={{ marginBottom: 16 }}>
      <div className="surface-head">
        <div>
          <div className="surface-title">Immutable Snapshot Posture Trend</div>
          <div className="surface-sub">Tracks hosts, shadow IT growth &amp; peak risk across chronological scans</div>
        </div>
        <span className="badge b-cyan">{items.length} Snapshots Stored</span>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: `repeat(${items.length}, 1fr)`, gap: 10, alignItems: "end", minHeight: 110, paddingTop: 10 }}>
        {items.map((snap, idx) => {
          const peak = Number(snap.summary?.highest_risk_score || 0);
          const hosts = Number(snap.summary?.total_assets || 0);
          const shadows = Number(snap.summary?.shadow_assets || 0);
          const barH = Math.max(18, Math.round((peak / 100) * 82));
          return (
            <div key={snap.snapshot_id} style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 5 }}>
              <div className="mono tabular" style={{ fontSize: 10, color: peak >= 80 ? "#fda4af" : "#67e8f9", fontWeight: 700 }}>
                {peak.toFixed(1)}
              </div>
              <div
                title={`${snap.snapshot_id}: ${hosts} hosts, ${shadows} shadow, Peak ${peak}`}
                style={{
                  width: "100%",
                  maxWidth: 48,
                  height: barH,
                  borderRadius: "5px 5px 2px 2px",
                  background: idx === items.length - 1 ? "#0284c7" : "#1e293b",
                  border: idx === items.length - 1 ? "1px solid #22d3ee" : "1px solid #334155",
                }}
              />
              <div className="mono" style={{ fontSize: 9.5, color: "#94a3b8" }}>{hosts}H/{shadows}S</div>
              <div className="mono" style={{ fontSize: 9, color: "#64748b" }}>{snap.snapshot_id.slice(5, 11)}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
