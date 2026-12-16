import React from "react";
import { motion } from "framer-motion";
import type { AiAblationMetrics, AssetRecord, CveFinding, ScanSnapshot, SnapshotHistoryItem } from "../types";

export const SecurityPostureRadar: React.FC<{ snapshot: ScanSnapshot }> = ({ snapshot }) => {
  const assets = snapshot.assets || [];
  const apis = snapshot.apis || [];
  const deps = snapshot.dependencies || [];
  const totalAssets = Math.max(1, assets.length);

  const wafPct = Math.round((assets.filter((a) => Boolean(a.cdn_waf)).length / totalAssets) * 100);
  const apiDocPct = apis.length ? Math.round((apis.filter((a) => a.is_documented).length / apis.length) * 100) : 100;
  const shadowCtrl = Math.round((assets.filter((a) => !a.is_shadow).length / totalAssets) * 100);
  const noiseCut = snapshot.ai_ablation ? Math.round(snapshot.ai_ablation.ai_hybrid_fp_cut_pct) : 70;
  const supplySafe = deps.length
    ? Math.round(
        (deps.filter((d) => !d.osv_cves.length && d.sri_present !== false && d.cname_status !== "Potential Dangling CNAME")
          .length /
          deps.length) *
          100
      )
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

  const resilienceIndex = Math.round(axes.reduce((sum, a) => sum + a.val, 0) / axes.length);
  const cx = 165;
  const cy = 110;
  const maxR = 76;

  const pt = (idx: number, ratio: number) => {
    const ang = -Math.PI / 2 + (idx * Math.PI * 2) / axes.length;
    return [cx + Math.cos(ang) * maxR * ratio, cy + Math.sin(ang) * maxR * ratio];
  };

  const polyPoints = axes.map((a, i) => pt(i, Math.max(0.12, a.val / 100)).join(",")).join(" ");

  return (
    <div className="surface" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 10 }}>
      <div className="surface-head" style={{ marginBottom: 0, flexWrap: "nowrap", alignItems: "flex-start" }}>
        <div style={{ minWidth: 0 }}>
          <div className="surface-title">6-Axis Cyber Resilience Radar</div>
          <div className="surface-sub">Real-time control posture across perimeter domains</div>
        </div>
        <span className={`badge tabular ${resilienceIndex >= 75 ? "b-teal" : resilienceIndex >= 50 ? "b-cyan" : "b-red"}`}>
          Index {resilienceIndex}%
        </span>
      </div>

      {/* Centered Framed Radar Canvas */}
      <div
        style={{
          background: "#101C2E",
          border: "1px solid rgba(154, 175, 193, 0.14)",
          borderRadius: 12,
          padding: "8px 6px",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <svg viewBox="0 0 330 224" style={{ width: "100%", maxWidth: 340 }}>
          <defs>
            <radialGradient id="radarPolyFill" cx="50%" cy="50%" r="55%">
              <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.16" />
              <stop offset="100%" stopColor="#12B8A6" stopOpacity="0.32" />
            </radialGradient>
          </defs>

          {/* Outer tinted polygon base */}
          <polygon
            points={axes.map((_, i) => pt(i, 1).join(",")).join(" ")}
            fill="rgba(23, 42, 61, 0.45)"
            stroke="#2C455D"
            strokeWidth="1.2"
          />
          {[0.25, 0.5, 0.75].map((lvl) => (
            <polygon
              key={lvl}
              points={axes.map((_, i) => pt(i, lvl).join(",")).join(" ")}
              fill="none"
              stroke="#2C455D"
              strokeDasharray={lvl === 0.5 ? "3 3" : undefined}
              strokeOpacity="0.85"
              strokeWidth="1"
            />
          ))}
          {axes.map((_, i) => {
            const [x2, y2] = pt(i, 1);
            return <line key={i} x1={cx} y1={cy} x2={x2} y2={y2} stroke="#2C455D" strokeOpacity="0.8" strokeWidth="1" />;
          })}

          {/* Scale Ring Markers */}
          <text x={cx + 3} y={cy - maxR * 0.5 + 3} fill="#6C8399" fontSize="8" fontWeight="700">50</text>
          <text x={cx + 3} y={cy - maxR + 9} fill="#6C8399" fontSize="8" fontWeight="700">100</text>

          <polygon points={polyPoints} fill="url(#radarPolyFill)" stroke="#12B8A6" strokeWidth="2.2" strokeLinejoin="round" />

          {axes.map((a, i) => {
            const [px, py] = pt(i, Math.max(0.12, a.val / 100));
            const [lx, ly] = pt(i, 1.24);
            const dotColor = a.val < 50 ? "#F05252" : a.val < 75 ? "#F5A524" : "#22C58B";
            return (
              <g key={a.label}>
                {a.val < 50 && (
                  <circle cx={px} cy={py} r="7" fill="rgba(240, 82, 82, 0.25)" />
                )}
                <circle
                  cx={px}
                  cy={py}
                  r="4.2"
                  fill={dotColor}
                  stroke="#0B1422"
                  strokeWidth="1.4"
                />
                <text x={lx} y={ly} textAnchor="middle" dominantBaseline="middle" fill="#E8F0F6" fontSize="9.5" fontWeight="600">
                  {a.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* 2x3 Axis Score Pills */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 6 }}>
        {axes.map((a) => {
          const scoreColor = a.val >= 75 ? "#22C58B" : a.val >= 50 ? "#F5A524" : "#F05252";
          return (
            <div
              key={a.label}
              style={{
                background: "#101C2E",
                border: `1px solid ${a.val < 50 ? "rgba(240,82,82,0.34)" : "rgba(154,175,193,0.14)"}`,
                borderRadius: 9,
                padding: "6px 8px",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 4,
              }}
            >
              <span style={{ fontSize: 10.5, color: "#9AAFC1", fontWeight: 600, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                {a.label}
              </span>
              <span className="mono tabular" style={{ fontSize: 11.5, fontWeight: 800, color: scoreColor }}>
                {a.val}%
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export const RiskPostureGauge: React.FC<{
  avgRisk: number;
  peakRisk: number;
  topAsset?: AssetRecord;
}> = ({ avgRisk, peakRisk, topAsset }) => {
  const radius = 56;
  const circum = Math.PI * radius;
  const pct = Math.max(0, Math.min(100, avgRisk)) / 100;
  const dashOffset = circum * (1 - pct);
  const gaugeColor = peakRisk >= 80 ? "#F05252" : peakRisk >= 60 ? "#F5A524" : "#12B8A6";
  const bk = topAsset?.risk_breakdown;

  const factors = bk
    ? [
        { short: "Exposure", weight: 25, val: bk.exposure, color: "#38BDF8" },
        { short: "Criticality", weight: 20, val: bk.criticality, color: "#12B8A6" },
        { short: "CVSS", weight: 20, val: bk.severity, color: "#F5A524" },
        { short: "Exploit", weight: 25, val: bk.exploitability, color: "#F05252" },
        { short: "Blast", weight: 10, val: bk.supply_chain_blast, color: "#22C58B" },
      ]
    : [];

  // Calibrated dial tick marks around the semi-circle
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((t) => {
    const ang = Math.PI - t * Math.PI;
    return {
      x1: 72 + Math.cos(ang) * 44,
      y1: 72 - Math.sin(ang) * 44,
      x2: 72 + Math.cos(ang) * 49,
      y2: 72 - Math.sin(ang) * 49,
    };
  });

  const weightedParts = factors.map((f) => ({
    ...f,
    contrib: (f.val * f.weight) / 100,
  }));

  return (
    <div className="surface" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 12 }}>
      <div className="surface-head" style={{ marginBottom: 0, flexWrap: "nowrap", alignItems: "flex-start" }}>
        <div style={{ minWidth: 0 }}>
          <div className="surface-title">Composite Risk Posture</div>
          <div className="surface-sub">Confidence-weighted risk model</div>
        </div>
        <span className={`badge tabular ${peakRisk >= 75 ? "b-red" : "b-cyan"}`}>Peak {peakRisk}/100</span>
      </div>

      {/* Hero Dial Gauge + Primary Risk Driver Card */}
      <div
        className="surface-inset"
        style={{
          display: "flex",
          alignItems: "center",
          gap: 14,
          padding: "12px 14px",
          borderRadius: 12,
          background: "#101C2E",
        }}
      >
        <svg viewBox="0 0 144 86" style={{ width: 126, flexShrink: 0 }}>
          <path d="M 16 72 A 56 56 0 0 1 128 72" fill="none" stroke="#1E344B" strokeWidth="10" strokeLinecap="round" />
          {ticks.map((tk, i) => (
            <line key={i} x1={tk.x1} y1={tk.y1} x2={tk.x2} y2={tk.y2} stroke="#6C8399" strokeWidth="1.4" strokeLinecap="round" />
          ))}
          <motion.path
            d="M 16 72 A 56 56 0 0 1 128 72"
            fill="none"
            stroke={gaugeColor}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circum}
            initial={{ strokeDashoffset: circum }}
            animate={{ strokeDashoffset: dashOffset }}
            transition={{ duration: 0.55, ease: "easeOut" }}
          />
          <text x="72" y="57" textAnchor="middle" fill="#E8F0F6" fontSize="22" fontWeight="800" className="tabular">
            {avgRisk.toFixed(1)}
          </text>
          <text x="72" y="73" textAnchor="middle" fill="#9AAFC1" fontSize="8" fontWeight="700" letterSpacing="0.06em">
            MEAN ORG SCORE
          </text>
        </svg>

        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 10, color: "#9AAFC1", textTransform: "uppercase", fontWeight: 700, letterSpacing: "0.06em" }}>
            Primary Risk Driver
          </div>
          <div
            className="mono"
            title={topAsset?.hostname || "None"}
            style={{ fontSize: 12.5, color: "#E8F0F6", fontWeight: 700, marginTop: 3, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
          >
            {topAsset?.hostname || "None"}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 5, flexWrap: "wrap" }}>
            {topAsset?.environment && (
              <span className="badge b-amber" style={{ fontSize: 9.5, padding: "2px 8px" }}>
                {topAsset.environment}
              </span>
            )}
            <span style={{ fontSize: 11, color: "#9AAFC1" }}>{topAsset?.asset_role}</span>
          </div>
        </div>
      </div>

      {/* Weighted Composition Strip + Compact Telemetry Factor Tiles */}
      {weightedParts.length > 0 && (
        <div style={{ display: "flex", flexDirection: "column", gap: 9 }}>
          <div>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10.5, color: "#9AAFC1", marginBottom: 5 }}>
              <span style={{ fontWeight: 600 }}>Weighted Score Breakdown (Top Host)</span>
              <span className="mono tabular" style={{ color: "#E8F0F6", fontWeight: 700 }}>{peakRisk}/100</span>
            </div>
            <div
              style={{
                height: 8,
                background: "#0B1422",
                border: "1px solid rgba(154,175,193,0.14)",
                borderRadius: 99,
                display: "flex",
                gap: 2,
                padding: 1,
                overflow: "hidden",
              }}
            >
              {weightedParts.map((wp) => (
                <div
                  key={wp.short}
                  title={`${wp.short} (${wp.weight}% weight): ${wp.val.toFixed(0)}/100`}
                  style={{
                    flex: Math.max(2, wp.contrib),
                    background: wp.color,
                    borderRadius: 99,
                  }}
                />
              ))}
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(5, minmax(0, 1fr))", gap: 6 }}>
            {weightedParts.map((f) => (
              <div
                key={f.short}
                style={{
                  background: "#101C2E",
                  border: "1px solid rgba(154, 175, 193, 0.14)",
                  borderRadius: 9,
                  padding: "7px 3px",
                  textAlign: "center",
                }}
              >
                <div className="mono tabular" style={{ fontSize: 14, fontWeight: 800, color: f.color, lineHeight: 1.15 }}>
                  {f.val.toFixed(0)}
                </div>
                <div style={{ fontSize: 9.5, fontWeight: 600, color: "#E8F0F6", marginTop: 3, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                  {f.short}
                </div>
                <div className="mono" style={{ fontSize: 9, color: "#6C8399", marginTop: 1 }}>
                  {f.weight}% wt
                </div>
              </div>
            ))}
          </div>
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
  const immediateCount = counts.Applicable + counts.Likely;
  const actionPct = Math.round((immediateCount / total) * 100);
  const unknownPct = Math.round((counts.Unknown / total) * 100);
  const excludedPct = Math.round((counts.NotApp / total) * 100);

  return (
    <div className="surface" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 11 }}>
      <div className="surface-head" style={{ marginBottom: 0, flexWrap: "nowrap", alignItems: "flex-start" }}>
        <div style={{ minWidth: 0 }}>
          <div className="surface-title">5-State CVE Applicability Funnel</div>
          <div className="surface-sub">{cves.length} raw NVD matches → {immediateCount} immediate P0/P1</div>
        </div>
        {ablation && <span className="badge b-teal tabular">{ablation.ai_hybrid_fp_cut_pct}% Queue Cut</span>}
      </div>

      {/* True SVG Tapered Sankey Triage Flow (Replaces Plain Polling Bars) */}
      <div
        style={{
          background: "#101C2E",
          border: "1px solid rgba(154, 175, 193, 0.14)",
          borderRadius: 12,
          padding: "10px 10px 8px",
        }}
      >
        <svg viewBox="0 0 320 132" style={{ width: "100%", display: "block" }}>
          <defs>
            <linearGradient id="funnelFlowAction" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#12B8A6" stopOpacity="0.45" />
              <stop offset="100%" stopColor="#F05252" stopOpacity="0.65" />
            </linearGradient>
            <linearGradient id="funnelFlowUnknown" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#12B8A6" stopOpacity="0.35" />
              <stop offset="100%" stopColor="#38BDF8" stopOpacity="0.55" />
            </linearGradient>
            <linearGradient id="funnelFlowExcluded" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#12B8A6" stopOpacity="0.35" />
              <stop offset="100%" stopColor="#22C58B" stopOpacity="0.55" />
            </linearGradient>
          </defs>

          {/* Top Intake Mouth */}
          <rect x="20" y="4" width="280" height="30" rx="15" fill="#172A3D" stroke="#12B8A6" strokeOpacity="0.5" strokeWidth="1.2" />
          <text x="160" y="19" textAnchor="middle" dominantBaseline="middle" fill="#E8F0F6" fontSize="11" fontWeight="700">
            RAW NVD CANDIDATES · {cves.length}
          </text>

          {/* Tapered Neck Pill */}
          <rect x="86" y="44" width="148" height="22" rx="11" fill="#0B1422" stroke="rgba(154,175,193,0.3)" strokeWidth="1" />
          <text x="160" y="55.5" textAnchor="middle" dominantBaseline="middle" fill="#5EEAD4" fontSize="9.5" fontWeight="700" letterSpacing="0.04em">
            AI + EVIDENCE GATE
          </text>

          {/* Curved Sankey Ribbons from Neck -> 3 Verdict Buckets */}
          <path d="M 110 66 C 110 82, 54 78, 54 94" fill="none" stroke="url(#funnelFlowAction)" strokeWidth="4" strokeLinecap="round" />
          <path d="M 160 66 L 160 94" fill="none" stroke="url(#funnelFlowUnknown)" strokeWidth="6" strokeLinecap="round" />
          <path d="M 210 66 C 210 82, 266 78, 266 94" fill="none" stroke="url(#funnelFlowExcluded)" strokeWidth="4" strokeLinecap="round" />

          {/* 3 Outcome Buckets */}
          <rect x="6" y="94" width="96" height="34" rx="10" fill="rgba(240,82,82,0.14)" stroke="rgba(240,82,82,0.48)" strokeWidth="1.1" />
          <text x="54" y="107" textAnchor="middle" fill="#FCA5A5" fontSize="12" fontWeight="800" className="tabular">
            {immediateCount} ({actionPct}%)
          </text>
          <text x="54" y="121" textAnchor="middle" fill="#E8F0F6" fontSize="8.5" fontWeight="600">
            P0 / P1 ACTION
          </text>

          <rect x="112" y="94" width="96" height="34" rx="10" fill="rgba(56,189,248,0.14)" stroke="rgba(56,189,248,0.48)" strokeWidth="1.1" />
          <text x="160" y="107" textAnchor="middle" fill="#7DD3FC" fontSize="12" fontWeight="800" className="tabular">
            {counts.Unknown} ({unknownPct}%)
          </text>
          <text x="160" y="121" textAnchor="middle" fill="#E8F0F6" fontSize="8.5" fontWeight="600">
            UNKNOWN KEPT
          </text>

          <rect x="218" y="94" width="96" height="34" rx="10" fill="rgba(34,197,139,0.14)" stroke="rgba(34,197,139,0.48)" strokeWidth="1.1" />
          <text x="266" y="107" textAnchor="middle" fill="#6EE7B7" fontSize="12" fontWeight="800" className="tabular">
            {counts.NotApp} ({excludedPct}%)
          </text>
          <text x="266" y="121" textAnchor="middle" fill="#E8F0F6" fontSize="8.5" fontWeight="600">
            PROVEN SAFE
          </text>
        </svg>
      </div>

      {/* Exact 5-State Tally Strip */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(5, minmax(0, 1fr))", gap: 5 }}>
        {[
          { lbl: "P0 App", val: counts.Applicable, color: "#F05252" },
          { lbl: "P1 Likely", val: counts.Likely, color: "#F5A524" },
          { lbl: "Potential", val: counts.Potential, color: "#D97706" },
          { lbl: "Unknown", val: counts.Unknown, color: "#38BDF8" },
          { lbl: "Not App", val: counts.NotApp, color: "#22C58B" },
        ].map((st) => (
          <div
            key={st.lbl}
            style={{
              background: "#101C2E",
              border: "1px solid rgba(154,175,193,0.12)",
              borderRadius: 8,
              padding: "5px 4px",
              textAlign: "center",
            }}
          >
            <div className="mono tabular" style={{ fontSize: 13, fontWeight: 800, color: st.val > 0 ? st.color : "#6C8399" }}>
              {st.val}
            </div>
            <div style={{ fontSize: 9, color: "#9AAFC1", fontWeight: 600, marginTop: 1 }}>{st.lbl}</div>
          </div>
        ))}
      </div>

      {ablation && (
        <div className="surface-inset" style={{ padding: "8px 11px", fontSize: 11.5, borderRadius: 10 }}>
          <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
            <span style={{ color: "#9AAFC1" }}>Rules-Only vs AI Triage:</span>
            <span className="mono tabular" style={{ fontWeight: 700, whiteSpace: "nowrap" }}>
              <span style={{ color: "#F5A524" }}>{ablation.rules_only_p0_p1}</span>
              <span style={{ color: "#6C8399" }}> → </span>
              <span style={{ color: "#12B8A6" }}>{ablation.ai_triage_p0_p1} P0/P1</span>
            </span>
          </div>
        </div>
      )}
    </div>
  );
};

export const EnvironmentExposureChart: React.FC<{
  assets: AssetRecord[];
  onSelectEnv?: (env: string) => void;
}> = ({ assets, onSelectEnv }) => {
  const envs = ["Production", "UAT", "QA", "Development", "Testing", "Sandbox"];
  const nonProdExposed = assets.filter((a) => a.is_exposed_non_prod).length;

  return (
    <div className="surface" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 11 }}>
      <div className="surface-head" style={{ marginBottom: 0, flexWrap: "nowrap", alignItems: "flex-start" }}>
        <div style={{ minWidth: 0 }}>
          <div className="surface-title">6-Environment Exposure Matrix</div>
          <div className="surface-sub">Known WAF vs Shadow vs Exposed Non-Prod</div>
        </div>
        <span className={`badge ${nonProdExposed > 0 ? "b-red" : "b-cyan"}`}>
          {nonProdExposed > 0 ? `${nonProdExposed} Exposed` : "6 Classes"}
        </span>
      </div>

      {/* 2x3 Interactive Environment Posture Heat-Grid (Replaces Sparse Rows) */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 8 }}>
        {envs.map((env) => {
          const matching = assets.filter((a) => a.environment === env);
          const exposed = matching.filter((a) => a.is_exposed_non_prod).length;
          const shadowProd = matching.filter((a) => a.is_shadow && !a.is_exposed_non_prod).length;
          const known = matching.length - exposed - shadowProd;
          const maxRisk = matching.length ? Math.max(...matching.map((a) => a.risk_score)) : 0;

          const statusTag = exposed > 0 ? "Exposed" : shadowProd > 0 ? "Shadow" : known > 0 ? "Protected" : "Empty";
          const accent = exposed > 0 ? "#F05252" : shadowProd > 0 ? "#F5A524" : known > 0 ? "#38BDF8" : "#6C8399";
          const badgeCls = exposed > 0 ? "b-red" : shadowProd > 0 ? "b-amber" : known > 0 ? "b-cyan" : "b-gray";

          return (
            <button
              type="button"
              key={env}
              onClick={() => onSelectEnv?.(env)}
              className="surface-inset interactive-card"
              title={`Inspect ${env} hosts (${matching.length})`}
              style={{
                textAlign: "left",
                cursor: onSelectEnv ? "pointer" : "default",
                background: "#101C2E",
                borderColor: exposed > 0 ? "rgba(240, 82, 82, 0.35)" : shadowProd > 0 ? "rgba(245, 165, 36, 0.3)" : "rgba(154, 175, 193, 0.14)",
                borderRadius: 11,
                padding: "10px 11px",
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-between",
                gap: 7,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                <span style={{ fontSize: 12, fontWeight: 700, color: matching.length ? "#E8F0F6" : "#6C8399" }}>{env}</span>
                <span className={`badge ${badgeCls}`} style={{ fontSize: 9, padding: "1px 7px" }}>
                  {statusTag}
                </span>
              </div>

              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 6 }}>
                <span className="mono tabular" style={{ fontSize: 16, fontWeight: 800, color: matching.length ? "#E8F0F6" : "#6C8399" }}>
                  {matching.length} <span style={{ fontSize: 10.5, fontWeight: 500, color: "#9AAFC1" }}>{matching.length === 1 ? "host" : "hosts"}</span>
                </span>
                <span className="mono tabular" style={{ fontSize: 11, fontWeight: 700, color: accent }}>
                  {maxRisk > 0 ? `R ${maxRisk.toFixed(0)}` : "—"}
                </span>
              </div>

              <div style={{ height: 4, background: "#0B1422", borderRadius: 99, display: "flex", overflow: "hidden", gap: 1 }}>
                {known > 0 && <div style={{ flex: known, background: "#38BDF8" }} />}
                {shadowProd > 0 && <div style={{ flex: shadowProd, background: "#F5A524" }} />}
                {exposed > 0 && <div style={{ flex: exposed, background: "#F05252" }} />}
              </div>
            </button>
          );
        })}
      </div>

      <div
        className="surface-inset"
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 10,
          padding: "8px 12px",
          fontSize: 11.5,
          color: "#9AAFC1",
          borderRadius: 10,
        }}
      >
        <span><span style={{ color: "#38BDF8", marginRight: 5 }}>●</span>Known</span>
        <span><span style={{ color: "#F5A524", marginRight: 5 }}>●</span>Shadow</span>
        <span><span style={{ color: "#F05252", marginRight: 5 }}>●</span>Exposed Non-Prod</span>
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
        <span className="badge b-cyan tabular">{items.length} Snapshots Stored</span>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: `repeat(${items.length}, 1fr)`, gap: 10, alignItems: "end", minHeight: 118, paddingTop: 10 }}>
        {items.map((snap, idx) => {
          const peak = Number(snap.summary?.highest_risk_score || 0);
          const hosts = Number(snap.summary?.total_assets || 0);
          const shadows = Number(snap.summary?.shadow_assets || 0);
          const barH = Math.max(18, Math.round((peak / 100) * 82));
          const isLatest = idx === items.length - 1;
          return (
            <div key={snap.snapshot_id} style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 5 }}>
              <div className="mono tabular" style={{ fontSize: 10.5, color: peak >= 80 ? "#FCA5A5" : "#38BDF8", fontWeight: 700 }}>
                {peak.toFixed(1)}
              </div>
              <div
                title={`${snap.snapshot_id}: ${hosts} hosts, ${shadows} shadow, Peak ${peak}`}
                style={{
                  width: "100%",
                  maxWidth: 48,
                  height: barH,
                  borderRadius: "6px 6px 2px 2px",
                  background: isLatest ? "#12B8A6" : "#20374B",
                  border: isLatest ? "1px solid #5EEAD4" : "1px solid rgba(154, 175, 193, 0.28)",
                }}
              />
              <div className="mono tabular" style={{ fontSize: 10, color: "#E8F0F6", fontWeight: 600 }}>{hosts}H/{shadows}S</div>
              <div className="mono" style={{ fontSize: 9.5, color: "#9AAFC1" }}>{snap.snapshot_id.slice(5, 11)}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
