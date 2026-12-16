import React from "react";
import type { ScanSnapshot, SimulationResult } from "../../types";
import { InfoTooltip } from "../UiPrimitives";

export interface SimControlDef {
  id: string;
  title: string;
  detail: string;
}

interface Props {
  snapshot: ScanSnapshot;
  controls: SimControlDef[];
  selectedControls: string[];
  simResult: SimulationResult | null;
  showAllSimAssets: boolean;
  onToggleControl: (id: string) => void;
  onToggleShowAll: () => void;
}

export const AiSimulatorScreen: React.FC<Props> = ({
  snapshot,
  controls,
  selectedControls,
  simResult,
  showAllSimAssets,
  onToggleControl,
  onToggleShowAll,
}) => {
  const isRuleMode = snapshot.ai_ablation?.llm_provider === "deterministic-rules";

  return (
    <div className="split-sim">
      {/* Left: 6 AI Capabilities & Ablation */}
      <div className="surface">
        <div className="surface-head">
          <div>
            <div className="surface-title" style={{ display: "flex", alignItems: "center", gap: 6 }}>
              6 AI/ML Capabilities &amp; Live Ablation Telemetry
              <InfoTooltip text="Honest architectural separation: LLM reasoning is validated against strict schemas and never overrides deterministic scope rules or Unknown CVE guardrails." />
            </div>
            <div className="surface-sub">
              Honest hybrid ML+Rules scoring with explicit Unknown preservation
            </div>
          </div>
          <span className="badge b-cyan">{snapshot.ai_ablation?.llm_provider || "hybrid-ml"}</span>
        </div>

        {snapshot.ai_ablation && (
          <div className="surface-inset" style={{ marginBottom: 14 }}>
            <div style={{ fontSize: 10.5, fontWeight: 700, color: "#12B8A6", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 8 }}>
              Live P0/P1 Alert Noise Ablation
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10, marginBottom: 10 }}>
              <div>
                <div style={{ fontSize: 10.5, color: "#9AAFC1", fontWeight: 600 }}>RAW NVD MATCHES</div>
                <div className="mono tabular" style={{ fontSize: 20, fontWeight: 800, color: "#E8F0F6" }}>
                  {snapshot.ai_ablation.raw_nvd_candidates}
                </div>
              </div>
              <div>
                <div style={{ fontSize: 10.5, color: "#9AAFC1", fontWeight: 600 }}>RULES-ONLY ALERTS</div>
                <div className="mono tabular" style={{ fontSize: 20, fontWeight: 800, color: "#F5A524" }}>
                  {snapshot.ai_ablation.rules_only_p0_p1}
                </div>
              </div>
              <div>
                <div style={{ fontSize: 10.5, color: "#9AAFC1", fontWeight: 600 }}>KAVACHSURFACE P0/P1</div>
                <div className="mono tabular" style={{ fontSize: 20, fontWeight: 800, color: "#22C58B" }}>
                  {snapshot.ai_ablation.ai_triage_p0_p1}
                </div>
              </div>
            </div>
            <div style={{ fontSize: 12, color: "#9AAFC1", lineHeight: 1.48 }}>
              Triage reduces immediate P0/P1 alert queue by{" "}
              <strong style={{ color: "#12B8A6" }}>{snapshot.ai_ablation.ai_hybrid_fp_cut_pct}%</strong> (
              {snapshot.ai_ablation.evidence_excluded} proven Not Applicable,{" "}
              <strong style={{ color: "#E8F0F6" }}>{snapshot.ai_ablation.unknown_preserved}</strong> Unknowns deferred pending validation).
            </div>
          </div>
        )}

        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {(snapshot.ai_ablation?.ai_tasks_active || []).map((t) => (
            <div key={t.task} className="surface-inset" style={{ padding: "10px 12px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 3, gap: 8 }}>
                <strong style={{ fontSize: 12.5, color: "#E8F0F6" }}>{t.task}</strong>
                <span className={`badge ${isRuleMode ? "b-cyan" : "b-teal"}`}>
                  {isRuleMode ? "Math+Rule" : t.status}
                </span>
              </div>
              <div style={{ fontSize: 11.5, color: "#9AAFC1" }}>{t.mode}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Right: What-If Simulator */}
      <div className="surface">
        <div className="surface-head">
          <div>
            <div className="surface-title">Interactive What-If Remediation Simulator</div>
            <div className="surface-sub">
              Toggle security controls to recalculate composite banking risk in real time
            </div>
          </div>
          {simResult && <span className="badge b-teal tabular">-{simResult.avg_risk_reduction_pct}% Mean Risk</span>}
        </div>

        {simResult && (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 10, marginBottom: 14 }}>
            <div className="surface-inset" style={{ padding: 11 }}>
              <div style={{ fontSize: 10, color: "#9AAFC1", fontWeight: 700 }}>AVG RISK</div>
              <div className="mono tabular" style={{ fontSize: 15, fontWeight: 800, marginTop: 2 }}>
                <span style={{ color: "#9AAFC1" }}>{simResult.before_avg_risk}</span>{" "}
                <span style={{ color: "#6C8399" }}>→</span>{" "}
                <span style={{ color: "#22C58B" }}>{simResult.after_avg_risk}</span>
              </div>
            </div>
            <div className="surface-inset" style={{ padding: 11 }}>
              <div style={{ fontSize: 10, color: "#9AAFC1", fontWeight: 700 }}>PEAK RISK</div>
              <div className="mono tabular" style={{ fontSize: 15, fontWeight: 800, marginTop: 2 }}>
                <span style={{ color: "#9AAFC1" }}>{simResult.before_max_risk}</span>{" "}
                <span style={{ color: "#6C8399" }}>→</span>{" "}
                <span style={{ color: "#38BDF8" }}>{simResult.after_max_risk}</span>
              </div>
            </div>
            <div className="surface-inset" style={{ padding: 11 }}>
              <div style={{ fontSize: 10, color: "#9AAFC1", fontWeight: 700 }}>P0s MITIGATED</div>
              <div className="mono tabular" style={{ fontSize: 15, fontWeight: 800, color: "#22C58B", marginTop: 2 }}>
                {simResult.p0_mitigated}
              </div>
            </div>
            <div className="surface-inset" style={{ padding: 11 }}>
              <div style={{ fontSize: 10, color: "#9AAFC1", fontWeight: 700 }}>PATHS BROKEN</div>
              <div className="mono tabular" style={{ fontSize: 15, fontWeight: 800, color: "#12B8A6", marginTop: 2 }}>
                {simResult.paths_eliminated}
              </div>
            </div>
          </div>
        )}

        <div style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 14 }}>
          {controls.map((c) => {
            const checked = selectedControls.includes(c.id);
            return (
              <label key={c.id} className={`sim-control ${checked ? "checked" : ""}`}>
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => onToggleControl(c.id)}
                  style={{ marginTop: 3, accentColor: "#12B8A6" }}
                />
                <div>
                  <div style={{ fontSize: 13, fontWeight: 700, color: "#E8F0F6" }}>{c.title}</div>
                  <div style={{ fontSize: 12, color: "#9AAFC1", marginTop: 2 }}>{c.detail}</div>
                </div>
              </label>
            );
          })}
        </div>

        {simResult && (
          <>
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr><th>Asset</th><th>Env</th><th>Before</th><th>After</th><th>Delta</th></tr>
                </thead>
                <tbody>
                  {(showAllSimAssets ? simResult.assets : simResult.assets.slice(0, 6)).map((a) => (
                    <tr key={a.hostname}>
                      <td className="mono" style={{ color: "#E8F0F6" }}>{a.hostname}</td>
                      <td><span className="badge b-gray">{a.environment}</span></td>
                      <td className="mono tabular" style={{ color: "#9AAFC1" }}>{a.before_risk}</td>
                      <td className="mono tabular" style={{ color: "#22C58B", fontWeight: 700 }}>{a.after_risk}</td>
                      <td className="mono tabular" style={{ color: a.delta < 0 ? "#38BDF8" : "#9AAFC1", fontWeight: 700 }}>{a.delta}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {simResult.assets.length > 6 && (
              <div style={{ marginTop: 8, textAlign: "right" }}>
                <button type="button" className="btn btn-sm" onClick={onToggleShowAll}>
                  {showAllSimAssets ? "Show Top 6" : `Show All (${simResult.assets.length})`}
                </button>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
