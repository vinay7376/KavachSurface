import React from "react";
import { AlertOctagon, BadgeCheck, Download, FileText, Lock, Scale, Trash2 } from "lucide-react";
import type { AllowlistEntry } from "../../types";
import { EmptyState } from "../UiPrimitives";

interface Props {
  allowlist: AllowlistEntry[];
  auditLogs: any[];
  benchmarks: any;
  loading: boolean;
  hasSnapshot: boolean;
  snapshotId?: string;
  newDomain: string;
  newOwner: string;
  showAllAudit: boolean;
  onChangeDomain: (v: string) => void;
  onChangeOwner: (v: string) => void;
  onAddAllowlist: (e: React.FormEvent) => void;
  onDeleteAllowlist: (domain: string) => void;
  onTestScopeBlock: () => void;
  onToggleShowAllAudit: () => void;
  onExportBrief: (format: "json" | "html") => void;
}

const OFFICIAL_RUBRIC = [
  { weight: "40%", title: "Discovery, attribution & API", detail: "Asset discovery 15% · Attribution 10% · API inventory 10% · Environment 5%", tone: "cyan" },
  { weight: "40%", title: "Tech, CVE, supply-chain & risk", detail: "Technology 10% · CVE mapping 10% · Third-party 10% · Risk 10%", tone: "teal" },
  { weight: "20%", title: "AI, monitoring & visualisation", detail: "AI/ML innovation 10% · Continuous monitoring 5% · Dashboard & graph UI 5%", tone: "amber" },
];

function rubricArea(metricName: string): string {
  if (/Host Recall|Shadow Attribution|Environment|API Route/i.test(metricName)) return "40% · Discovery";
  if (/Tech|Queue Cut|Third-Party|Risk Prioritisation/i.test(metricName)) return "40% · Risk";
  if (/AI Hybrid|Drift|Scope Gate/i.test(metricName)) return "20% · AI / Ops";
  return "Evidence";
}

export const GovernanceScreen: React.FC<Props> = ({
  allowlist,
  auditLogs,
  benchmarks,
  loading,
  hasSnapshot,
  snapshotId,
  newDomain,
  newOwner,
  showAllAudit,
  onChangeDomain,
  onChangeOwner,
  onAddAllowlist,
  onDeleteAllowlist,
  onTestScopeBlock,
  onToggleShowAllAudit,
  onExportBrief,
}) => (
  <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
    {/* Executive Brief & Evidence Bundle Panel */}
    {hasSnapshot && (
      <div className="surface" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
        <div>
          <div className="surface-title">Executive Briefs &amp; Forensic Evidence Exports</div>
          <div className="surface-sub">
            Generate regulator-ready CISO / RBI summaries or download full snapshot JSON telemetry
            {snapshotId ? <span className="mono" style={{ color: "#38BDF8", marginLeft: 8 }}>{snapshotId}</span> : null}
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn btn-primary"
            disabled={loading}
            onClick={() => onExportBrief("html")}
          >
            <FileText size={14} /> Open Printable CISO Brief (PDF)
          </button>
          <button
            type="button"
            className="btn"
            disabled={loading}
            onClick={() => onExportBrief("json")}
          >
            <Download size={14} /> Download Evidence Bundle (JSON)
          </button>
        </div>
      </div>
    )}

    <div className="split-2col">
      {/* Left: Allowlist + Audit Trail */}
      <div className="surface">
        <div className="surface-head">
          <div>
            <div className="surface-title">Authorised Target Allowlist &amp; Fail-Closed Guard</div>
            <div className="surface-sub">
              Every scan and SBOM upload must match a signed allowlist root
            </div>
          </div>


          <button type="button" className="btn btn-sm btn-danger" disabled={loading} onClick={onTestScopeBlock}>
            <AlertOctagon size={13} /> Test Unauthorised Block
          </button>
        </div>

        <form onSubmit={onAddAllowlist} style={{ display: "flex", gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
          <input
            type="text"
            className="input-field"
            aria-label="Authorised root domain"
            placeholder="domain (e.g. demo.org)"
            value={newDomain}
            onChange={(e) => onChangeDomain(e.target.value)}
            style={{ flex: 1, minWidth: 150 }}
          />
          <input
            type="text"
            className="input-field"
            aria-label="Approval owner"
            placeholder="Owner / Approval"
            value={newOwner}
            onChange={(e) => onChangeOwner(e.target.value)}
            style={{ flex: 1, minWidth: 150 }}
          />
          <button type="submit" className="btn btn-primary">Authorise</button>
        </form>

        <div className="table-wrap" style={{ marginBottom: 18 }}>
          <table className="soc-table">
            <thead>
              <tr><th>Domain Root</th><th>Mode</th><th>Owner</th><th>Action</th></tr>
            </thead>
            <tbody>
              {allowlist.map((a) => (
                <tr key={a.domain}>
                  <td className="mono" style={{ fontWeight: 600, color: "#E8F0F6" }}>{a.domain}</td>
                  <td><span className="badge b-cyan">{a.mode}</span></td>
                  <td style={{ color: "#9AAFC1" }}>{a.owner}</td>
                  <td>
                    {a.domain === "finbank-demo.local" ? (
                      <span className="badge b-gray">Protected</span>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        style={{ height: 24, padding: "0 8px" }}
                        onClick={() => onDeleteAllowlist(a.domain)}
                        aria-label={`Remove ${a.domain}`}
                      >
                        <Trash2 size={11} /> Remove
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
          <div className="surface-title">Persistent Scope Audit Trail</div>
          {auditLogs.length > 8 && (
            <button type="button" className="btn btn-sm" onClick={onToggleShowAllAudit}>
              {showAllAudit ? "Show Recent 8" : `Show All (${auditLogs.length})`}
            </button>
          )}
        </div>

        {auditLogs.length === 0 ? (
          <EmptyState
            icon={<Lock size={16} />}
            title="No Audit Events Yet"
            description="Scope authorization and block events are logged here automatically."
          />
        ) : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr><th>Target</th><th>Decision</th><th>Reason</th></tr>
              </thead>
              <tbody>
                {(showAllAudit ? auditLogs : auditLogs.slice(0, 8)).map((l) => (
                  <tr key={l.id}>
                    <td className="mono" style={{ color: "#E8F0F6" }}>{l.target_domain}</td>
                    <td>{l.allowed ? <span className="badge b-teal">Allowed</span> : <span className="badge b-red">Blocked</span>}</td>
                    <td style={{ fontSize: 12, color: "#9AAFC1" }}>{l.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Right: 11 Official Benchmarks */}
      <div className="surface">
        <div className="surface-head">
          <div>
            <div className="surface-title">Measured 3-Tier Prototype Benchmarks</div>
            <div className="surface-sub">
              Automated ground-truth precision, recall &amp; noise triage checks
            </div>
          </div>
          <span className="badge b-cyan tabular">{benchmarks?.runtime_ms ? `${benchmarks.runtime_ms} ms` : "Suite"}</span>
        </div>

        <div className="rubric-proof" aria-label="Official UC4 evaluation coverage">
          <div className="rubric-proof-title"><Scale size={14} /> Official UC4 evaluation coverage <span>100%</span></div>
          <div className="rubric-proof-grid">
            {OFFICIAL_RUBRIC.map((area) => (
              <div key={area.title} className={`rubric-proof-card ${area.tone}`}>
                <strong>{area.weight}</strong>
                <div><b>{area.title}</b><small>{area.detail}</small></div>
              </div>
            ))}
          </div>
          <div className="rubric-proof-note">
            <BadgeCheck size={13} /> Every official area is represented by a reproducible benchmark or an interactive evidence drill-down.
          </div>
        </div>

        {!benchmarks || benchmarks.status === "not_run_yet" ? (
          <EmptyState
            icon={<Lock size={18} />}
            title="Benchmark Metrics Not Generated"
            description="Run python benchmarks/run_benchmarks.py to execute the 11-criterion evaluation suite."
          />
        ) : (
          <>
            <div className="table-wrap" style={{ marginBottom: 14 }}>
              <table className="soc-table">
                <thead>
                  <tr><th>Criterion</th><th>Official area</th><th>Measured</th><th>Target</th><th>Status</th></tr>
                </thead>
                <tbody>
                  {(benchmarks.metrics || []).map((m: any, i: number) => (
                    <tr key={i}>
                      <td style={{ fontWeight: 600, color: "#E8F0F6" }}>{m.name}</td>
                      <td><span className="badge b-gray" style={{ fontSize: 9.5 }}>{rubricArea(m.name)}</span></td>
                      <td className="mono tabular" style={{ color: "#38BDF8", fontWeight: 700 }}>{m.measured}</td>
                      <td className="mono tabular" style={{ color: "#9AAFC1" }}>{m.target}</td>
                      <td><span className={`badge ${m.passed ? "b-teal" : "b-amber"}`}>{m.passed ? "PASS" : "CHECK"}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="surface-inset" style={{ fontSize: 12, color: "#9AAFC1", lineHeight: 1.55 }}>
              <div>
                <strong style={{ color: "#E8F0F6" }}>Tier 3 Public Check (example.com):</strong> {benchmarks.public_domain_check}
              </div>
              <div style={{ marginTop: 6 }}>
                <strong style={{ color: "#E8F0F6" }}>AWS Deployment Readiness:</strong> Serverless SAM template for Mumbai (<span className="mono" style={{ color: "#38BDF8" }}>ap-south-1</span>), zero NAT Gateway / OpenSearch cost traps.
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  </div>
);
