import React from "react";
import { AlertOctagon, Lock, Trash2 } from "lucide-react";
import type { AllowlistEntry } from "../../types";
import { EmptyState } from "../UiPrimitives";

interface Props {
  allowlist: AllowlistEntry[];
  auditLogs: any[];
  benchmarks: any;
  loading: boolean;
  newDomain: string;
  newOwner: string;
  showAllAudit: boolean;
  onChangeDomain: (v: string) => void;
  onChangeOwner: (v: string) => void;
  onAddAllowlist: (e: React.FormEvent) => void;
  onDeleteAllowlist: (domain: string) => void;
  onTestScopeBlock: () => void;
  onToggleShowAllAudit: () => void;
}

export const GovernanceScreen: React.FC<Props> = ({
  allowlist,
  auditLogs,
  benchmarks,
  loading,
  newDomain,
  newOwner,
  showAllAudit,
  onChangeDomain,
  onChangeOwner,
  onAddAllowlist,
  onDeleteAllowlist,
  onTestScopeBlock,
  onToggleShowAllAudit,
}) => (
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

      <div className="table-wrap" style={{ marginBottom: 16 }}>
        <table className="soc-table">
          <thead>
            <tr><th>Domain Root</th><th>Mode</th><th>Owner</th><th>Action</th></tr>
          </thead>
          <tbody>
            {allowlist.map((a) => (
              <tr key={a.domain}>
                <td className="mono" style={{ fontWeight: 600 }}>{a.domain}</td>
                <td><span className="badge b-blue">{a.mode}</span></td>
                <td>{a.owner}</td>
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

      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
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
                  <td className="mono">{l.target_domain}</td>
                  <td>{l.allowed ? <span className="badge b-teal">Allowed</span> : <span className="badge b-red">Blocked</span>}</td>
                  <td style={{ fontSize: 12, color: "#475569" }}>{l.reason}</td>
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
        <span className="badge b-blue">{benchmarks?.runtime_ms ? `${benchmarks.runtime_ms} ms` : "Suite"}</span>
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
                <tr><th>Criterion</th><th>Measured</th><th>Target</th><th>Status</th></tr>
              </thead>
              <tbody>
                {(benchmarks.metrics || []).map((m: any, i: number) => (
                  <tr key={i}>
                    <td style={{ fontWeight: 600 }}>{m.name}</td>
                    <td className="mono tabular" style={{ color: "#2563eb", fontWeight: 700 }}>{m.measured}</td>
                    <td className="mono tabular" style={{ color: "#475569" }}>{m.target}</td>
                    <td><span className={`badge ${m.passed ? "b-teal" : "b-amber"}`}>{m.passed ? "PASS" : "CHECK"}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="surface-inset" style={{ fontSize: 12, color: "#475569", lineHeight: 1.55 }}>
            <div>
              <strong style={{ color: "#0f172a" }}>Tier 3 Public Check (example.com):</strong> {benchmarks.public_domain_check}
            </div>
            <div style={{ marginTop: 4 }}>
              <strong style={{ color: "#0f172a" }}>AWS Deployment Readiness:</strong> Serverless SAM template for Mumbai (<span className="mono">ap-south-1</span>), zero NAT Gateway / OpenSearch cost traps.
            </div>
          </div>
        </>
      )}
    </div>
  </div>
);
