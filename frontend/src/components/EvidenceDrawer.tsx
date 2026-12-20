import React, { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { AlertTriangle, Check, Copy, ShieldCheck, X } from "lucide-react";
import type { EvidenceRecord, ScanSnapshot } from "../types";

export interface DrawerPayload {
  title: string;
  subtitle?: string;
  confidence?: number;
  badge?: string;
  details: Array<{ label: string; value: string }>;
  evidenceList: EvidenceRecord[];
  cnameChain?: Array<{ step: string; status: string; detail: string }>;
  extraSection?: React.ReactNode;
}

export function buildGraphNodeDrawerPayload(
  snapshot: ScanSnapshot,
  node: Record<string, any>
): DrawerPayload {
  const labelStr = String(node.label || node.id || "");
  const cleanId = String(node.id || "").replace(/^(org|host|dep|cve|api):/, "");
  const evIds: string[] = [...(node.evidence_ids || [])];

  if (node.kind === "Host" || node.kind === "ShadowHost") {
    const asset = snapshot.assets.find((a) => a.hostname === labelStr || a.asset_id === cleanId);
    if (asset) {
      for (const eid of asset.evidence_ids) {
        if (!evIds.includes(eid)) evIds.push(eid);
      }
      return {
        title: asset.hostname,
        subtitle: `${asset.environment} · ${asset.asset_role}`,
        confidence: asset.attribution_score,
        badge: asset.is_shadow ? "Shadow Asset" : "Known CMDB Asset",
        details: [
          { label: "Risk Score", value: `${asset.risk_score} / 100` },
          { label: "Environment", value: asset.is_exposed_non_prod ? `${asset.environment} (Exposed Non-Prod)` : asset.environment },
          { label: "WAF / Edge", value: asset.cdn_waf || "None (Direct Exposure)" },
          { label: "TLS Posture", value: `${asset.tls_version || "TLS"} · ${asset.tls_days_remaining ?? "?"}d remaining` },
          {
            label: "Network & ASN",
            value: `${asset.ip_addresses.join(", ") || "CNAME Only"} · ${asset.asn || "N/A"} (${asset.asn_org || "External"})`,
          },
        ],
        evidenceList: evIds.map((id) => snapshot.evidence_store[id]).filter(Boolean),
      };
    }
  }

  if (node.kind === "OSS" || node.kind === "ThirdParty") {
    const dep = snapshot.dependencies.find((d) => d.name === labelStr || d.dep_id === cleanId);
    if (dep) {
      if (dep.evidence_id && !evIds.includes(dep.evidence_id)) evIds.push(dep.evidence_id);
      // Convert CnameValidationStep to Array<{ step, status, detail }>
      const cnameChain = dep.cname_validation_chain.map((s) => ({
        step: s.step,
        status: s.status,
        detail: s.detail,
      }));
      return {
        title: dep.name,
        subtitle: `${dep.dep_kind} · ${dep.source_type}`,
        confidence: dep.confidence,
        badge: dep.cname_status || dep.risk_level,
        details: [
          { label: "Category", value: dep.dep_kind },
          { label: "Risk Level", value: dep.risk_level },
          { label: "Affected Hosts", value: dep.target_hosts.join(", ") || "None" },
          {
            label: "Supply-Chain Checks",
            value: dep.osv_cves.length
              ? `OSV CVEs: ${dep.osv_cves.join(", ")}`
              : dep.cname_status
                ? dep.cname_status
                : dep.sri_present === false
                  ? "Missing Subresource Integrity (SRI)"
                  : "No active findings flagged",
          },
        ],
        cnameChain: cnameChain.length ? cnameChain : undefined,
        evidenceList: evIds.map((id) => snapshot.evidence_store[id]).filter(Boolean),
      };
    }
  }

  if (node.kind === "UndocAPI") {
    const api = snapshot.apis.find(
      (a) => `${a.host}${a.path}` === labelStr || labelStr.includes(a.path) || a.api_id === cleanId
    );
    if (api) {
      if (api.evidence_id && !evIds.includes(api.evidence_id)) evIds.push(api.evidence_id);
      return {
        title: `${api.host}${api.path}`,
        subtitle: `${api.api_type} · ${api.method}`,
        confidence: api.confidence,
        badge: api.is_documented ? "Documented API" : "Undocumented API",
        details: [
          { label: "Protocol", value: `${api.api_type} (${api.version})` },
          { label: "Auth Mechanism", value: api.auth_mechanism },
          { label: "Discovery Source", value: api.discovery_source },
        ],
        evidenceList: evIds.map((id) => snapshot.evidence_store[id]).filter(Boolean),
      };
    }
  }

  if (node.kind === "CVE") {
    const cve = snapshot.cves.find((c) => `${c.cve_id}` === labelStr || c.finding_id === cleanId || cleanId.startsWith(c.cve_id));
    if (cve) {
      for (const eid of cve.evidence_ids) {
        if (!evIds.includes(eid)) evIds.push(eid);
      }
      return {
        title: `${cve.cve_id} on ${cve.host}`,
        subtitle: `CPE: ${cve.cpe}`,
        confidence: cve.confidence,
        badge: cve.applicability_state,
        details: [
          { label: "CVSS / EPSS", value: `CVSS ${cve.cvss} · EPSS ${(cve.epss * 100).toFixed(1)}%` },
          { label: "CISA KEV", value: cve.in_cisa_kev ? "YES (Actively Exploited)" : "No" },
          { label: "5-State Rationale", value: cve.rationale },
        ],
        evidenceList: evIds.map((id) => snapshot.evidence_store[id]).filter(Boolean),
      };
    }
  }

  const fallbackDetails: Array<{ label: string; value: string }> = [];
  if (node.kind === "Organisation") {
    fallbackDetails.push(
      { label: "Authorised Scope", value: snapshot.target_domain },
      { label: "Collection Mode", value: snapshot.mode },
      { label: "Discovered Hosts", value: String(snapshot.assets.length) },
      { label: "Snapshot ID", value: snapshot.snapshot_id }
    );
  } else {
    if (node.env) fallbackDetails.push({ label: "Environment", value: String(node.env) });
    if (node.role) fallbackDetails.push({ label: "Role", value: String(node.role) });
    if (node.risk !== undefined && node.risk !== null) fallbackDetails.push({ label: "Risk Score", value: `${node.risk} / 100` });
    if (node.auth) fallbackDetails.push({ label: "Auth", value: String(node.auth) });
    if (node.cname_status) fallbackDetails.push({ label: "CNAME Status", value: String(node.cname_status) });
  }

  return {
    title: labelStr,
    subtitle: `Node Kind: ${node.kind}`,
    confidence: node.confidence,
    badge: node.state || node.env || node.dep_kind || node.kind,
    details: fallbackDetails,
    evidenceList: evIds.map((id) => snapshot.evidence_store[id]).filter(Boolean),
  };
}

interface Props {
  payload: DrawerPayload | null;
  onClose: () => void;
}

export const EvidenceDrawer: React.FC<Props> = ({ payload, onClose }) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!payload) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [payload, onClose]);

  const copyProof = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
    } catch {
      /* ignore clipboard denied */
    }
  };

  return (
    <AnimatePresence>
      {payload && (
        <motion.div
          className="drawer-backdrop"
          onClick={onClose}
          role="dialog"
          aria-modal="true"
          aria-label={`Evidence details for ${payload.title}`}
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.16 }}
        >
          <motion.div
            className="drawer-panel"
            onClick={(e) => e.stopPropagation()}
            initial={{ opacity: 0, y: -8, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -8, scale: 0.98 }}
            transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "flex-start",
                gap: 12,
                borderBottom: "1px solid var(--border-subtle)",
                paddingBottom: 12,
              }}
            >
              <div style={{ minWidth: 0 }}>
                <div
                  style={{
                    fontSize: 10.5,
                    fontWeight: 700,
                    color: "#12B8A6",
                    textTransform: "uppercase",
                    letterSpacing: "0.08em",
                  }}
                >
                  Forensic Evidence Inspector
                </div>
                <h3
                  className="mono"
                  style={{
                    fontSize: 15,
                    fontWeight: 700,
                    color: "#E8F0F6",
                    marginTop: 4,
                    overflowWrap: "anywhere",
                  }}
                >
                  {payload.title}
                </h3>
                {payload.subtitle && (
                  <div style={{ fontSize: 12, color: "#9AAFC1", marginTop: 2 }}>{payload.subtitle}</div>
                )}
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={onClose}
                aria-label="Close evidence drawer"
                style={{ padding: "0 9px", flexShrink: 0 }}
              >
                <X size={15} />
              </button>
            </div>

            {(payload.badge || payload.confidence !== undefined) && (
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {payload.badge && <span className="badge b-cyan">{payload.badge}</span>}
                {payload.confidence !== undefined && (
                  <span className="badge b-teal tabular">
                    <ShieldCheck size={12} /> Confidence: {(payload.confidence * 100).toFixed(0)}%
                  </span>
                )}
              </div>
            )}

            {payload.details.length > 0 && (
              <div className="drawer-kv-grid">
                {payload.details.map((d, i) => {
                  const isWide = d.value.length > 34 || d.label.toLowerCase().includes("rationale") || d.label.toLowerCase().includes("signal");
                  return (
                    <div
                      key={i}
                      className="surface-inset"
                      style={{
                        gridColumn: isWide ? "1 / -1" : undefined,
                        padding: "9px 12px",
                        borderRadius: 10,
                      }}
                    >
                      <div
                        style={{
                          fontSize: 10,
                          fontWeight: 700,
                          color: "#9AAFC1",
                          textTransform: "uppercase",
                          letterSpacing: "0.06em",
                        }}
                      >
                        {d.label}
                      </div>
                      <div
                        style={{
                          fontSize: 12.5,
                          color: "#E8F0F6",
                          marginTop: 3,
                          lineHeight: 1.45,
                          overflowWrap: "anywhere",
                        }}
                      >
                        {d.value}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {payload.extraSection}

            {payload.cnameChain && (
              <div style={{ marginTop: 16 }}>
                <div style={{ fontSize: 10.5, fontWeight: 700, color: "#9AAFC1", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 8 }}>
                  CNAME Validation Chain (5-Step)
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {payload.cnameChain.map((s, i) => (
                    <div key={i} style={{ background: "rgba(30, 41, 59, 0.4)", padding: "6px 10px", borderRadius: 6, fontSize: 12 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 2 }}>
                        <span style={{ color: "#E8F0F6", fontWeight: 600 }}>{s.step}</span>
                        <span className={`badge ${s.status === "Observed" || s.status === "Active" || s.status === "Identified" ? "b-teal" : s.status === "Required" ? "b-red" : "b-amber"}`} style={{ fontSize: 9 }}>{s.status}</span>
                      </div>
                      <div style={{ color: "#9AAFC1" }}>{s.detail}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div>
              <div
                style={{
                  fontSize: 10.5,
                  fontWeight: 700,
                  color: "#9AAFC1",
                  textTransform: "uppercase",
                  letterSpacing: "0.06em",
                  marginBottom: 7,
                }}
              >
                Raw Collected Proof ({payload.evidenceList.length})
              </div>
              {payload.evidenceList.length === 0 ? (
                <div className="proof-box" style={{ color: "#9AAFC1", display: "flex", alignItems: "center", gap: 8 }}>
                  <AlertTriangle size={14} color="#F5A524" />
                  <span>No external raw proof attached.</span>
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  {payload.evidenceList.map((ev) => (
                    <div key={ev.evidence_id} className="proof-box">
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8, marginBottom: 5 }}>
                        <div style={{ color: "#9AAFC1", fontSize: 10.5 }}>
                          [{ev.collector_source}{ev.evidence_type ? ` · ${ev.evidence_type}` : ""}] ·{" "}
                          {ev.observed_at.slice(0, 19).replace("T", " ")} UTC · Conf {(ev.confidence * 100).toFixed(0)}%
                          {ev.verification_status ? ` · ${ev.verification_status}` : ""}
                        </div>
                        <button
                          type="button"
                          onClick={() => void copyProof(ev.evidence_id, ev.raw_proof)}
                          aria-label="Copy raw proof"
                          title="Copy raw proof"
                          style={{
                            background: "rgba(32, 55, 75, 0.7)",
                            border: "1px solid rgba(154, 175, 193, 0.22)",
                            borderRadius: 9999,
                            padding: "2px 8px",
                            color: copiedId === ev.evidence_id ? "#5EEAD4" : "#9AAFC1",
                            fontSize: 10,
                            fontWeight: 600,
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 4,
                            cursor: "pointer",
                            flexShrink: 0,
                          }}
                        >
                          {copiedId === ev.evidence_id ? <Check size={10} /> : <Copy size={10} />}
                          {copiedId === ev.evidence_id ? "Copied" : "Copy"}
                        </button>
                      </div>
                      {ev.source_url && (
                        <div style={{ color: "#38BDF8", fontSize: 10.5, marginBottom: 5 }}>
                          Source: {ev.source_url}
                        </div>
                      )}
                      <div style={{ color: "#E8F0F6" }}>{ev.raw_proof}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
};
