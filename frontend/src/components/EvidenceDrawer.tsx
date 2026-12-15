import React, { useEffect } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { AlertTriangle, ShieldCheck, X } from "lucide-react";
import type { EvidenceRecord } from "../types";

export interface DrawerPayload {
  title: string;
  subtitle?: string;
  confidence?: number;
  badge?: string;
  details: Array<{ label: string; value: string }>;
  evidenceList: EvidenceRecord[];
  extraSection?: React.ReactNode;
}

interface Props {
  payload: DrawerPayload | null;
  onClose: () => void;
}

export const EvidenceDrawer: React.FC<Props> = ({ payload, onClose }) => {
  useEffect(() => {
    if (!payload) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [payload, onClose]);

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
            initial={{ x: 40, opacity: 0 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: 40, opacity: 0 }}
            transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, borderBottom: "1px solid var(--border-subtle)", paddingBottom: 14 }}>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 10.5, fontWeight: 700, color: "#2563eb", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                  Forensic Evidence Drawer
                </div>
                <h3 className="mono" style={{ fontSize: 15.5, fontWeight: 800, color: "#0f172a", marginTop: 4, overflowWrap: "anywhere" }}>
                  {payload.title}
                </h3>
                {payload.subtitle && (
                  <div style={{ fontSize: 12.5, color: "#64748b", marginTop: 3 }}>{payload.subtitle}</div>
                )}
              </div>
              <button
                type="button"
                className="btn"
                onClick={onClose}
                aria-label="Close evidence drawer"
                style={{ padding: "0 9px", flexShrink: 0 }}
              >
                <X size={16} />
              </button>
            </div>

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {payload.badge && <span className="badge b-blue">{payload.badge}</span>}
              {payload.confidence !== undefined && (
                <span className="badge b-teal">
                  <ShieldCheck size={12} /> Confidence: {(payload.confidence * 100).toFixed(0)}%
                </span>
              )}
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {payload.details.map((d, i) => (
                <div key={i} className="surface-inset">
                  <div style={{ fontSize: 10, fontWeight: 700, color: "#64748b", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                    {d.label}
                  </div>
                  <div style={{ fontSize: 12.5, color: "#0f172a", marginTop: 3, lineHeight: 1.45, overflowWrap: "anywhere" }}>
                    {d.value}
                  </div>
                </div>
              ))}
            </div>

            {payload.extraSection}

            <div>
              <div style={{ fontSize: 10.5, fontWeight: 700, color: "#475569", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 8 }}>
                Raw Collected Proof ({payload.evidenceList.length})
              </div>
              {payload.evidenceList.length === 0 ? (
                <div className="proof-box" style={{ color: "#cbd5e1", display: "flex", alignItems: "center", gap: 8 }}>
                  <AlertTriangle size={14} color="#f59e0b" />
                  <span>No external raw proof attached.</span>
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  {payload.evidenceList.map((ev) => (
                    <div key={ev.evidence_id} className="proof-box">
                      <div style={{ color: "#94a3b8", fontSize: 10.5, marginBottom: 5 }}>
                        [{ev.collector_source}{ev.evidence_type ? ` · ${ev.evidence_type}` : ""}] ·{" "}
                        {ev.observed_at.slice(0, 19).replace("T", " ")} UTC · Conf {(ev.confidence * 100).toFixed(0)}%
                        {ev.verification_status ? ` · ${ev.verification_status}` : ""}
                      </div>
                      {ev.source_url && (
                        <div style={{ color: "#93c5fd", fontSize: 10.5, marginBottom: 5 }}>
                          Source: {ev.source_url}
                        </div>
                      )}
                      {ev.raw_proof}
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
