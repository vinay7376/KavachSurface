import React from "react";
import { motion } from "framer-motion";
import { Info } from "lucide-react";

export function riskColor(score: number): string {
  if (score >= 75) return "#ef4444";
  if (score >= 55) return "#f59e0b";
  return "#22d3ee";
}

export function cveBadgeClass(state: string): string {
  if (state === "Applicable") return "b-red";
  if (state === "Likely Applicable" || state === "Potentially Applicable") return "b-amber";
  if (state.startsWith("Unknown")) return "b-indigo";
  return "b-teal";
}

export const MotionSection: React.FC<{
  children: React.ReactNode;
  sectionKey: string;
}> = ({ children, sectionKey }) => (
  <motion.div
    key={sectionKey}
    initial={{ opacity: 0, y: 6 }}
    animate={{ opacity: 1, y: 0 }}
    transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
  >
    {children}
  </motion.div>
);

export const StatCard: React.FC<{
  label: string;
  value: string | number;
  meta: string;
  accentColor?: string;
  valueColor?: string;
  monoMeta?: boolean;
  onClick?: () => void;
}> = ({ label, value, meta, accentColor = "#14b8a6", valueColor, monoMeta = false, onClick }) => (
  <motion.button
    type="button"
    className="q5-card"
    style={{ borderTopColor: accentColor }}
    onClick={onClick}
    whileHover={{ y: -2 }}
    transition={{ duration: 0.14 }}
  >
    <div className="q5-label">{label}</div>
    <div className="q5-value tabular" style={valueColor ? { color: valueColor } : undefined}>
      {value}
    </div>
    <div className={`q5-meta ${monoMeta ? "mono" : ""}`} title={meta}>
      {meta}
    </div>
  </motion.button>
);

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="surface-inset" style={{ textAlign: "center", padding: "32px 20px" }}>
    <div style={{ display: "inline-flex", padding: 10, borderRadius: 10, background: "rgba(34,211,238,0.08)", color: "#22d3ee", marginBottom: 10 }}>
      {icon}
    </div>
    <div className="surface-title" style={{ marginBottom: 4 }}>{title}</div>
    <div className="surface-sub" style={{ maxWidth: 460, margin: "0 auto" }}>{description}</div>
    {action && <div style={{ marginTop: 14 }}>{action}</div>}
  </div>
);

export const InfoTooltip: React.FC<{ text: string }> = ({ text }) => (
  <span className="tooltip-wrap" tabIndex={0} aria-label={text}>
    <Info size={13} color="#64748b" />
    <span className="tooltip-text">{text}</span>
  </span>
);

export const DashboardSkeleton: React.FC = () => (
  <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
    <div className="q5-grid">
      {[0, 1, 2, 3, 4].map((i) => (
        <div key={i} className="surface" style={{ padding: 15 }}>
          <div className="skeleton-bar" style={{ height: 10, width: "60%", marginBottom: 10 }} />
          <div className="skeleton-bar" style={{ height: 26, width: "45%", marginBottom: 8 }} />
          <div className="skeleton-bar" style={{ height: 10, width: "85%" }} />
        </div>
      ))}
    </div>
    <div className="hero-3d-stage">
      <div className="surface" style={{ height: 340 }}>
        <div className="skeleton-bar" style={{ height: 16, width: 240, marginBottom: 14 }} />
        <div className="skeleton-bar" style={{ height: 270, width: "100%" }} />
      </div>
      <div className="surface" style={{ height: 340 }}>
        <div className="skeleton-bar" style={{ height: 16, width: 180, marginBottom: 14 }} />
        <div className="skeleton-bar" style={{ height: 270, width: "100%" }} />
      </div>
    </div>
  </div>
);
