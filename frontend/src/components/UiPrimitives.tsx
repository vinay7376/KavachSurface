import React, { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ArrowUpRight, Check, ChevronDown, Info } from "lucide-react";

export function riskColor(score: number): string {
  if (score >= 75) return "#e11d48";
  if (score >= 55) return "#d97706";
  return "#0284c7";
}

export function cveBadgeClass(state: string): string {
  if (state === "Applicable") return "b-red";
  if (state === "Likely Applicable" || state === "Potentially Applicable") return "b-amber";
  if (state.startsWith("Unknown")) return "b-indigo";
  return "b-teal";
}

export interface PillOption {
  value: string;
  label: string;
}

export const PillSelect: React.FC<{
  prefix: string;
  value: string;
  options: PillOption[];
  onChange: (value: string) => void;
  ariaLabel: string;
  mono?: boolean;
  alignRight?: boolean;
  compact?: boolean;
  title?: string;
}> = ({
  prefix,
  value,
  options,
  onChange,
  ariaLabel,
  mono = false,
  alignRight = false,
  compact = false,
  title,
}) => {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const activeOpt = options.find((o) => o.value === value);

  return (
    <div ref={rootRef} style={{ position: "relative", display: "inline-block" }}>
      <button
        type="button"
        className="pill-select-trigger"
        style={compact ? { height: 30, padding: "0 10px 0 11px" } : undefined}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        title={title}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="pill-select-prefix">{prefix}</span>
        <span className={mono ? "mono" : undefined} style={{ color: "#0f172a" }}>
          {activeOpt?.label || value}
        </span>
        <ChevronDown
          size={13}
          color="#64748b"
          style={{
            transform: open ? "rotate(180deg)" : "rotate(0deg)",
            transition: "transform 0.15s ease",
            flexShrink: 0,
          }}
        />
      </button>

      <AnimatePresence>
        {open && (
          <motion.div
            role="listbox"
            aria-label={ariaLabel}
            className="pill-dropdown-menu"
            style={alignRight ? { left: "auto", right: 0 } : undefined}
            initial={{ opacity: 0, y: -4, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -4, scale: 0.98 }}
            transition={{ duration: 0.14, ease: [0.22, 1, 0.36, 1] }}
          >
            {options.map((opt) => {
              const selected = opt.value === value;
              return (
                <button
                  type="button"
                  key={opt.value}
                  role="option"
                  aria-selected={selected}
                  className={`pill-dropdown-option ${selected ? "active" : ""} ${mono ? "mono" : ""}`}
                  onClick={() => {
                    onChange(opt.value);
                    setOpen(false);
                  }}
                >
                  <span>{opt.label}</span>
                  {selected && <Check size={13} color="#2563eb" />}
                </button>
              );
            })}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
};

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
  icon?: React.ReactNode;
  accentColor?: string;
  valueColor?: string;
  monoMeta?: boolean;
  onClick?: () => void;
}> = ({ label, value, meta, icon, accentColor = "#2563eb", valueColor, monoMeta = false, onClick }) => (
  <motion.button
    type="button"
    className="q5-card"
    style={{ borderTopColor: accentColor }}
    onClick={onClick}
    whileHover={{ y: -2 }}
    transition={{ duration: 0.14 }}
  >
    <div className="q5-top">
      <div className="q5-label">{label}</div>
      <div className="q5-icon" style={{ color: accentColor, background: `${accentColor}14` }}>
        {icon || <ArrowUpRight size={14} />}
      </div>
    </div>
    <div className="q5-value tabular" style={valueColor ? { color: valueColor } : undefined}>
      {value}
    </div>
    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
      <div className={`q5-meta ${monoMeta ? "mono" : ""}`} title={meta}>
        {meta}
      </div>
      <ArrowUpRight size={13} color="#94a3b8" style={{ flexShrink: 0 }} />
    </div>
  </motion.button>
);

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="surface-inset" style={{ textAlign: "center", padding: "36px 22px" }}>
    <div style={{ display: "inline-flex", padding: 11, borderRadius: 10, background: "#eff6ff", color: "#2563eb", marginBottom: 12 }}>
      {icon}
    </div>
    <div className="surface-title" style={{ marginBottom: 5 }}>{title}</div>
    <div className="surface-sub" style={{ maxWidth: 480, margin: "0 auto" }}>{description}</div>
    {action && <div style={{ marginTop: 15 }}>{action}</div>}
  </div>
);

export const InfoTooltip: React.FC<{ text: string }> = ({ text }) => (
  <span className="tooltip-wrap" tabIndex={0} aria-label={text}>
    <Info size={14} color="#64748b" />
    <span className="tooltip-text">{text}</span>
  </span>
);

export const DashboardSkeleton: React.FC = () => (
  <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
    <div className="q5-grid">
      {[0, 1, 2, 3, 4].map((i) => (
        <div key={i} className="surface" style={{ padding: 16 }}>
          <div className="skeleton-bar" style={{ height: 12, width: "60%", marginBottom: 12 }} />
          <div className="skeleton-bar" style={{ height: 28, width: "45%", marginBottom: 10 }} />
          <div className="skeleton-bar" style={{ height: 12, width: "85%" }} />
        </div>
      ))}
    </div>
    <div className="hero-3d-stage">
      <div className="surface" style={{ height: 360 }}>
        <div className="skeleton-bar" style={{ height: 18, width: 240, marginBottom: 14 }} />
        <div className="skeleton-bar" style={{ height: 285, width: "100%" }} />
      </div>
      <div className="surface" style={{ height: 360 }}>
        <div className="skeleton-bar" style={{ height: 18, width: 180, marginBottom: 14 }} />
        <div className="skeleton-bar" style={{ height: 285, width: "100%" }} />
      </div>
    </div>
  </div>
);
