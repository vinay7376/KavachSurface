import React, { Suspense, lazy, useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Cpu,
  Download,
  EyeOff,
  FileText,
  Layers,
  LayoutDashboard,
  Lock,
  Menu,
  MoreHorizontal,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Shield,
  ShieldAlert,
  Upload,
  X,
  Zap,
} from "lucide-react";
import {
  addAllowlist,
  deleteAllowlist,
  deleteUploadedSbom,
  exportBrief,
  fetchAllowlist,
  fetchAuditLogs,
  fetchBenchmarks,
  fetchLatestSnapshot,
  fetchSnapshotDiff,
  fetchSnapshotsHistory,
  fetchUploadedSboms,
  runScan,
  setSessionApiKey,
  simulateControls,
  uploadSbom,
} from "./api";
import { EvidenceDrawer } from "./components/EvidenceDrawer";
import type { DrawerPayload } from "./components/EvidenceDrawer";
import { DashboardSkeleton, MotionSection, PillSelect } from "./components/UiPrimitives";
import { OverviewScreen } from "./components/screens/OverviewScreen";
import type { InventoryTab, NavSection } from "./components/screens/OverviewScreen";
import type { SimControlDef } from "./components/screens/AiSimulatorScreen";

const GraphScreen = lazy(() =>
  import("./components/screens/GraphScreen").then((m) => ({ default: m.GraphScreen }))
);
const InventoriesScreen = lazy(() =>
  import("./components/screens/InventoriesScreen").then((m) => ({ default: m.InventoriesScreen }))
);
const DriftScreen = lazy(() =>
  import("./components/screens/DriftScreen").then((m) => ({ default: m.DriftScreen }))
);
const AiSimulatorScreen = lazy(() =>
  import("./components/screens/AiSimulatorScreen").then((m) => ({ default: m.AiSimulatorScreen }))
);
const GovernanceScreen = lazy(() =>
  import("./components/screens/GovernanceScreen").then((m) => ({ default: m.GovernanceScreen }))
);
import type {
  AllowlistEntry,
  AssetRecord,
  AttackPath,
  CveFinding,
  DependencyRecord,
  DriftEvent,
  ScanSnapshot,
  SimulationResult,
  SnapshotHistoryItem,
  UploadedSbomItem,
} from "./types";

const SIMULATION_CONTROLS: SimControlDef[] = [
  {
    id: "deploy_waf_nonprod",
    title: "Enforce Edge WAF & IP Allowlist on Exposed Non-Prod",
    detail: "Closes public internet access to UAT / QA / Dev / Sandbox banking surfaces",
  },
  {
    id: "patch_kev_p0",
    title: "Patch CISA KEV & Critical P0 Stack (Nginx HTTP/2 + Log4j + Apache)",
    detail: "Neutralises Confirmed Applicable P0/P1 exploitation paths",
  },
  {
    id: "remediate_dangling_cname",
    title: "Deprovision / Claim-Verify Potential Dangling CNAME (offers)",
    detail: "Closes NXDOMAIN edge.promo-saas.io subdomain takeover vector",
  },
  {
    id: "lock_undoc_apis",
    title: "Register & Gate Undocumented REST / GraphQL Endpoints",
    detail: "Moves shadow /api/v1/kyc-export & schema-exposed GraphQL behind OAuth2/API Gateway",
  },
];

const SECTION_META: Record<NavSection, { eyebrow: string; title: string }> = {
  overview: { eyebrow: "Executive Posture", title: "Command Overview" },
  graph: { eyebrow: "Exposure Topology", title: "Attack Graph & 3D Cyber Twin" },
  inventories: { eyebrow: "Unified Registers", title: "6+1 Security Inventories" },
  drift: { eyebrow: "Change Telemetry", title: "Snapshot & Drift Monitor" },
  ai_sim: { eyebrow: "Triage & Remediation", title: "AI Ablation & What-If Simulator" },
  governance: { eyebrow: "Control Plane", title: "Scope Gate, Benchmarks & Audit" },
};

export function App() {
  const [target, setTarget] = useState("finbank-demo.local");
  const [snapshot, setSnapshot] = useState<ScanSnapshot | null>(null);
  const [history, setHistory] = useState<SnapshotHistoryItem[]>([]);
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [benchmarks, setBenchmarks] = useState<any>(null);

  const [section, setSection] = useState<NavSection>("overview");
  const [invTab, setInvTab] = useState<InventoryTab>("assets");
  const [searchQuery, setSearchQuery] = useState("");
  const [envFilter, setEnvFilter] = useState("ALL");
  const [cveFilter, setCveFilter] = useState("ALL");
  const [highlightedPath, setHighlightedPath] = useState<AttackPath | null>(null);
  const [graphMode, setGraphMode] = useState<"3d" | "2d">("3d");
  const [driftMode, setDriftMode] = useState<"latest" | "cumulative">("latest");
  const [cumulativeDrifts, setCumulativeDrifts] = useState<DriftEvent[] | null>(null);

  const [selectedControls, setSelectedControls] = useState<string[]>(["deploy_waf_nonprod", "patch_kev_p0"]);
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  const [sbomHost, setSbomHost] = useState<string>("");

  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [drawer, setDrawer] = useState<DrawerPayload | null>(null);

  const [newDomain, setNewDomain] = useState("");
  const [newOwner, setNewOwner] = useState("");
  const [sessionKeyInput, setSessionKeyInput] = useState("");
  const [uploadedSboms, setUploadedSboms] = useState<UploadedSbomItem[]>([]);
  const [selectedBaselineId, setSelectedBaselineId] = useState<string>("");
  const [showAllSimAssets, setShowAllSimAssets] = useState(false);
  const [showAllAudit, setShowAllAudit] = useState(false);

  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [overflowOpen, setOverflowOpen] = useState(false);

  const exportMenuRef = useRef<HTMLDivElement | null>(null);
  const overflowMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!exportOpen && !overflowOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
      if (overflowMenuRef.current && !overflowMenuRef.current.contains(e.target as Node)) {
        setOverflowOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setExportOpen(false);
        setOverflowOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [exportOpen, overflowOpen]);

  async function refreshTelemetry(dom: string) {
    const [al, logs, bench, hist, sbomRes] = await Promise.all([
      fetchAllowlist(),
      fetchAuditLogs(),
      fetchBenchmarks().catch(() => null),
      fetchSnapshotsHistory(dom).catch(() => ({ snapshots: [] })),
      fetchUploadedSboms(dom).catch(() => ({ sboms: [] })),
    ]);
    setAllowlist(al.allowlist);
    setAuditLogs(logs.logs);
    setBenchmarks(bench);
    setUploadedSboms(sbomRes.sboms || []);
    const histList = hist.snapshots || [];
    setHistory(histList);
    setSelectedBaselineId(histList.length > 0 ? histList[histList.length - 1].snapshot_id : "");
    setDriftMode("latest");
    setCumulativeDrifts(null);
    return histList;
  }

  async function loadTarget(dom: string) {
    setLoading(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      await refreshTelemetry(dom);
      let snap: ScanSnapshot | null = null;
      try {
        snap = await fetchLatestSnapshot(dom);
      } catch (snapErr: any) {
        if (!String(snapErr?.message || "").includes("No snapshots found")) {
          throw snapErr;
        }
      }
      if (snap) {
        setSnapshot(snap);
        setSbomHost((prev) =>
          prev && snap.assets.some((a) => a.hostname === prev) ? prev : (snap.assets[0]?.hostname || "")
        );
        const sim = await simulateControls(dom, selectedControls).catch(() => null);
        setSimResult(sim);
      } else {
        setSnapshot(null);
        setSimResult(null);
        setSbomHost("");
      }
    } catch (e: any) {
      setErrorMsg(e.message || "Failed to connect to KavachSurface backend.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) {
        void loadTarget("finbank-demo.local");
      }
    });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleRunScan(injectDrift = false) {
    setLoading(true);
    setErrorMsg(null);
    setHighlightedPath(null);
    setStatusMsg(injectDrift ? "Simulating Friday -> Monday Weekend Drift..." : `Running passive EASM scan on ${target}...`);
    try {
      const snap = await runScan(target, injectDrift, true);
      setSnapshot(snap);
      setSbomHost((prev) =>
        prev && snap.assets.some((a) => a.hostname === prev) ? prev : (snap.assets[0]?.hostname || "")
      );
      await refreshTelemetry(target);
      const sim = await simulateControls(target, selectedControls).catch(() => null);
      setSimResult(sim);
      setStatusMsg(
        injectDrift
          ? `Weekend Drift Detected: ${snap.drift_events.length} change events recorded (${snap.snapshot_id}).`
          : `Passive scan complete (${snap.snapshot_id}): ${snap.summary.total_assets} assets across ${Object.keys(snap.summary.env_breakdown || {}).length} environment(s).`
      );
    } catch (e: any) {
      setErrorMsg(e.message);
      setStatusMsg(null);
      const logs = await fetchAuditLogs().catch(() => ({ logs: [] }));
      setAuditLogs(logs.logs);
    } finally {
      setLoading(false);
    }
  }

  async function handleTestScopeBlock() {
    setLoading(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      await runScan("unauthorised-external-bank.com", false, false);
    } catch (e: any) {
      setErrorMsg(`SCOPE GATE ENFORCED (HTTP 403 Blocked): ${e.message}`);
      const logs = await fetchAuditLogs().catch(() => ({ logs: [] }));
      setAuditLogs(logs.logs);
    } finally {
      setLoading(false);
    }
  }

  async function handleSbomUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setLoading(true);
    setErrorMsg(null);
    setOverflowOpen(false);
    try {
      const res = await uploadSbom(target, file, sbomHost || undefined);
      setSnapshot(res.snapshot);
      await refreshTelemetry(target);
      const sim = await simulateControls(target, selectedControls).catch(() => null);
      setSimResult(sim);
      setStatusMsg(
        `SBOM Ingested (${res.target_host || "default host"}): ${res.packages_parsed} packages from ${res.filename} (${res.format}) + OSV.dev check completed.`
      );
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setLoading(false);
      e.target.value = "";
    }
  }

  async function handleDeleteSbom(sbomId: number, filename: string) {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await deleteUploadedSbom(sbomId);
      setSnapshot(res.snapshot);
      await refreshTelemetry(target);
      const sim = await simulateControls(target, selectedControls).catch(() => null);
      setSimResult(sim);
      setStatusMsg(`Removed SBOM ${filename} and recomputed attack surface.`);
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to remove uploaded SBOM.");
    } finally {
      setLoading(false);
    }
  }

  async function handleExportBrief(format: "json" | "html" = "json") {
    if (!snapshot) return;
    setErrorMsg(null);
    setExportOpen(false);
    setOverflowOpen(false);
    try {
      await exportBrief(snapshot.snapshot_id, format);
      setStatusMsg(
        format === "html"
          ? `Opened Printable CISO / RBI Brief (${snapshot.snapshot_id}). Use Ctrl+P -> Save as PDF.`
          : `Exported JSON Evidence Bundle (${snapshot.snapshot_id}).`
      );
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to export Executive Brief.");
    }
  }

  async function handleToggleControl(ctrlId: string) {
    const next = selectedControls.includes(ctrlId)
      ? selectedControls.filter((c) => c !== ctrlId)
      : [...selectedControls, ctrlId];
    setSelectedControls(next);
    if (snapshot) {
      try {
        const sim = await simulateControls(target, next);
        setSimResult(sim);
      } catch (err: any) {
        setErrorMsg(err.message || "Failed to recalculate What-If simulation.");
      }
    }
  }

  async function handleAddAllowlist(e: React.FormEvent) {
    e.preventDefault();
    if (!newDomain.trim()) return;
    setErrorMsg(null);
    try {
      const res = await addAllowlist(newDomain.trim(), newOwner.trim() || "Authorised Test Target", "passive");
      const dom = res.entry.domain;
      setTarget(dom);
      setNewDomain("");
      setNewOwner("");
      await loadTarget(dom);
      setStatusMsg(`Authorised ${dom} in Scope Gate Allowlist.`);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  }

  async function handleDeleteAllowlist(domain: string) {
    setErrorMsg(null);
    try {
      await deleteAllowlist(domain);
      const [al, logs] = await Promise.all([fetchAllowlist(), fetchAuditLogs()]);
      setAllowlist(al.allowlist);
      setAuditLogs(logs.logs);
      if (target === domain) {
        setTarget("finbank-demo.local");
        await loadTarget("finbank-demo.local");
      }
      setStatusMsg(`Removed ${domain} from Scope Allowlist.`);
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to remove allowlist domain.");
    }
  }

  function openAssetDrawer(a: AssetRecord) {
    if (!snapshot) return;
    setDrawer({
      title: a.hostname,
      subtitle: `${a.environment} · ${a.asset_role} · ${a.asn_org || "External Infra"}`,
      confidence: a.attribution_score,
      badge: a.is_shadow ? "Shadow Asset" : "Known CMDB Asset",
      details: [
        { label: "Deterministic Risk Score", value: a.risk_breakdown?.formula_text || `${a.risk_score}/100` },
        {
          label: "IPs / ASN / DNS / WAF",
          value: `${a.ip_addresses.join(", ") || "CNAME Only"} | ${a.asn || "N/A"}${a.network_prefix ? ` (${a.network_prefix})` : ""} | DNS: ${a.dns_provider || "N/A"} | WAF: ${a.cdn_waf || "None"}`,
        },
        ...(a.cloud_provider ? [{ label: "Hosting Infrastructure", value: `${a.cloud_provider} — ${a.cloud_evidence_status || "Probable hosting ASN"}` }] : []),
        { label: "TLS Posture", value: `${a.tls_version || "N/A"} · ${a.tls_issuer || "N/A"} · Expires: ${a.tls_not_after || "N/A"} (${a.tls_days_remaining ?? "?"}d)` },
        {
          label: "Email & Security Headers",
          value: `Email: ${a.email_security || "Not Scanned"} | Headers Grade: ${a.security_headers_grade || "N/A"}${
            a.missing_security_headers && a.missing_security_headers.length > 0
              ? ` (Missing: ${a.missing_security_headers.join(", ")})`
              : ""
          }`,
        },
        { label: "Historical Archive", value: `${a.historical_urls_count} archived URL(s) · First seen: ${a.first_seen || "Current Scan"}` },
        { label: "AI Env Classification", value: a.ai_env_rationale || a.env_signals.join(" · ") },
        { label: "Attribution Signals", value: JSON.stringify(a.attribution_signals) },
      ],
      evidenceList: a.evidence_ids.map((id) => snapshot.evidence_store[id]).filter(Boolean),
    });
  }

  function openCveDrawer(c: CveFinding) {
    if (!snapshot) return;
    setDrawer({
      title: `${c.cve_id} on ${c.host}`,
      subtitle: `CPE: ${c.cpe}`,
      confidence: c.confidence,
      badge: c.applicability_state,
      details: [
        { label: "Severity & Exploitability", value: `CVSS ${c.cvss} | EPSS ${(c.epss * 100).toFixed(2)}% | CISA KEV: ${c.in_cisa_kev ? "YES" : "No"}` },
        { label: "5-State Rationale", value: c.rationale },
        { label: "Reasoning Mode", value: c.ai_assisted ? "Hybrid AI + Evidence Guardrail" : "Deterministic Rule" },
      ],
      evidenceList: c.evidence_ids.map((id) => snapshot.evidence_store[id]).filter(Boolean),
    });
  }

  function openDepDrawer(d: DependencyRecord) {
    if (!snapshot) return;
    setDrawer({
      title: d.name,
      subtitle: `${d.dep_kind} · Discovered via ${d.source_type}`,
      confidence: d.confidence,
      badge: d.cname_status || d.risk_level,
      details: [
        { label: "Affected Hosts", value: d.target_hosts.join(", ") },
        {
          label: "OSS CVEs / SRI Check",
          value: d.osv_cves.length ? `OSV CVEs: ${d.osv_cves.join(", ")}` : d.sri_present === false ? "Missing Subresource Integrity (SRI)" : "None flagged",
        },
      ],
      evidenceList: d.evidence_id && snapshot.evidence_store[d.evidence_id] ? [snapshot.evidence_store[d.evidence_id]] : [],
      extraSection:
        d.cname_validation_chain.length > 0 ? (
          <div>
            <div style={{ fontSize: 10.5, fontWeight: 700, color: "#F5A524", textTransform: "uppercase", marginBottom: 6 }}>
              5-Step Dangling CNAME Validation Chain
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {d.cname_validation_chain.map((st, idx) => (
                <div key={idx} className="surface-inset" style={{ fontSize: 12 }}>
                  <strong style={{ color: "#38BDF8" }}>{st.step}</strong> <span className="badge b-gray">{st.status}</span>
                  <div style={{ color: "#9AAFC1", marginTop: 3 }}>{st.detail}</div>
                </div>
              ))}
            </div>
          </div>
        ) : undefined,
    });
  }

  async function loadDiffAgainst(baseId: string) {
    if (!snapshot) return;
    if (baseId && baseId !== snapshot.snapshot_id) {
      try {
        const res = await fetchSnapshotDiff(snapshot.snapshot_id, baseId);
        setCumulativeDrifts(res.events);
      } catch (err: any) {
        setErrorMsg(err.message || "Failed to load selected baseline diff.");
      }
    } else {
      setCumulativeDrifts([]);
    }
  }

  const navigateTo = (next: NavSection) => {
    setSection(next);
    setMobileNavOpen(false);
  };

  const jumpToSpotlight = (tab: InventoryTab, nextEnv = "ALL") => {
    setInvTab(tab);
    setEnvFilter(nextEnv);
    setSearchQuery("");
    setCveFilter("ALL");
    navigateTo("inventories");
  };

  const s = snapshot?.summary || {};
  const shadowCount = snapshot ? snapshot.assets.filter((a) => a.is_shadow).length : 0;
  const nonProdExposedCount = snapshot ? snapshot.assets.filter((a) => a.is_exposed_non_prod).length : 0;
  const isShadowSpotlight = section === "inventories" && invTab === "shadow" && envFilter === "ALL";
  const isNonProdSpotlight = section === "inventories" && invTab === "shadow" && envFilter === "NON_PROD";
  const pageMeta = SECTION_META[section];
  const invCount = (s.total_apis ?? 0) + (s.total_cves ?? 0);
  const pathCount = snapshot?.attack_paths.length ?? 0;
  const driftCount = snapshot?.drift_events.length ?? 0;

  return (
    <div className={`soc-layout ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}>
      {/* Mobile Sidebar Backdrop */}
      <div
        className={`rail-backdrop ${mobileNavOpen ? "mobile-open" : ""}`}
        onClick={() => setMobileNavOpen(false)}
        aria-hidden="true"
      />

      {/* COLLAPSIBLE BANKING CYBERSECURITY SIDEBAR */}
      <aside className={`soc-rail ${mobileNavOpen ? "mobile-open" : ""}`} aria-label="Primary Navigation">
        <div>
          <div className="rail-brand">
            <button
              type="button"
              className="rail-brand-left"
              title="KavachSurface Home — Return to Command Overview"
              aria-label="KavachSurface Home — Return to Command Overview"
              onClick={() => {
                navigateTo("overview");
                window.scrollTo({ top: 0, behavior: "smooth" });
              }}
            >
              <div className="rail-logo">
                <Shield size={18} color="#12B8A6" />
              </div>
              {!sidebarCollapsed && (
                <div style={{ minWidth: 0 }}>
                  <div className="rail-brand-title">KavachSurface</div>
                  <div className="rail-brand-sub">Banking EASM Intelligence</div>
                </div>
              )}
            </button>
            <button
              type="button"
              className="btn btn-sm mobile-nav-btn"
              onClick={() => setMobileNavOpen(false)}
              aria-label="Close navigation menu"
            >
              <X size={14} />
            </button>
          </div>

          {!sidebarCollapsed && <div className="rail-section-label">Workspace</div>}
          <nav className="rail-nav">
            <button
              type="button"
              className={`rail-item ${section === "overview" ? "active" : ""}`}
              aria-current={section === "overview" ? "page" : undefined}
              title="Command Overview — Executive risk posture & 3D telemetry"
              onClick={() => navigateTo("overview")}
            >
              <span className="rail-item-left">
                <LayoutDashboard size={16} style={{ flexShrink: 0 }} />
                {!sidebarCollapsed && <span className="rail-item-label">Command Overview</span>}
              </span>
              {!sidebarCollapsed && (
                <span className={`rail-pill tabular ${(s.total_assets ?? 0) === 0 ? "rail-pill-zero" : ""}`}>
                  {s.total_assets ?? 0}
                </span>
              )}
            </button>

            <button
              type="button"
              className={`rail-item ${section === "graph" ? "active" : ""}`}
              aria-current={section === "graph" ? "page" : undefined}
              title="Attack Graph & 3D Twin — Trace kill chains and supply-chain paths"
              onClick={() => navigateTo("graph")}
            >
              <span className="rail-item-left">
                <Network size={16} style={{ flexShrink: 0 }} />
                {!sidebarCollapsed && <span className="rail-item-label">Attack Paths &amp; 3D</span>}
              </span>
              {!sidebarCollapsed && (
                <span className={`rail-pill tabular ${pathCount === 0 ? "rail-pill-zero" : ""}`}>
                  {pathCount}
                </span>
              )}
            </button>

            <button
              type="button"
              className={`rail-item ${section === "inventories" && !isShadowSpotlight && !isNonProdSpotlight ? "active" : ""}`}
              aria-current={section === "inventories" && !isShadowSpotlight && !isNonProdSpotlight ? "page" : undefined}
              title="Asset Inventories — Hosts, TLS, APIs, CPEs, CVEs & SBOMs"
              onClick={() => {
                if (invTab === "shadow") {
                  setInvTab("assets");
                  setEnvFilter("ALL");
                }
                navigateTo("inventories");
              }}
            >
              <span className="rail-item-left">
                <Layers size={16} style={{ flexShrink: 0 }} />
                {!sidebarCollapsed && <span className="rail-item-label">Asset Inventories</span>}
              </span>
              {!sidebarCollapsed && (
                <span className={`rail-pill tabular ${invCount === 0 ? "rail-pill-zero" : ""}`}>
                  {invCount}
                </span>
              )}
            </button>

            <button
              type="button"
              className={`rail-item ${section === "drift" ? "active" : ""}`}
              aria-current={section === "drift" ? "page" : undefined}
              title="Drift Monitor — Compare snapshots & detect unauthorized changes"
              onClick={() => navigateTo("drift")}
            >
              <span className="rail-item-left">
                <Activity size={16} style={{ flexShrink: 0 }} />
                {!sidebarCollapsed && <span className="rail-item-label">Drift Monitor</span>}
              </span>
              {!sidebarCollapsed && (
                <span className={`rail-pill tabular ${driftCount === 0 ? "rail-pill-zero" : ""}`}>
                  {driftCount}
                </span>
              )}
            </button>

            <button
              type="button"
              className={`rail-item ${section === "ai_sim" ? "active" : ""}`}
              aria-current={section === "ai_sim" ? "page" : undefined}
              title="AI Triage & What-If — Alert noise ablation & remediation simulator"
              onClick={() => navigateTo("ai_sim")}
            >
              <span className="rail-item-left">
                <Cpu size={16} style={{ flexShrink: 0 }} />
                {!sidebarCollapsed && <span className="rail-item-label">AI Triage &amp; What-If</span>}
              </span>
              {!sidebarCollapsed && (
                <span className="rail-pill tabular">
                  {snapshot?.ai_ablation ? `${snapshot.ai_ablation.ai_hybrid_fp_cut_pct}%` : "AI"}
                </span>
              )}
            </button>

            {sidebarCollapsed ? <div className="rail-divider" /> : <div className="rail-section-label">Exposure Spotlight</div>}

            <button
              type="button"
              className={`rail-item ${isShadowSpotlight ? "active" : ""}`}
              title="Shadow IT Discovery — Unlisted external domains & microsites"
              onClick={() => jumpToSpotlight("shadow", "ALL")}
            >
              <span className="rail-item-left">
                <EyeOff size={16} style={{ flexShrink: 0 }} />
                {!sidebarCollapsed && <span className="rail-item-label">Shadow IT</span>}
              </span>
              {!sidebarCollapsed && (
                <span className={`rail-pill tabular ${shadowCount > 0 ? "rail-pill-warn" : "rail-pill-zero"}`}>
                  {shadowCount}
                </span>
              )}
            </button>

            <button
              type="button"
              className={`rail-item ${isNonProdSpotlight ? "active" : ""}`}
              title="Non-Prod Exposure — Public UAT, QA & Dev assets without WAF"
              onClick={() => jumpToSpotlight("shadow", "NON_PROD")}
            >
              <span className="rail-item-left">
                <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                {!sidebarCollapsed && <span className="rail-item-label">Non-Prod Exposure</span>}
              </span>
              {!sidebarCollapsed && (
                <span className={`rail-pill tabular ${nonProdExposedCount > 0 ? "rail-pill-crit" : "rail-pill-zero"}`}>
                  {nonProdExposedCount}
                </span>
              )}
            </button>

            {sidebarCollapsed ? <div className="rail-divider" /> : <div className="rail-section-label">Governance</div>}

            <button
              type="button"
              className={`rail-item ${section === "governance" ? "active" : ""}`}
              aria-current={section === "governance" ? "page" : undefined}
              title="Scope & Audit Briefs — Allowlist control, logs, benchmarks & exports"
              onClick={() => navigateTo("governance")}
            >
              <span className="rail-item-left">
                <Lock size={16} style={{ flexShrink: 0 }} />
                {!sidebarCollapsed && <span className="rail-item-label">Scope &amp; Audit Briefs</span>}
              </span>
              {!sidebarCollapsed && (
                <span className={`rail-pill tabular ${allowlist.length === 0 ? "rail-pill-zero" : ""}`}>
                  {allowlist.length}
                </span>
              )}
            </button>
          </nav>
        </div>

        <div className="rail-footer">
          {!sidebarCollapsed ? (
            <div className="scope-seal">
              <div style={{ display: "flex", alignItems: "center", gap: 7, color: "#22C58B", fontWeight: 700, fontSize: 11, letterSpacing: "0.04em", marginBottom: 4 }}>
                <span className="beacon-dot" />
                PASSIVE SCOPE GATE ARMED
              </div>
              <div style={{ color: "#9AAFC1", lineHeight: 1.4, fontSize: 11.5 }}>
                Allowlist-only · Passive recon · Unknowns preserved
              </div>
            </div>
          ) : (
            <div
              title="Passive Scope Gate Armed"
              style={{
                display: "flex",
                justifyContent: "center",
                padding: "8px 0",
                borderRadius: 8,
                background: "rgba(34, 197, 139, 0.08)",
                border: "1px solid rgba(34, 197, 139, 0.25)",
              }}
            >
              <span className="beacon-dot" />
            </div>
          )}

          <button
            type="button"
            className="rail-collapse-btn desktop-collapse-btn"
            onClick={() => setSidebarCollapsed((c) => !c)}
            aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {sidebarCollapsed ? <PanelLeftOpen size={15} /> : (
              <>
                <PanelLeftClose size={14} />
                <span>Collapse Sidebar</span>
              </>
            )}
          </button>
        </div>
      </aside>

      {/* ENTERPRISE DEEP NAVY WORKSPACE */}
      <div className="soc-main">
        <header className="telemetry-ribbon">
          <div className="topbar-left">
            <button
              type="button"
              className="btn mobile-nav-btn"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu size={15} />
            </button>

            <div className="topbar-title-block">
              <span className="topbar-eyebrow">{pageMeta.eyebrow}</span>
              <span className="topbar-page-title">{pageMeta.title}</span>
            </div>

            <div className="topbar-context-pills">
              <PillSelect
                prefix="Target"
                ariaLabel="Select authorised target domain"
                mono
                value={target}
                options={allowlist.map((a) => ({ value: a.domain, label: a.domain }))}
                onChange={(val) => {
                  setTarget(val);
                  setHighlightedPath(null);
                  void loadTarget(val);
                }}
              />

              {snapshot && (
                <>
                  <span className="badge b-cyan mono" title="Active scan snapshot identifier">
                    {snapshot.snapshot_id}
                  </span>
                  <span className="badge b-gray">
                    {snapshot.ai_ablation?.llm_provider === "deterministic-rules"
                      ? "Math+Rules"
                      : (snapshot.ai_ablation?.llm_provider || "Hybrid AI")}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="topbar-right">
            <button type="button" className="btn btn-primary" disabled={loading} onClick={() => handleRunScan(false)}>
              <Play size={13} /> {loading ? "Scanning..." : "Run Passive Scan"}
            </button>

            {target === "finbank-demo.local" && (
              <button type="button" className="btn btn-amber" disabled={loading} onClick={() => handleRunScan(true)}>
                <Zap size={13} /> Inject Drift
              </button>
            )}

            <div className="topbar-desktop-tools topbar-desktop-only">
              <div className="topbar-sep" />

              {snapshot && snapshot.assets.length > 0 && (
                <PillSelect
                  prefix="SBOM"
                  ariaLabel="Bind uploaded SBOM to target host"
                  title={`Bind uploaded SBOM to target host (${sbomHost})`}
                  mono
                  alignRight
                  value={sbomHost}
                  options={snapshot.assets.map((a) => ({ value: a.hostname, label: a.hostname }))}
                  onChange={setSbomHost}
                />
              )}

              <label className="btn" tabIndex={0} title="Upload CycloneDX, SPDX, requirements.txt or package-lock.json">
                <Upload size={13} /> Upload SBOM
                <input type="file" accept=".json,.txt,.xml" style={{ display: "none" }} onChange={handleSbomUpload} />
              </label>

              {snapshot && (
                <div ref={exportMenuRef} style={{ position: "relative" }}>
                  <button
                    type="button"
                    className="btn"
                    disabled={loading}
                    aria-haspopup="menu"
                    aria-expanded={exportOpen}
                    onClick={() => setExportOpen((v) => !v)}
                  >
                    <Download size={13} />
                    <span>Export</span>
                    <ChevronDown size={12} color="#9AAFC1" />
                  </button>

                  <AnimatePresence>
                    {exportOpen && (
                      <motion.div
                        role="menu"
                        className="pill-dropdown-menu"
                        style={{ left: "auto", right: 0, minWidth: 210 }}
                        initial={{ opacity: 0, y: -4, scale: 0.98 }}
                        animate={{ opacity: 1, y: 0, scale: 1 }}
                        exit={{ opacity: 0, y: -4, scale: 0.98 }}
                        transition={{ duration: 0.14 }}
                      >
                        <button
                          type="button"
                          role="menuitem"
                          className="pill-dropdown-option"
                          onClick={() => handleExportBrief("html")}
                        >
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                            <FileText size={13} color="#12B8A6" />
                            <span>Printable CISO Brief (PDF)</span>
                          </span>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          className="pill-dropdown-option"
                          onClick={() => handleExportBrief("json")}
                        >
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                            <Download size={13} color="#38BDF8" />
                            <span>Evidence Bundle (JSON)</span>
                          </span>
                        </button>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              )}
            </div>

            {/* Compact Overflow Menu for <=1360px / Tablet / Mobile */}
            <div ref={overflowMenuRef} className="topbar-overflow-wrap">
              <button
                type="button"
                className="btn"
                aria-label="SBOM and Export tools"
                aria-haspopup="menu"
                aria-expanded={overflowOpen}
                onClick={() => setOverflowOpen((v) => !v)}
                style={{ padding: "0 10px" }}
                title="SBOM upload & Brief exports"
              >
                <MoreHorizontal size={15} />
              </button>

              <AnimatePresence>
                {overflowOpen && (
                  <motion.div
                    role="menu"
                    className="topbar-overflow-menu"
                    initial={{ opacity: 0, y: -4, scale: 0.98 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: -4, scale: 0.98 }}
                    transition={{ duration: 0.14 }}
                  >
                    <div className="overflow-menu-label">SBOM Ingestion Target</div>
                    {snapshot && snapshot.assets.length > 0 && (
                      <PillSelect
                        prefix="Host"
                        ariaLabel="Select SBOM target host"
                        mono
                        compact
                        alignRight
                        fullWidth
                        value={sbomHost}
                        options={snapshot.assets.map((a) => ({ value: a.hostname, label: a.hostname }))}
                        onChange={setSbomHost}
                      />
                    )}
                    <label className="btn overflow-action-btn" tabIndex={0}>
                      <Upload size={13} /> Upload SBOM (.json / .xml / .txt)
                      <input type="file" accept=".json,.txt,.xml" style={{ display: "none" }} onChange={handleSbomUpload} />
                    </label>

                    {snapshot && (
                      <>
                        <div className="overflow-menu-label" style={{ marginTop: 4 }}>Executive Briefs &amp; Exports</div>
                        <button
                          type="button"
                          className="btn overflow-action-btn"
                          disabled={loading}
                          onClick={() => handleExportBrief("html")}
                        >
                          <FileText size={13} color="#12B8A6" /> Printable CISO Brief (PDF)
                        </button>
                        <button
                          type="button"
                          className="btn overflow-action-btn"
                          disabled={loading}
                          onClick={() => handleExportBrief("json")}
                        >
                          <Download size={13} color="#38BDF8" /> Download JSON Bundle
                        </button>
                      </>
                    )}
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </div>
        </header>

        <main className="workspace-body">
          {errorMsg && (
            <div className="banner-error" role="alert" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <ShieldAlert size={16} color="#F05252" />
                <span>{errorMsg}</span>
              </div>
              {/api key|authentication required|invalid api key/i.test(errorMsg) && (
                <form
                  onSubmit={(ev) => {
                    ev.preventDefault();
                    setSessionApiKey(sessionKeyInput);
                    setSessionKeyInput("");
                    void loadTarget(target);
                  }}
                  style={{ display: "flex", alignItems: "center", gap: 6 }}
                >
                  <input
                    type="password"
                    className="input-field mono"
                    aria-label="Session API Key"
                    placeholder="Enter session X-API-Key"
                    value={sessionKeyInput}
                    onChange={(ev) => setSessionKeyInput(ev.target.value)}
                    style={{ width: 190 }}
                  />
                  <button type="submit" className="btn btn-primary btn-sm">Unlock</button>
                </form>
              )}
            </div>
          )}

          {statusMsg && !errorMsg && (
            <div className="banner-info" role="status">
              <CheckCircle2 size={15} color="#22C58B" />
              <span>{statusMsg}</span>
            </div>
          )}

          {loading && !snapshot && section !== "governance" ? (
            <DashboardSkeleton />
          ) : !snapshot && section !== "governance" ? (
            <div className="surface" style={{ textAlign: "center", padding: "40px 24px" }}>
              <div className="surface-title" style={{ fontSize: 15, marginBottom: 6 }}>
                No snapshot recorded yet for <span className="mono">{target}</span>
              </div>
              <div className="surface-sub" style={{ marginBottom: 16 }}>
                Target is authorised in the Scope Gate allowlist. Run a passive scan to populate inventories, graphs, and drift baselines.
              </div>
              <button type="button" className="btn btn-primary" disabled={loading} onClick={() => handleRunScan(false)}>
                <Play size={13} /> Run Initial Passive Scan
              </button>
            </div>
          ) : null}

          {section === "overview" && snapshot && (
            <MotionSection sectionKey="overview">
              <OverviewScreen
                snapshot={snapshot}
                highlightedPath={highlightedPath}
                onSelectSection={navigateTo}
                onJumpInventory={(tab, resetCve) => {
                  setInvTab(tab);
                  if (resetCve) setCveFilter("ALL");
                  navigateTo("inventories");
                }}
                onOpenAssetDrawer={openAssetDrawer}
                onSelectGraphNode={setDrawer}
                onTracePath={(p) => {
                  setHighlightedPath(p);
                  navigateTo("graph");
                }}
              />
            </MotionSection>
          )}

          {section !== "overview" && (
            <Suspense fallback={<DashboardSkeleton />}>
              {section === "graph" && snapshot && (
                <MotionSection sectionKey="graph">
                  <GraphScreen
                    snapshot={snapshot}
                    graphMode={graphMode}
                    highlightedPath={highlightedPath}
                    onChangeMode={setGraphMode}
                    onClearHighlight={() => setHighlightedPath(null)}
                    onTogglePath={(p) => setHighlightedPath((prev) => (prev?.path_id === p.path_id ? null : p))}
                    onSelectGraphNode={setDrawer}
                  />
                </MotionSection>
              )}

              {section === "inventories" && snapshot && (
                <MotionSection sectionKey="inventories">
                  <InventoriesScreen
                    snapshot={snapshot}
                    invTab={invTab}
                    searchQuery={searchQuery}
                    envFilter={envFilter}
                    cveFilter={cveFilter}
                    uploadedSboms={uploadedSboms}
                    onChangeTab={setInvTab}
                    onChangeSearch={setSearchQuery}
                    onChangeEnv={setEnvFilter}
                    onChangeCveFilter={setCveFilter}
                    onResetFilters={() => {
                      setSearchQuery("");
                      setEnvFilter("ALL");
                      setCveFilter("ALL");
                    }}
                    onOpenAssetDrawer={openAssetDrawer}
                    onOpenCveDrawer={openCveDrawer}
                    onOpenDepDrawer={openDepDrawer}
                    onOpenSimpleDrawer={setDrawer}
                    onDeleteSbom={handleDeleteSbom}
                  />
                </MotionSection>
              )}

              {section === "drift" && snapshot && (
                <MotionSection sectionKey="drift">
                  <DriftScreen
                    snapshot={snapshot}
                    history={history}
                    driftMode={driftMode}
                    selectedBaselineId={selectedBaselineId}
                    cumulativeDrifts={cumulativeDrifts}
                    onSelectLatestMode={() => setDriftMode("latest")}
                    onSelectBaseline={(baseId) => {
                      setSelectedBaselineId(baseId);
                      setDriftMode("cumulative");
                      void loadDiffAgainst(baseId);
                    }}
                    onCompareSelected={() => {
                      setDriftMode("cumulative");
                      const baseId = selectedBaselineId || history[history.length - 1]?.snapshot_id || "";
                      void loadDiffAgainst(baseId);
                    }}
                    onOpenAssetDrawer={openAssetDrawer}
                    onOpenDriftDrawer={setDrawer}
                  />
                </MotionSection>
              )}

              {section === "ai_sim" && snapshot && (
                <MotionSection sectionKey="ai_sim">
                  <AiSimulatorScreen
                    snapshot={snapshot}
                    controls={SIMULATION_CONTROLS}
                    selectedControls={selectedControls}
                    simResult={simResult}
                    showAllSimAssets={showAllSimAssets}
                    onToggleControl={handleToggleControl}
                    onToggleShowAll={() => setShowAllSimAssets((v) => !v)}
                  />
                </MotionSection>
              )}

              {section === "governance" && (
                <MotionSection sectionKey="governance">
                  <GovernanceScreen
                    allowlist={allowlist}
                    auditLogs={auditLogs}
                    benchmarks={benchmarks}
                    loading={loading}
                    hasSnapshot={Boolean(snapshot)}
                    snapshotId={snapshot?.snapshot_id}
                    newDomain={newDomain}
                    newOwner={newOwner}
                    showAllAudit={showAllAudit}
                    onChangeDomain={setNewDomain}
                    onChangeOwner={setNewOwner}
                    onAddAllowlist={handleAddAllowlist}
                    onDeleteAllowlist={handleDeleteAllowlist}
                    onTestScopeBlock={handleTestScopeBlock}
                    onToggleShowAllAudit={() => setShowAllAudit((v) => !v)}
                    onExportBrief={handleExportBrief}
                  />
                </MotionSection>
              )}
            </Suspense>
          )}
        </main>
      </div>

      <EvidenceDrawer payload={drawer} onClose={() => setDrawer(null)} />
    </div>
  );
}

export default App;
