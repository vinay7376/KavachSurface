import React from "react";
import { AlertTriangle, EyeOff, Search, Trash2 } from "lucide-react";
import type {
  AssetRecord,
  CveFinding,
  DependencyRecord,
  ScanSnapshot,
  UploadedSbomItem,
} from "../../types";
import { EmptyState, InfoTooltip, PillSelect, cveBadgeClass, riskColor } from "../UiPrimitives";
import type { DrawerPayload } from "../EvidenceDrawer";
import type { InventoryTab } from "./OverviewScreen";

interface Props {
  snapshot: ScanSnapshot;
  invTab: InventoryTab;
  searchQuery: string;
  envFilter: string;
  cveFilter: string;
  uploadedSboms: UploadedSbomItem[];
  onChangeTab: (tab: InventoryTab) => void;
  onChangeSearch: (q: string) => void;
  onChangeEnv: (env: string) => void;
  onChangeCveFilter: (state: string) => void;
  onResetFilters: () => void;
  onOpenAssetDrawer: (a: AssetRecord) => void;
  onOpenCveDrawer: (c: CveFinding) => void;
  onOpenDepDrawer: (d: DependencyRecord) => void;
  onOpenSimpleDrawer: (drawer: DrawerPayload) => void;
  onDeleteSbom: (id: number, filename: string) => void;
}

function rowKeyActivate(e: React.KeyboardEvent, fn: () => void) {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    fn();
  }
}

export const InventoriesScreen: React.FC<Props> = ({
  snapshot,
  invTab,
  searchQuery,
  envFilter,
  cveFilter,
  uploadedSboms,
  onChangeTab,
  onChangeSearch,
  onChangeEnv,
  onChangeCveFilter,
  onResetFilters,
  onOpenAssetDrawer,
  onOpenCveDrawer,
  onOpenDepDrawer,
  onOpenSimpleDrawer,
  onDeleteSbom,
}) => {
  // Compute dominant environment from snapshot assets for auto-classification
  const envCounts: Record<string, number> = {};
  snapshot.assets.forEach((a: AssetRecord) => {
    envCounts[a.environment] = (envCounts[a.environment] || 0) + 1;
  });
  const dominantEnv = Object.entries(envCounts)
    .sort((a, b) => b[1] - a[1])[0]?.[0];
  const defaultEnvFilter = dominantEnv || "ALL";

  // Use the selected envFilter. If it's "ALL", show all environments.
  // Fall back to dominant environment only when no filter is specified (envFilter is undefined/null).
  // This ensures explicit user selections from PillSelect are always respected.
  const effectiveEnvFilter = envFilter === "ALL" ? "ALL" : (envFilter || defaultEnvFilter);
  const qLower = searchQuery.trim().toLowerCase();
  const hostMap = new Map(snapshot.assets.map((a) => [a.hostname, a]));

  const matchesHostEnv = (hostname?: string, assetObj?: AssetRecord) => {
    const a = assetObj || (hostname ? hostMap.get(hostname) : undefined);
    if (effectiveEnvFilter === "ALL") return true;
    if (effectiveEnvFilter === "NON_PROD") {
      return a ? a.is_exposed_non_prod : false;
    }
    return a?.environment === effectiveEnvFilter;
  };

  const filteredAssets = snapshot.assets.filter((a) => {
    const matchEnv = matchesHostEnv(a.hostname, a);
    const matchQ = !qLower || a.hostname.toLowerCase().includes(qLower) || a.asset_role.toLowerCase().includes(qLower);
    return matchEnv && matchQ;
  });

  const filteredApis = snapshot.apis.filter((a) => {
    const matchEnv = matchesHostEnv(a.host);
    const matchQ = !qLower || `${a.host}${a.path}`.toLowerCase().includes(qLower);
    return matchEnv && matchQ;
  });

  const filteredTech = snapshot.technologies.filter((t) => {
    const matchEnv = matchesHostEnv(t.host);
    const matchQ = !qLower || `${t.host} ${t.product} ${t.cpe}`.toLowerCase().includes(qLower);
    return matchEnv && matchQ;
  });

  const filteredCves = snapshot.cves.filter((c) => {
    const matchEnv = matchesHostEnv(c.host);
    const matchState = cveFilter === "ALL" || c.applicability_state === cveFilter;
    const matchQ = !qLower || `${c.cve_id} ${c.host}`.toLowerCase().includes(qLower);
    return matchEnv && matchState && matchQ;
  });

  const filteredDeps = snapshot.dependencies.filter(
    (d) => !qLower || `${d.name} ${d.dep_kind} ${d.target_hosts.join(" ")}`.toLowerCase().includes(qLower)
  );

  const shadowRows = filteredAssets.filter((a) => a.is_shadow || a.is_exposed_non_prod);
  const allShadowCount = snapshot.assets.filter((a) => a.is_shadow).length;
  const allNonProdCount = snapshot.assets.filter((a) => a.is_exposed_non_prod).length;

  const tabItems: Array<[InventoryTab, string]> = [
    ["assets", `1. Assets (${snapshot.assets.length})`],
    ["infra", `2. Infra, TLS & Ports (${snapshot.assets.length})`],
    ["apis", `3. APIs (${snapshot.apis.length})`],
    ["tech", `4. Tech & CPE (${snapshot.technologies.length})`],
    ["cves", `5. 5-State CVEs (${snapshot.cves.length})`],
    ["deps", `6. 3rd-Party & SBOM (${snapshot.dependencies.length})`],
    ["shadow", `7. Shadow & Non-Prod (${snapshot.assets.filter((a) => a.is_shadow || a.is_exposed_non_prod).length})`],
  ];

  const renderEmpty = (kind: string) => (
    <EmptyState
      icon={<Search size={18} />}
      title={`No matching ${kind}`}
      description="Try clearing your search text or changing the selected environment/state filter."
      action={
        <button type="button" className="btn btn-sm" onClick={onResetFilters}>
          Reset Filters
        </button>
      }
    />
  );

  return (
    <div className="surface">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
        <div className="subtabs" role="tablist" aria-label="Security Inventory Views">
          {tabItems.map(([k, lbl]) => (
            <button
              type="button"
              key={k}
              role="tab"
              aria-selected={invTab === k}
              className={`subtab ${invTab === k ? "active" : ""}`}
              onClick={() => onChangeTab(k)}
            >
              {lbl}
            </button>
          ))}
        </div>

        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <div style={{ position: "relative" }}>
            <Search size={14} color="#9AAFC1" style={{ position: "absolute", left: 13, top: 11, pointerEvents: "none" }} />
            <input
              type="text"
              className="input-field"
              aria-label="Filter inventory rows"
              placeholder="Filter host, CVE, API, dep..."
              value={searchQuery}
              onChange={(e) => onChangeSearch(e.target.value)}
              style={{ paddingLeft: 35, width: 235 }}
            />
          </div>
          {invTab !== "deps" && (
            <PillSelect
              prefix="Env"
              ariaLabel="Filter by environment"
              alignRight
              value={effectiveEnvFilter}
              options={[
                { value: "ALL", label: "All 6 Environments" },
                { value: "NON_PROD", label: `Exposed Non-Prod (${allNonProdCount})` },
                ...["Production", "UAT", "QA", "Development", "Testing", "Sandbox"].map((env) => ({ value: env, label: env })),
              ]}
              onChange={onChangeEnv}
            />
          )}
        </div>
      </div>

      {invTab === "assets" && (
        filteredAssets.length === 0 ? renderEmpty("assets") : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr><th>Hostname</th><th>Role</th><th>Env</th><th>Wayback History</th><th>Status</th><th>Attr Conf</th><th>Risk Score</th></tr>
              </thead>
              <tbody>
                {filteredAssets.map((a) => (
                  <tr
                    key={a.asset_id}
                    className="clickable"
                    tabIndex={0}
                    onClick={() => onOpenAssetDrawer(a)}
                    onKeyDown={(e) => rowKeyActivate(e, () => onOpenAssetDrawer(a))}
                  >
                    <td className="mono" style={{ fontWeight: 600, color: "#E8F0F6" }}>{a.hostname}</td>
                    <td><span className="badge b-gray">{a.asset_role}</span></td>
                    <td><span className={`badge ${a.environment === "Production" ? "b-cyan" : "b-red"}`}>{a.environment}</span></td>
                    <td className="mono tabular" style={{ color: "#9AAFC1" }}>{a.historical_urls_count} URLs</td>
                    <td>{a.is_shadow ? <span className="badge b-amber">Shadow</span> : <span className="badge b-teal">Known</span>}</td>
                    <td className="mono tabular">{a.attribution_score}</td>
                    <td className="mono tabular" style={{ fontWeight: 700 }}>
                      <span className="meter-track"><span className="meter-fill" style={{ width: `${a.risk_score}%`, background: riskColor(a.risk_score) }} /></span>
                      <span style={{ color: riskColor(a.risk_score) }}>{a.risk_score}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {invTab === "infra" && (
        filteredAssets.length === 0 ? renderEmpty("infrastructure records") : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr><th>Hostname</th><th>IPs / Ports</th><th>ASN / Cloud</th><th>CDN / WAF Edge</th><th>Email / Headers</th><th>TLS Ver &amp; Expiry</th></tr>
              </thead>
              <tbody>
                {filteredAssets.map((a) => (
                  <tr
                    key={a.asset_id}
                    className="clickable"
                    tabIndex={0}
                    onClick={() => onOpenAssetDrawer(a)}
                    onKeyDown={(e) => rowKeyActivate(e, () => onOpenAssetDrawer(a))}
                  >
                    <td className="mono" style={{ fontWeight: 600, color: "#E8F0F6" }}>{a.hostname}</td>
                    <td className="mono tabular" style={{ color: "#9AAFC1" }}>{a.ip_addresses.join(", ") || "CNAME"} · [{a.open_ports.join(", ") || "443"}]</td>
                    <td style={{ color: "#E8F0F6" }}>{a.asn || "N/A"} · {a.asn_org || "External"}</td>
                    <td>{a.cdn_waf ? <span className="badge b-teal">{a.cdn_waf}</span> : <span className="badge b-red">No WAF Edge</span>}</td>
                    <td className="mono" style={{ fontSize: 11.5 }}>
                      <span style={{ color: "#9AAFC1" }}>{a.email_security || "N/A"}</span>
                      {a.security_headers_grade && (
                        <span
                          className={`badge ${a.security_headers_grade.startsWith("A") ? "b-teal" : a.security_headers_grade.startsWith("B") ? "b-amber" : "b-red"}`}
                          style={{ marginLeft: 6 }}
                        >
                          Hdr {a.security_headers_grade}
                        </span>
                      )}
                    </td>
                    <td className="mono tabular" style={{ color: "#9AAFC1" }}>
                      {a.tls_version || "TLS"} · {a.tls_not_after || "N/A"}
                      {a.tls_days_remaining !== undefined && a.tls_days_remaining !== null && a.tls_days_remaining <= 14 && (
                        <span className="badge b-red" style={{ marginLeft: 6 }}>{a.tls_days_remaining}d left</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {invTab === "apis" && (
        filteredApis.length === 0 ? renderEmpty("API endpoints") : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr><th>Host</th><th>Endpoint Path</th><th>Type</th><th>Version</th><th>Auth Mechanism</th><th>Docs Status</th></tr>
              </thead>
              <tbody>
                {filteredApis.map((api) => {
                  const openApi = () =>
                    onOpenSimpleDrawer({
                      title: `${api.host}${api.path}`,
                      subtitle: `${api.api_type} · ${api.method}`,
                      confidence: api.confidence,
                      badge: api.is_documented ? "Documented" : "Undocumented",
                      details: [
                        { label: "Auth Mechanism", value: api.auth_mechanism },
                        { label: "Discovery Source", value: api.discovery_source },
                      ],
                      evidenceList: snapshot.evidence_store[api.evidence_id] ? [snapshot.evidence_store[api.evidence_id]] : [],
                    });
                  return (
                    <tr
                      key={api.api_id}
                      className="clickable"
                      tabIndex={0}
                      onClick={openApi}
                      onKeyDown={(e) => rowKeyActivate(e, openApi)}
                    >
                      <td className="mono" style={{ color: "#9AAFC1" }}>{api.host}</td>
                      <td className="mono" style={{ color: api.is_documented ? "#E8F0F6" : "#FCA5A5", fontWeight: 700 }}>{api.path}</td>
                      <td><span className="badge b-cyan">{api.api_type}</span></td>
                      <td className="mono">{api.version}</td>
                      <td style={{ color: "#9AAFC1" }}>{api.auth_mechanism}</td>
                      <td>{api.is_documented ? <span className="badge b-teal">Documented</span> : <span className="badge b-red">Undocumented</span>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )
      )}

      {invTab === "tech" && (
        filteredTech.length === 0 ? renderEmpty("technologies / CPEs") : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr><th>Host</th><th>Product</th><th>Version</th><th>Normalised CPE 2.3</th><th>Category</th><th>Conf</th></tr>
              </thead>
              <tbody>
                {filteredTech.map((t) => {
                  const openTech = () =>
                    onOpenSimpleDrawer({
                      title: `${t.product} ${t.version || ""}`,
                      subtitle: t.host,
                      confidence: t.confidence,
                      badge: t.category,
                      details: [{ label: "Normalised CPE", value: t.cpe }],
                      evidenceList: snapshot.evidence_store[t.evidence_id] ? [snapshot.evidence_store[t.evidence_id]] : [],
                    });
                  return (
                    <tr
                      key={t.tech_id}
                      className="clickable"
                      tabIndex={0}
                      onClick={openTech}
                      onKeyDown={(e) => rowKeyActivate(e, openTech)}
                    >
                      <td className="mono" style={{ color: "#9AAFC1" }}>{t.host}</td>
                      <td style={{ fontWeight: 700, color: "#E8F0F6" }}>{t.product}</td>
                      <td className="mono tabular" style={{ color: "#38BDF8" }}>{t.version || "*"}</td>
                      <td className="mono" style={{ fontSize: 11.5, color: "#9AAFC1" }}>{t.cpe}</td>
                      <td><span className="badge b-gray">{t.category}</span></td>
                      <td className="mono tabular">{t.confidence}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )
      )}

      {invTab === "cves" && (
        <>
          <div className="subtabs" role="tablist" aria-label="CVE Applicability Filter" style={{ marginBottom: 12 }}>
            {[
              "ALL",
              "Applicable",
              "Likely Applicable",
              "Potentially Applicable",
              "Unknown / Requires Validation",
              "Not Applicable — Evidence Supported",
            ].map((st) => (
              <button
                type="button"
                key={st}
                role="tab"
                aria-selected={cveFilter === st}
                className={`subtab ${cveFilter === st ? "active" : ""}`}
                onClick={() => onChangeCveFilter(st)}
              >
                {st}
              </button>
            ))}
          </div>
          {filteredCves.length === 0 ? renderEmpty("CVEs") : (
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>CVE ID</th>
                    <th>Host</th>
                    <th>CVSS</th>
                    <th>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                        EPSS <InfoTooltip text="FIRST.org Exploit Prediction Scoring System probability of wild exploitation in the next 30 days." />
                      </span>
                    </th>
                    <th>KEV</th>
                    <th>5-State Applicability</th>
                    <th>Conf</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredCves.map((c) => (
                    <tr
                      key={c.finding_id}
                      className="clickable"
                      tabIndex={0}
                      onClick={() => onOpenCveDrawer(c)}
                      onKeyDown={(e) => rowKeyActivate(e, () => onOpenCveDrawer(c))}
                    >
                      <td className="mono" style={{ fontWeight: 700, color: "#E8F0F6" }}>{c.cve_id}</td>
                      <td className="mono" style={{ color: "#9AAFC1" }}>{c.host}</td>
                      <td className="mono tabular">{c.cvss}</td>
                      <td className="mono tabular">{(c.epss * 100).toFixed(2)}%</td>
                      <td>{c.in_cisa_kev ? <span className="badge b-red">KEV</span> : <span className="badge b-gray">No</span>}</td>
                      <td><span className={`badge ${cveBadgeClass(c.applicability_state)}`}>{c.applicability_state}</span></td>
                      <td className="mono tabular">{c.confidence}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {invTab === "deps" && (
        <>
          {uploadedSboms.length > 0 && (
            <div className="surface-inset" style={{ marginBottom: 12 }}>
              <div style={{ fontSize: 10.5, fontWeight: 700, color: "#38BDF8", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 8 }}>
                Ingested SBOM Registry ({uploadedSboms.length})
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                {uploadedSboms.map((sb) => (
                  <div
                    key={sb.id}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 8,
                      background: "#172A3D",
                      border: "1px solid var(--border-default)",
                      borderRadius: 7,
                      padding: "4px 9px",
                      fontSize: 11.5,
                    }}
                  >
                    <span className="mono" style={{ fontWeight: 600, color: "#E8F0F6" }}>{sb.filename}</span>
                    <span className="badge b-cyan">{sb.format}</span>
                    <span className="mono" style={{ color: "#9AAFC1" }}>{sb.target_host} ({sb.packages_count} pkgs)</span>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      style={{ height: 22, padding: "0 6px" }}
                      onClick={() => onDeleteSbom(sb.id, sb.filename)}
                      aria-label={`Remove ${sb.filename}`}
                      title={`Remove ${sb.filename}`}
                    >
                      <Trash2 size={11} />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
          {filteredDeps.length === 0 ? renderEmpty("dependencies / SBOM packages") : (
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr><th>Dependency / SBOM Package</th><th>Category</th><th>Source</th><th>Hosts</th><th>Flags / OSV CVEs</th><th>Risk</th></tr>
                </thead>
                <tbody>
                  {filteredDeps.map((d) => (
                    <tr
                      key={d.dep_id}
                      className="clickable"
                      tabIndex={0}
                      onClick={() => onOpenDepDrawer(d)}
                      onKeyDown={(e) => rowKeyActivate(e, () => onOpenDepDrawer(d))}
                    >
                      <td className="mono" style={{ fontWeight: 600, color: "#E8F0F6" }}>{d.name}</td>
                      <td><span className="badge b-cyan">{d.dep_kind}</span></td>
                      <td className="mono" style={{ color: "#9AAFC1" }}>{d.source_type}</td>
                      <td className="mono" style={{ fontSize: 11.5, color: "#9AAFC1" }}>{d.target_hosts.join(", ")}</td>
                      <td>
                        {d.cname_status === "Potential Dangling CNAME" && <span className="badge b-amber">Potential Dangling CNAME</span>}
                        {d.sri_present === false && <span className="badge b-amber">Missing SRI</span>}
                        {d.osv_cves.length > 0 && <span className="badge b-red">{d.osv_cves.join(", ")}</span>}
                        {!d.cname_status && d.sri_present !== false && d.osv_cves.length === 0 && <span className="badge b-teal">Normal</span>}
                      </td>
                      <td><span className={`badge ${d.risk_level === "Critical" ? "b-red" : d.risk_level === "High" ? "b-amber" : "b-gray"}`}>{d.risk_level}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {invTab === "shadow" && (
        <>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10, marginBottom: 14 }}>
            <div className="surface-inset" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
                <EyeOff size={16} color="#F5A524" />
                <div>
                  <div style={{ fontSize: 11, color: "#9AAFC1", fontWeight: 700, textTransform: "uppercase" }}>Shadow IT Assets</div>
                  <div style={{ fontSize: 12, color: "#E8F0F6" }}>Unlisted in enterprise CMDB</div>
                </div>
              </div>
              <span className="mono tabular" style={{ fontSize: 18, fontWeight: 800, color: "#F5A524" }}>{allShadowCount}</span>
            </div>

            <div className="surface-inset" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
                <AlertTriangle size={16} color="#F05252" />
                <div>
                  <div style={{ fontSize: 11, color: "#9AAFC1", fontWeight: 700, textTransform: "uppercase" }}>Exposed Non-Prod</div>
                  <div style={{ fontSize: 12, color: "#E8F0F6" }}>UAT / QA / Dev without WAF edge</div>
                </div>
              </div>
              <span className="mono tabular" style={{ fontSize: 18, fontWeight: 800, color: "#FCA5A5" }}>{allNonProdCount}</span>
            </div>
          </div>

          {shadowRows.length === 0 ? renderEmpty("shadow / exposed non-production hosts") : (
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr><th>Shadow / Non-Prod Host</th><th>Role</th><th>Environment</th><th>Exposure Classification</th><th>Attr Conf</th><th>Risk</th></tr>
                </thead>
                <tbody>
                  {shadowRows.map((a) => (
                    <tr
                      key={a.asset_id}
                      className="clickable"
                      tabIndex={0}
                      onClick={() => onOpenAssetDrawer(a)}
                      onKeyDown={(e) => rowKeyActivate(e, () => onOpenAssetDrawer(a))}
                    >
                      <td className="mono" style={{ color: "#FCA5A5", fontWeight: 700 }}>{a.hostname}</td>
                      <td><span className="badge b-gray">{a.asset_role}</span></td>
                      <td><span className="badge b-amber">{a.environment}</span></td>
                      <td style={{ color: "#E8F0F6" }}>
                        {a.is_exposed_non_prod ? "Exposed Non-Prod (No WAF)" : "Unlisted Shadow Asset (Prod)"}
                      </td>
                      <td className="mono tabular">{a.attribution_score}</td>
                      <td className="mono tabular" style={{ fontWeight: 800, color: riskColor(a.risk_score) }}>{a.risk_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
};
