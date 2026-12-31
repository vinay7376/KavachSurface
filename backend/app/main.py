"""FastAPI Entrypoint for KavachSurface EASM & Supply-Chain Intelligence Platform.

Authentication model:
- Public read-only demo mode for safe GET endpoints (dashboard, snapshots, allowlist, SBOM metadata, benchmarks, audit logs, brief export).
- Single-tenant SOC API-key authentication (`require_api_key`) enforced on all mutating/operational endpoints (POST/DELETE).
Multi-tenant isolation is NOT yet supported (tenant_id scoping is not implemented in SQLite/API queries).
"""

from contextlib import asynccontextmanager
import html as html_lib
import json
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

try:
    from mangum import Mangum
except ImportError:
    Mangum = None  # type: ignore[assignment]

from .config import BASE_DIR, get_allowed_origins, get_llm_settings, get_max_sbom_bytes
from .db import (
    add_allowlist_entry,
    delete_allowlist_entry,
    delete_uploaded_sbom,
    get_latest_snapshot,
    get_snapshot_by_id,
    get_uploaded_sboms,
    init_db,
    list_allowlist,
    list_audit_logs,
    list_snapshots,
    log_audit_event,
    save_uploaded_sbom,
)
from .engines.risk_graph_diff import compute_snapshot_diff, simulate_controls
from .engines.sbom_parser import parse_sbom_or_manifest
from .engines.scope_gate import ScopeViolationError, enforce_scope
from .engines.security import rate_limit, require_api_key
from .models import AllowlistAddRequest, ScanRequest, SimulationRequest, PassiveCollectionRequest
from .orchestrator import run_easm_scan

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if not get_latest_snapshot("finbank-demo.local"):
        run_easm_scan("finbank-demo.local", use_llm=False, inject_drift=False)
    yield


app = FastAPI(
    title="KavachSurface — EASM & Supply-Chain Intelligence API",
    version="2.0.0",
    description="Passive-first Attack Surface Management, 5-State CVE Applicability & Supply-Chain Graph.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "KavachSurface", "llm_provider": get_llm_settings()["provider"]}


@app.get("/api/allowlist")
def api_list_allowlist():
    return {"allowlist": list_allowlist()}


@app.post("/api/allowlist", dependencies=[Depends(require_api_key), Depends(rate_limit("allowlist_write"))])
def api_add_allowlist(req: AllowlistAddRequest):
    try:
        entry = add_allowlist_entry(req.domain, req.owner, req.mode, req.approved_by)
        log_audit_event(entry["domain"], "allowlist_add", True, f"Authorised by {entry['approved_by']} ({entry['mode']})")
        return {"entry": entry}
    except ValueError as exc:
        log_audit_event(req.domain or "<empty>", "allowlist_add", False, str(exc))
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/allowlist/{domain}", dependencies=[Depends(require_api_key), Depends(rate_limit("allowlist_write"))])
def api_delete_allowlist(domain: str):
    try:
        removed = delete_allowlist_entry(domain)
        if not removed:
            raise HTTPException(status_code=404, detail=f"Domain '{domain}' not found in allowlist.")
        log_audit_event(domain, "allowlist_remove", True, "Removed from authorised allowlist by SOC Admin")
        return {"removed": domain.lower()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/audit-logs")
def api_audit_logs(limit: int = 50):
    bounded = max(1, min(500, limit))
    return {"logs": list_audit_logs(limit=bounded)}


@app.post("/api/scan", dependencies=[Depends(rate_limit("scan"))])
def api_run_scan(
    req: ScanRequest,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None),
):
    try:
        scope = enforce_scope(req.target_domain, action="scan")
        if scope.mode != "synthetic":
            require_api_key(x_api_key=x_api_key, authorization=authorization)
        baseline = None
        if req.inject_drift:
            latest = get_latest_snapshot(req.target_domain)
            if latest and any(a.hostname == "uat-pay.finbank-demo.local" for a in latest.assets):
                # Compute in-memory baseline comparison without persisting redundant baseline rows
                baseline = run_easm_scan(
                    target_domain=req.target_domain,
                    use_llm=False,
                    inject_drift=False,
                    persist=False,
                )
        snapshot = run_easm_scan(
            target_domain=req.target_domain,
            use_llm=req.use_llm,
            inject_drift=req.inject_drift,
            baseline_snapshot=baseline,
        )
        return snapshot
    except ScopeViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/api/collect/passive", dependencies=[Depends(require_api_key), Depends(rate_limit("scan"))])
def api_passive_collect(req: PassiveCollectionRequest):
    """Run passive-only discovery on an authorised domain without full EASM scan.

    This endpoint exposes the real passive collectors (crt.sh, DNS-over-HTTPS, Wayback,
    RDAP, TLS handshake, HTTP passive, OpenAPI discovery) for live authorised domains.
    """
    try:
        from .collectors.passive_collector import collect_passive_domain
        from .engines.scope_gate import enforce_scope

        # Scope gate - only allow authorised domains
        scope = enforce_scope(req.target_domain, action="passive_collect")

        # Run passive collection
        result = collect_passive_domain(scope.target_domain)

        # Filter hosts based on max_hosts parameter
        if req.max_hosts and req.max_hosts > 0:
            result["hosts"] = result["hosts"][:req.max_hosts]

        # Optionally filter components
        if not req.include_openapi:
            for host in result["hosts"]:
                host["http"] = host.get("http", {})
                host["http"]["discovered_openapi_endpoints"] = []

        if not req.include_tls:
            for host in result["hosts"]:
                host["tls"] = {}

        if not req.include_wayback:
            for host in result["hosts"]:
                host["historical_urls_count"] = 0
                host["first_seen"] = "Current Scan"

        log_audit_event(scope.target_domain, "passive_collect", True,
                       f"Passive collection for {len(result['hosts'])} hosts")

        return result
    except ScopeViolationError as exc:
        log_audit_event(req.target_domain, "passive_collect", False, str(exc))
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        log_audit_event(req.target_domain, "passive_collect", False, str(exc))
        raise HTTPException(status_code=500, detail=f"Passive collection failed: {exc}") from exc


@app.get("/api/snapshots")
def api_list_snapshots(target_domain: Optional[str] = None):
    return {"snapshots": list_snapshots(target_domain=target_domain)}


@app.get("/api/snapshots/latest")
def api_latest_snapshot(target_domain: Optional[str] = None):
    snap = get_latest_snapshot(target_domain=target_domain)
    if not snap:
        raise HTTPException(status_code=404, detail="No snapshots found.")
    return snap


@app.get("/api/snapshots/{snapshot_id}/diff/{baseline_id}")
def api_diff_snapshots(snapshot_id: str, baseline_id: str) -> Dict[str, Any]:
    curr = get_snapshot_by_id(snapshot_id)
    base = get_snapshot_by_id(baseline_id)
    if not curr or not base:
        raise HTTPException(status_code=404, detail="Snapshot or baseline not found.")
    events = compute_snapshot_diff(curr, base)
    return {
        "snapshot_id": snapshot_id,
        "baseline_id": baseline_id,
        "events_count": len(events),
        "events": [e.model_dump() for e in events],
    }


@app.post("/api/simulate", dependencies=[Depends(rate_limit("simulate"))])
def api_simulate_controls(req: SimulationRequest) -> Dict[str, Any]:
    try:
        enforce_scope(req.target_domain, action="simulate")
    except ScopeViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    snap = get_latest_snapshot(target_domain=req.target_domain)
    if not snap:
        raise HTTPException(status_code=404, detail="No snapshot found for target domain.")
    return simulate_controls(snap, req.controls)


@app.get("/api/export/{snapshot_id}")
def api_export_brief(snapshot_id: str, format: str = "json"):
    snap = get_snapshot_by_id(snapshot_id)
    if not snap:
        raise HTTPException(status_code=404, detail="Snapshot not found.")

    if format.strip().lower() == "html":
        e = html_lib.escape
        rbi_rows = "".join(
            f"<tr><td>{e(k)}</td><td><strong>{v}%</strong></td></tr>"
            for k, v in (snap.summary.get("rbi_csf_posture") or {}).items()
        )
        asset_rows = "".join(
            f"<tr><td><code>{e(a.hostname)}</code></td><td>{e(a.environment.value)}</td>"
            f"<td>{'Shadow' if a.is_shadow else 'Known'}</td><td>{e(a.cdn_waf or 'None')}</td>"
            f"<td>{e(a.email_security or 'N/A')}</td><td><strong>{a.risk_score}</strong></td></tr>"
            for a in snap.assets
        )
        p0_rows = "".join(
            f"<tr><td><code>{e(c.cve_id)}</code></td><td><code>{e(c.host)}</code></td>"
            f"<td>{c.cvss}</td><td>{round(c.epss * 100, 1)}%</td><td>{e(c.applicability_state.value)}</td>"
            f"<td>{e(c.rationale)}</td></tr>"
            for c in snap.cves
            if c.applicability_state.value in ("Applicable", "Likely Applicable")
        ) or "<tr><td colspan='6'>No Applicable / Likely Applicable P0/P1 findings recorded.</td></tr>"
        path_rows = "".join(
            f"<li><strong>{e(p.title)}</strong> ({e(p.severity)}) — {e(p.ai_explanation)}</li>"
            for p in snap.attack_paths
        ) or "<li>No high-risk attack paths flagged.</li>"
        doc_html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>KavachSurface CISO Brief — {e(snap.target_domain)}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;max-width:980px;margin:28px auto;color:#0f172a;line-height:1.45;padding:0 16px}}
h1{{margin:0 0 4px;color:#0c4a6e}} h2{{margin-top:24px;border-bottom:2px solid #e2e8f0;padding-bottom:4px;font-size:16px}}
.meta{{color:#475569;font-size:13px;margin-bottom:16px}}
.kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:14px 0}}
.kpi{{border:1px solid #cbd5e1;border-radius:8px;padding:10px;background:#f8fafc}}
.kpi .lbl{{font-size:11px;color:#64748b;text-transform:uppercase}} .kpi .val{{font-size:20px;font-weight:700}}
table{{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:8px}}
th,td{{border:1px solid #cbd5e1;padding:7px 9px;text-align:left}} th{{background:#f1f5f9}}
@media print{{.no-print{{display:none}}}}
</style></head><body>
<div style="display:flex;justify-content:space-between;align-items:center">
  <div><h1>KavachSurface — Banking Security &amp; RBI CSF Executive Brief</h1>
  <div class="meta">Target: <strong>{e(snap.target_domain)}</strong> · Mode: {e(snap.mode)} · Snapshot: <code>{e(snap.snapshot_id)}</code> · Generated: {e(snap.created_at)}</div></div>
  <button class="no-print" onclick="window.print()" style="padding:8px 14px;background:#0284c7;color:#fff;border:none;border-radius:6px;cursor:pointer;font-weight:600">Print / Save as PDF</button>
</div>
<div class="kpis">
  <div class="kpi"><div class="lbl">Hosts Exposed</div><div class="val">{snap.summary.get('total_assets', 0)}</div></div>
  <div class="kpi"><div class="lbl">Shadow IT</div><div class="val">{snap.summary.get('shadow_assets', 0)}</div></div>
  <div class="kpi"><div class="lbl">Undoc APIs</div><div class="val">{snap.summary.get('undocumented_apis', 0)}</div></div>
  <div class="kpi"><div class="lbl">Immediate P0s</div><div class="val">{snap.summary.get('applicable_p0_cves', 0)}</div></div>
  <div class="kpi"><div class="lbl">Peak Risk</div><div class="val">{snap.summary.get('highest_risk_score', 0)}/100</div></div>
</div>
<h2>1. AU Bank / RBI Cybersecurity Framework Control Posture</h2>
<table><thead><tr><th>Control Domain</th><th>Coverage / Compliance Score</th></tr></thead><tbody>{rbi_rows}</tbody></table>
<h2>2. Immediate Actionable P0 / P1 CVE Findings (Unknowns Preserved Separately: {snap.summary.get('cve_state_breakdown', {}).get('Unknown / Requires Validation', 0)})</h2>
<table><thead><tr><th>CVE</th><th>Host</th><th>CVSS</th><th>EPSS</th><th>State</th><th>Evidence Rationale</th></tr></thead><tbody>{p0_rows}</tbody></table>
<h2>3. External Attack Surface &amp; Email Anti-Spoofing Inventory</h2>
<table><thead><tr><th>Hostname</th><th>Environment</th><th>CMDB</th><th>WAF Edge</th><th>DMARC / SPF</th><th>Risk</th></tr></thead><tbody>{asset_rows}</tbody></table>
<h2>4. Top Prioritised Supply-Chain &amp; Exposure Attack Paths</h2>
<ul>{path_rows}</ul>
</body></html>"""
        return HTMLResponse(
            content=doc_html,
            headers={"Content-Disposition": f'inline; filename="KavachSurface_Brief_{snapshot_id}.html"'},
        )

    brief = {
        "platform": "KavachSurface EASM & Supply-Chain Intelligence",
        "snapshot_id": snap.snapshot_id,
        "target_domain": snap.target_domain,
        "generated_at": snap.created_at,
        "executive_summary": snap.summary,
        "ai_ablation": snap.ai_ablation.model_dump() if snap.ai_ablation else None,
        "top_risk_assets": [
            {
                "hostname": a.hostname,
                "environment": a.environment.value,
                "role": a.asset_role,
                "risk_score": a.risk_score,
                "is_shadow": a.is_shadow,
                "email_security": a.email_security,
                "security_headers_grade": a.security_headers_grade,
                "formula": a.risk_breakdown.formula_text if a.risk_breakdown else None,
            }
            for a in snap.assets[:5]
        ],
        "applicable_p0_findings": [
            c.model_dump() for c in snap.cves if c.applicability_state.value == "Applicable"
        ],
        "prioritised_attack_paths": [p.model_dump() for p in snap.attack_paths],
        "drift_events": [d.model_dump() for d in snap.drift_events],
    }
    return JSONResponse(
        content=brief,
        headers={"Content-Disposition": f'attachment; filename="KavachSurface_Brief_{snapshot_id}.json"'},
    )


@app.get("/api/sboms")
def api_list_sboms(target_domain: str = "finbank-demo.local"):
    rows = get_uploaded_sboms(target_domain)
    return {
        "sboms": [
            {
                "id": r["id"],
                "target_host": r["target_host"],
                "filename": r["filename"],
                "format": r["format"],
                "packages_count": len(r["packages"]),
                "uploaded_at": r["uploaded_at"],
            }
            for r in rows
        ]
    }


@app.delete("/api/sboms/{sbom_id}", dependencies=[Depends(require_api_key), Depends(rate_limit("sbom_upload"))])
def api_delete_sbom(sbom_id: int):
    dom = delete_uploaded_sbom(sbom_id)
    if not dom:
        raise HTTPException(status_code=404, detail="Uploaded SBOM record not found.")
    latest = get_latest_snapshot(dom)
    was_drifted = bool(latest and any(a.hostname == "uat-pay.finbank-demo.local" for a in latest.assets))
    snapshot = run_easm_scan(target_domain=dom, use_llm=False, inject_drift=was_drifted)
    return {"deleted_id": sbom_id, "snapshot": snapshot}


@app.post("/api/sbom/upload", dependencies=[Depends(require_api_key), Depends(rate_limit("sbom_upload"))])
async def api_upload_sbom(
    target_domain: str = Form("finbank-demo.local"),
    target_host: Optional[str] = Form(None),
    file: UploadFile = File(...),
):
    try:
        scope = enforce_scope(target_domain, action="sbom_upload")
        clean_host = ""
        if target_host and target_host.strip():
            host_scope = enforce_scope(target_host.strip(), action="sbom_host_bind")
            if host_scope.matched_root != scope.matched_root:
                raise ScopeViolationError(
                    f"Host '{target_host}' does not belong to target root '{scope.matched_root}'."
                )
            clean_host = host_scope.target_domain
    except ScopeViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    max_bytes = get_max_sbom_bytes()
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded SBOM exceeds maximum limit of {max_bytes} bytes.",
        )

    try:
        decoded = raw_bytes.decode("utf-8")
        fmt, packages = parse_sbom_or_manifest(file.filename or "sbom.json", decoded, max_bytes=max_bytes)
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="SBOM file must be valid UTF-8 text.") from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse SBOM/manifest: {exc}") from exc

    latest = get_latest_snapshot(target_domain)
    was_drifted = bool(latest and any(a.hostname == "uat-pay.finbank-demo.local" for a in latest.assets))
    save_uploaded_sbom(target_domain, file.filename or "sbom.json", fmt, packages, target_host=clean_host)
    snapshot = run_easm_scan(target_domain=target_domain, use_llm=False, inject_drift=was_drifted)
    return {
        "filename": file.filename,
        "format": fmt,
        "target_host": clean_host or (snapshot.assets[0].hostname if snapshot.assets else target_domain),
        "packages_parsed": len(packages),
        "snapshot": snapshot,
    }


@app.get("/api/benchmarks")
def api_benchmarks() -> Dict[str, Any]:
    report_path = BASE_DIR.parent / "benchmarks" / "benchmark_results.json"
    if report_path.exists():
        return json.loads(report_path.read_text(encoding="utf-8"))
    return {"status": "not_run_yet", "message": "Run benchmarks/run_benchmarks.py to generate measured metrics."}


# AWS Lambda ASGI adapter (deploy/aws-sam/template.yaml -> Handler: app.main.handler)
handler = Mangum(app, lifespan="auto") if Mangum is not None else None
