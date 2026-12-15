"""Main Scan Pipeline Orchestrator tying Scope Gate -> Collectors -> All 6 UC4 Engines -> Snapshot Store."""

import os
from typing import Any, Dict, List, Optional
import uuid

from .collectors.passive_collector import collect_passive_domain
from .db import get_previous_snapshot, get_uploaded_sboms, save_snapshot, utc_now_iso
from .models import AssetRecord, EvidenceRecord, ScanSnapshot
from .sandbox.finbank_sandbox import get_finbank_sandbox_data
from .engines.ai_engine import compute_ablation_metrics
from .engines.api_inventory import extract_api_inventory
from .engines.attribution import score_asset_attribution
from .engines.env_classifier import classify_environment
from .engines.risk_graph_diff import build_attack_surface_graph, compute_asset_risk, compute_snapshot_diff
from .engines.scope_gate import enforce_scope
from .engines.supply_chain import extract_supply_chain
from .engines.tech_cve import detect_technologies, triage_cves


def _analyze_email_and_headers(hdata: Dict[str, Any]) -> Dict[str, Any]:
    """Assess passive banking email anti-spoofing (DMARC/SPF) & HTTP security header posture."""
    txts = [str(t).lower() for t in hdata.get("txt_records", [])]
    has_spf = any("v=spf1" in t for t in txts)
    spf_strict = any("v=spf1" in t and "-all" in t for t in txts)
    dmarc_recs = [t for t in txts if "v=dmarc1" in t]

    if dmarc_recs:
        dmarc_str = dmarc_recs[0]
        if "p=reject" in dmarc_str or "p=quarantine" in dmarc_str:
            email_sec = "DMARC Enforced" + (" + Strict SPF" if spf_strict else "")
        else:
            email_sec = "Weak DMARC (p=none)"
    elif has_spf:
        email_sec = "SPF Only (No DMARC)"
    elif hdata.get("mx_records"):
        email_sec = "Unprotected MX (No SPF/DMARC)"
    else:
        email_sec = "No Email/DMARC Observed"

    headers = {k.lower(): str(v) for k, v in hdata.get("http", {}).get("headers", {}).items()}
    if not headers:
        return {"email_security": email_sec, "grade": None, "missing": []}

    required = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-frame-options": "X-Frame-Options",
        "x-content-type-options": "X-Content-Type-Options",
    }
    missing = [label for hdr, label in required.items() if hdr not in headers]
    present = len(required) - len(missing)
    grade = "A" if present == 4 else ("B" if present == 3 else ("C" if present >= 1 else "D"))
    return {"email_security": email_sec, "grade": grade, "missing": missing}


def run_easm_scan(
    target_domain: str,
    use_llm: bool = True,
    inject_drift: bool = False,
    persist: bool = True,
    baseline_snapshot: Optional[ScanSnapshot] = None,
) -> ScanSnapshot:
    # 1. Deterministic Authorisation & Scope Gate (raises ScopeViolationError if unapproved)
    scope = enforce_scope(target_domain, action="easm_scan")
    observed_at = utc_now_iso()

    # 2. Collect passive telemetry (synthetic banking sandbox OR live passive public domain)
    if scope.mode == "synthetic" or scope.matched_root == "finbank-demo.local":
        raw = get_finbank_sandbox_data(inject_drift=inject_drift)
    else:
        raw = collect_passive_domain(scope.target_domain)

    hosts_data: List[Dict[str, Any]] = raw.get("hosts", [])
    seed_inventory: List[str] = raw.get("seed_inventory", [scope.target_domain])

    sboms = list(raw.get("sboms", []))
    default_host = hosts_data[0]["hostname"] if hosts_data else scope.target_domain
    for uploaded in get_uploaded_sboms(scope.target_domain):
        chosen_host = uploaded.get("target_host") or default_host
        sboms.append(
            {
                "filename": uploaded["filename"],
                "format": uploaded["format"],
                "target_host": chosen_host,
                "packages": uploaded["packages"],
                "user_uploaded": True,
            }
        )

    evidence_store: Dict[str, EvidenceRecord] = {}
    rdap_info = raw.get("rdap") or {}
    org_ev_id = "ev-org-1"
    evidence_store[org_ev_id] = EvidenceRecord(
        evidence_id=org_ev_id,
        asset_host=scope.target_domain,
        collector_source="ScopeGate+RDAP",
        observed_at=observed_at,
        raw_proof=(
            f"AllowlistRoot={scope.matched_root} | Mode={scope.mode} | Owner={scope.owner} | "
            f"RDAP_Handle={rdap_info.get('handle') or 'Synthetic/Local'} | "
            f"RDAP_NS={rdap_info.get('nameservers') or 'Synthetic NS'} | SeedCount={len(seed_inventory)}"
        ),
        confidence=1.0,
    )

    # 3. API Inventory, Technologies, Supply Chain & SBOM
    apis, api_evs = extract_api_inventory(hosts_data, observed_at)
    evidence_store.update(api_evs)

    techs, tech_evs = detect_technologies(hosts_data, observed_at, sboms=sboms)
    evidence_store.update(tech_evs)

    deps, dep_evs = extract_supply_chain(hosts_data, sboms, observed_at)
    evidence_store.update(dep_evs)

    enable_nvd = (raw["mode"] == "passive") or (
        os.getenv("KAVACH_NVD_SYNTHETIC", "").strip().lower() in ("1", "true", "yes")
    )
    cves = triage_cves(hosts_data, techs, deps, use_llm=use_llm, enable_nvd=enable_nvd)
    ablation = compute_ablation_metrics(cves, len(techs), use_llm=use_llm)

    # 4. Attribution, Environment Classification & Deterministic Risk per Asset
    primary_asns = list({h.get("asn") for h in hosts_data if h["hostname"].lower() in seed_inventory and h.get("asn")})
    primary_favicons = list({h.get("favicon_hash") for h in hosts_data if h["hostname"].lower() in seed_inventory and h.get("favicon_hash")})

    assets: List[AssetRecord] = []
    for hdata in hosts_data:
        host = hdata["hostname"].lower()
        attr_score, attr_sigs, is_shadow = score_asset_attribution(
            hdata, scope.matched_root, seed_inventory, primary_asns, primary_favicons, use_llm=use_llm
        )
        env_cls, env_conf, env_sigs, exposed_non_prod, env_rationale = classify_environment(
            hdata, root_domain=scope.matched_root, use_llm=use_llm
        )

        ev_id = f"ev-host-{len(evidence_store) + 1}"
        tls = hdata.get("tls", {})
        sec_meta = _analyze_email_and_headers(hdata)
        evidence_store[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            asset_host=host,
            collector_source="PassiveHostCollector",
            observed_at=observed_at,
            raw_proof=(
                f"A={hdata.get('a_records')} ASN={hdata.get('asn')} Prefix={hdata.get('network_prefix')} "
                f"CNAME={hdata.get('cname_records')} DNS={hdata.get('dns_provider')} "
                f"Cloud={hdata.get('cloud_evidence_status') or 'N/A'} TLS={tls.get('tls_version')}/{tls.get('issuer_org')} "
                f"WAF={hdata.get('cdn_waf')} Email={sec_meta['email_security']} SecHdrs={sec_meta['grade'] or 'N/A'} "
                f"WaybackURLs={hdata.get('historical_urls_count', 0)}"
            ),
            confidence=attr_score or 0.85,
            claim=f"External host {host} ({hdata.get('asn_org') or 'External Infra'})",
            evidence_type="DNS+TLS+HTTP+ASN",
            source_url=hdata.get("http", {}).get("source_url"),
        )

        asset = AssetRecord(
            asset_id=f"asset-{len(assets) + 1}",
            hostname=host,
            root_domain=scope.matched_root,
            asset_role=hdata.get("asset_role", "Public Website"),
            ip_addresses=hdata.get("a_records", []),
            asn=hdata.get("asn"),
            asn_org=hdata.get("asn_org"),
            network_prefix=hdata.get("network_prefix"),
            asn_source=hdata.get("asn_source"),
            asn_lookup_at=hdata.get("asn_lookup_at"),
            cloud_provider=hdata.get("cloud_provider"),
            cloud_evidence_status=hdata.get("cloud_evidence_status"),
            dns_provider=hdata.get("dns_provider"),
            cdn_waf=hdata.get("cdn_waf"),
            email_security=sec_meta["email_security"],
            security_headers_grade=sec_meta["grade"],
            missing_security_headers=sec_meta["missing"],
            tls_version=tls.get("tls_version"),
            tls_issuer=tls.get("issuer_org"),
            tls_not_after=tls.get("not_after"),
            tls_days_remaining=tls.get("days_remaining"),
            tls_sans=tls.get("sans", []),
            open_ports=hdata.get("open_ports", []),
            historical_urls_count=int(hdata.get("historical_urls_count", 0)),
            first_seen=hdata.get("first_seen"),
            is_historical=bool(hdata.get("is_historical", False)),
            environment=env_cls,
            env_confidence=env_conf,
            env_signals=env_sigs,
            ai_env_rationale=env_rationale,
            attribution_score=attr_score,
            attribution_signals=attr_sigs,
            is_shadow=is_shadow,
            is_exposed_non_prod=exposed_non_prod,
            evidence_ids=[ev_id],
        )

        host_cves = [c for c in cves if c.host == host]
        host_apis = [a for a in apis if a.host == host]
        host_deps = [d for d in deps if host in d.target_hosts]
        risk_val, risk_bk = compute_asset_risk(asset, hdata, host_cves, host_apis, host_deps)
        asset.risk_score = risk_val
        asset.risk_breakdown = risk_bk
        assets.append(asset)

    assets.sort(key=lambda x: x.risk_score, reverse=True)

    # 5. Graph & Attack Paths
    graph_json, attack_paths = build_attack_surface_graph(
        scope.target_domain, assets, apis, cves, deps, use_llm=use_llm, org_evidence_ids=[org_ev_id]
    )

    # 6. Summary + Snapshot Diff
    snapshot_id = f"snap-{uuid.uuid4().hex[:10]}"
    state_counts: Dict[str, int] = {}
    for c in cves:
        state_counts[c.applicability_state.value] = state_counts.get(c.applicability_state.value, 0) + 1

    env_counts: Dict[str, int] = {}
    for a in assets:
        env_counts[a.environment.value] = env_counts.get(a.environment.value, 0) + 1

    total_a = max(1, len(assets))
    waf_cov = round((sum(1 for a in assets if a.cdn_waf) / total_a) * 100)
    cmdb_cov = round((sum(1 for a in assets if not a.is_shadow) / total_a) * 100)
    api_doc_cov = round((sum(1 for api in apis if api.is_documented) / max(1, len(apis))) * 100) if apis else 100
    supply_clean = (
        round((sum(1 for d in deps if not d.osv_cves and d.sri_present is not False and d.cname_status != "Potential Dangling CNAME") / len(deps)) * 100)
        if deps
        else 100
    )
    tls_email_cov = round(
        (sum(1 for a in assets if (a.tls_days_remaining is None or a.tls_days_remaining > 21) and (a.tls_version != "TLSv1.0")) / total_a) * 100
    )
    rbi_csf_posture = {
        "Perimeter WAF & DDoS Protection": waf_cov,
        "Shadow IT & Asset Inventory (CMDB)": cmdb_cov,
        "API Governance & Documentation": api_doc_cov,
        "Third-Party & SBOM Supply Chain": supply_clean,
        "TLS & Email Anti-Spoofing Hygiene": tls_email_cov,
    }

    summary = {
        "total_assets": len(assets),
        "shadow_assets": sum(1 for a in assets if a.is_shadow),
        "exposed_non_prod": sum(1 for a in assets if a.is_exposed_non_prod),
        "env_breakdown": env_counts,
        "total_apis": len(apis),
        "undocumented_apis": sum(1 for a in apis if not a.is_documented),
        "total_technologies": len(techs),
        "total_cves": len(cves),
        "applicable_p0_cves": state_counts.get("Applicable", 0),
        "cve_state_breakdown": state_counts,
        "third_party_deps": sum(1 for d in deps if d.dep_kind.value != "OSS Package"),
        "oss_packages": sum(1 for d in deps if d.dep_kind.value == "OSS Package"),
        "attack_paths": len(attack_paths),
        "highest_risk_asset": assets[0].hostname if assets else None,
        "highest_risk_score": assets[0].risk_score if assets else 0.0,
        "avg_risk_score": round(sum(a.risk_score for a in assets) / max(1, len(assets)), 1),
        "rbi_csf_posture": rbi_csf_posture,
    }

    snapshot = ScanSnapshot(
        snapshot_id=snapshot_id,
        target_domain=scope.target_domain,
        mode=raw["mode"],
        created_at=observed_at,
        summary=summary,
        assets=assets,
        apis=apis,
        technologies=techs,
        cves=cves,
        dependencies=deps,
        attack_paths=attack_paths,
        graph=graph_json,
        evidence_store=evidence_store,
        drift_events=[],
        ai_ablation=ablation,
    )

    prev = baseline_snapshot or get_previous_snapshot(scope.target_domain, snapshot_id)
    snapshot.drift_events = compute_snapshot_diff(snapshot, prev)
    snapshot.summary["drift_events_count"] = len(snapshot.drift_events)
    if persist:
        save_snapshot(snapshot)
    return snapshot
