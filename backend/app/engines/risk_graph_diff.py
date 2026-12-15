"""Deterministic Risk Prioritisation, NetworkX Supply-Chain Graph, Drift & What-If Engine."""

from typing import Any, Dict, List, Optional, Tuple
import networkx as nx

from ..llm.adapter import LlmPathExplanationSchema, call_llm_validated
from ..models import (
    ApiEndpointRecord,
    ApplicabilityState,
    AssetRecord,
    AttackPath,
    CveFinding,
    DependencyRecord,
    DriftEvent,
    EnvironmentClass,
    RiskBreakdown,
    ScanSnapshot,
)


def compute_asset_risk(
    asset: AssetRecord,
    host_data: Dict[str, Any],
    cves: List[CveFinding],
    apis: List[ApiEndpointRecord],
    deps: List[DependencyRecord],
) -> Tuple[float, RiskBreakdown]:
    """Deterministic weighted composite risk formula (0-100):
    Risk = [0.25(Exposure) + 0.20(Criticality) + 0.20(Severity) + 0.25(Exploitability) + 0.10(SupplyChain)] * Confidence
    """
    exposure = 30.0 if asset.cdn_waf else 80.0
    if asset.environment != EnvironmentClass.PRODUCTION and not asset.cdn_waf:
        exposure = 95.0
    if any(not a.is_documented for a in apis):
        exposure = min(100.0, exposure + 10.0)

    criticality = float(host_data.get("criticality", 65.0))
    if asset.environment == EnvironmentClass.PRODUCTION and criticality < 80.0 and asset.asset_role != "Legacy Application":
        criticality = max(criticality, 85.0)

    active_cves = [c for c in cves if c.applicability_state != ApplicabilityState.NOT_APPLICABLE]
    if active_cves:
        max_cvss = max(c.cvss for c in active_cves)
        severity = round(max_cvss * 10.0, 1)
        max_epss = max(c.epss for c in active_cves)
        any_kev = any(c.in_cisa_kev for c in active_cves)
        exploitability = round(min(100.0, (max_epss * 80.0) + (20.0 if any_kev else 0.0)), 1)
    else:
        severity = 20.0 if any(d.cname_status == "Potential Dangling CNAME" for d in deps) else 10.0
        exploitability = 40.0 if any(d.cname_status == "Potential Dangling CNAME" for d in deps) else 10.0

    blast = 20.0
    if any(d.cname_status == "Potential Dangling CNAME" for d in deps):
        blast = 95.0
    elif any(d.osv_cves for d in deps):
        blast = 85.0
    elif any(d.sri_present is False for d in deps):
        blast = 55.0

    conf = max(0.5, min(0.99, asset.attribution_score or 0.90))
    raw_total = (
        0.25 * exposure
        + 0.20 * criticality
        + 0.20 * severity
        + 0.25 * exploitability
        + 0.10 * blast
    )
    total = round(min(100.0, raw_total * conf), 1)
    formula_text = (
        f"[0.25({exposure:.0f}) + 0.20({criticality:.0f}) + 0.20({severity:.0f}) "
        f"+ 0.25({exploitability:.0f}) + 0.10({blast:.0f})] × {conf:.2f} = {total:.1f}"
    )

    return total, RiskBreakdown(
        exposure=exposure,
        criticality=criticality,
        severity=severity,
        exploitability=exploitability,
        supply_chain_blast=blast,
        confidence=conf,
        total_score=total,
        formula_text=formula_text,
    )


def build_attack_surface_graph(
    target_domain: str,
    assets: List[AssetRecord],
    apis: List[ApiEndpointRecord],
    cves: List[CveFinding],
    deps: List[DependencyRecord],
    use_llm: bool = True,
    org_evidence_ids: Optional[List[str]] = None,
) -> Tuple[Dict[str, Any], List[AttackPath]]:
    """Build NetworkX DiGraph linking Organisation -> Hosts -> APIs / Dependencies / CVEs -> Paths."""
    g = nx.DiGraph()
    org_id = f"org:{target_domain}"
    g.add_node(
        org_id,
        label=target_domain,
        kind="Organisation",
        risk=0.0,
        badge="Scope Root",
        evidence_ids=org_evidence_ids or [],
    )

    for a in assets:
        aid = f"host:{a.hostname}"
        g.add_node(
            aid,
            label=a.hostname,
            kind="ShadowHost" if a.is_shadow else "Host",
            env=a.environment.value,
            role=a.asset_role,
            risk=a.risk_score,
            confidence=a.attribution_score,
            evidence_ids=a.evidence_ids,
        )
        g.add_edge(org_id, aid, relation="EXPOSES")

    for api in apis:
        if not api.is_documented:
            apid = f"api:{api.host}{api.path}"
            g.add_node(
                apid,
                label=f"{api.api_type.value} {api.path}",
                kind="UndocAPI",
                auth=api.auth_mechanism,
                evidence_ids=[api.evidence_id],
            )
            g.add_edge(f"host:{api.host}", apid, relation="SERVES_UNDOC_API")

    for d in deps:
        did = f"dep:{d.name}"
        g.add_node(
            did,
            label=d.name,
            kind="OSS" if d.dep_kind.value == "OSS Package" else "ThirdParty",
            dep_kind=d.dep_kind.value,
            risk_level=d.risk_level,
            cname_status=d.cname_status,
            evidence_ids=[d.evidence_id],
        )
        for h in d.target_hosts:
            if f"host:{h}" in g:
                g.add_edge(f"host:{h}", did, relation=f"DEPENDS_ON ({d.source_type})")

    for c in cves:
        if c.applicability_state in (
            ApplicabilityState.APPLICABLE,
            ApplicabilityState.LIKELY_APPLICABLE,
            ApplicabilityState.POTENTIALLY_APPLICABLE,
        ):
            cid = f"cve:{c.host}:{c.cve_id}"
            g.add_node(
                cid,
                label=c.cve_id,
                host=c.host,
                kind="CVE",
                state=c.applicability_state.value,
                cvss=c.cvss,
                epss=c.epss,
                kev=c.in_cisa_kev,
                evidence_ids=c.evidence_ids,
            )
            g.add_edge(f"host:{c.host}", cid, relation=c.applicability_state.value)

    attack_paths: List[AttackPath] = []

    for a in assets:
        host_undoc = [api for api in apis if api.host == a.hostname and not api.is_documented]
        host_crit_cves = [
            c for c in cves
            if c.host == a.hostname and c.applicability_state in (ApplicabilityState.APPLICABLE, ApplicabilityState.LIKELY_APPLICABLE)
        ]
        if (a.is_shadow or a.is_exposed_non_prod) and (host_undoc or host_crit_cves):
            nodes = [org_id, f"host:{a.hostname}"]
            edges = [{"from": org_id, "to": f"host:{a.hostname}", "label": "Shadow/Exposed"}]
            if host_undoc:
                apid = f"api:{a.hostname}{host_undoc[0].path}"
                nodes.append(apid)
                edges.append({"from": f"host:{a.hostname}", "to": apid, "label": "Undocumented Route"})
            if host_crit_cves:
                cid = f"cve:{a.hostname}:{host_crit_cves[0].cve_id}"
                nodes.append(cid)
                edges.append({"from": nodes[-2], "to": cid, "label": host_crit_cves[0].applicability_state.value})

            summary = f"Unlisted {a.environment.value} host '{a.hostname}' ({a.asset_role}) exposes undocumented API/stack vulnerability."
            explanation = summary
            if use_llm:
                llm_p, llm_ok = call_llm_validated(
                    "Explain this attack path concisely for a banking SOC analyst without exaggerating unverified impact. "
                    "Return JSON: {\"explanation\": str}.",
                    {"host": a.hostname, "env": a.environment.value, "undoc_apis": [u.path for u in host_undoc], "cves": [x.cve_id for x in host_crit_cves]},
                    schema_cls=LlmPathExplanationSchema,
                    use_llm=True,
                )
                if llm_ok and llm_p is not None:
                    explanation = llm_p.explanation

            attack_paths.append(
                AttackPath(
                    path_id=f"path-{len(attack_paths) + 1}",
                    title=f"Exposed {a.environment.value} Host → {a.hostname}",
                    severity="Critical" if host_crit_cves else "High",
                    nodes=nodes,
                    edges=edges,
                    blast_radius_summary=summary,
                    ai_explanation=explanation,
                    confidence=round(a.attribution_score or 0.90, 2),
                )
            )

    for d in deps:
        if d.cname_status == "Potential Dangling CNAME":
            h = d.target_hosts[0]
            attack_paths.append(
                AttackPath(
                    path_id=f"path-{len(attack_paths) + 1}",
                    title=f"Potential Dangling CNAME → {d.name}",
                    severity="High",
                    nodes=[org_id, f"host:{h}", f"dep:{d.name}"],
                    edges=[
                        {"from": org_id, "to": f"host:{h}", "label": "DNS"},
                        {"from": f"host:{h}", "to": f"dep:{d.name}", "label": "Potential Dangling CNAME"},
                    ],
                    blast_radius_summary="CNAME returns NXDOMAIN; requires provider claimability check before confirming takeover risk.",
                    ai_explanation=(
                        f"{h} points to {d.name} which returned NXDOMAIN. Per validation policy, "
                        "claimability evidence and authorised manual verification are required before confirming subdomain takeover."
                    ),
                    confidence=0.82,
                )
            )
        elif d.sri_present is False and len(d.target_hosts) >= 1:
            nodes = [org_id] + [f"host:{h}" for h in d.target_hosts] + [f"dep:{d.name}"]
            edges = [{"from": org_id, "to": f"host:{h}", "label": "Hosts"} for h in d.target_hosts]
            edges.extend({"from": f"host:{h}", "to": f"dep:{d.name}", "label": "Script Missing SRI"} for h in d.target_hosts)
            attack_paths.append(
                AttackPath(
                    path_id=f"path-{len(attack_paths) + 1}",
                    title=f"Shared Unpinned Third-Party Script → {d.name}",
                    severity="Medium",
                    nodes=nodes,
                    edges=edges,
                    blast_radius_summary=f"Loaded across {len(d.target_hosts)} host(s) without Subresource Integrity (SRI).",
                    ai_explanation=(
                        f"External script {d.name} executes in the DOM of {', '.join(d.target_hosts)} without an integrity hash; "
                        "if the external script vendor were compromised, client sessions across those hosts could be affected."
                    ),
                    confidence=0.90,
                )
            )
        elif d.osv_cves:
            h = d.target_hosts[0]
            attack_paths.append(
                AttackPath(
                    path_id=f"path-{len(attack_paths) + 1}",
                    title=f"Vulnerable OSS Package → {d.name}",
                    severity="Critical" if "CVE-2021-44228" in d.osv_cves else "High",
                    nodes=[org_id, f"host:{h}", f"dep:{d.name}"],
                    edges=[
                        {"from": org_id, "to": f"host:{h}", "label": "Runs"},
                        {"from": f"host:{h}", "to": f"dep:{d.name}", "label": f"SBOM ({', '.join(d.osv_cves)})"},
                    ],
                    blast_radius_summary=f"SBOM dependency {d.name} maps to {', '.join(d.osv_cves)}.",
                    ai_explanation=f"Ingested {d.source_type} SBOM links {h} to {d.name}, exposing {', '.join(d.osv_cves)} in the application dependency chain.",
                    confidence=0.95,
                )
            )

    graph_json = {
        "nodes": [{"id": nid, **attrs} for nid, attrs in g.nodes(data=True)],
        "edges": [{"source": u, "target": v, **attrs} for u, v, attrs in g.edges(data=True)],
    }
    return graph_json, attack_paths


def compute_snapshot_diff(current: ScanSnapshot, previous: Optional[ScanSnapshot]) -> List[DriftEvent]:
    """Compare Snapshot(t) vs Snapshot(t-1) deterministically across hosts, TLS, tech versions, APIs, deps & CVEs."""
    if not previous:
        return []

    events: List[DriftEvent] = []
    now = current.created_at

    prev_hosts = {a.hostname: a for a in previous.assets}
    curr_hosts = {a.hostname: a for a in current.assets}

    for host, asset in curr_hosts.items():
        if host not in prev_hosts:
            events.append(
                DriftEvent(
                    event_id=f"drift-{len(events) + 1}",
                    change_type="+ New Shadow Host" if asset.is_shadow else "+ New Host",
                    target=host,
                    previous_value="Absent",
                    current_value=f"{asset.environment.value} (Risk {asset.risk_score})",
                    severity="Critical" if asset.is_shadow and asset.is_exposed_non_prod else "High",
                    detected_at=now,
                    details=f"Newly observed {asset.environment.value} {asset.asset_role} with attribution score {asset.attribution_score}.",
                )
            )
        else:
            old_a = prev_hosts[host]
            if old_a.tls_not_after != asset.tls_not_after and asset.tls_not_after:
                events.append(
                    DriftEvent(
                        event_id=f"drift-{len(events) + 1}",
                        change_type="! TLS Cert Change",
                        target=host,
                        previous_value=old_a.tls_not_after,
                        current_value=asset.tls_not_after,
                        severity="Medium",
                        detected_at=now,
                        details=f"Certificate expiry shifted from {old_a.tls_not_after} to {asset.tls_not_after}.",
                    )
                )
            if old_a.cdn_waf and not asset.cdn_waf:
                events.append(
                    DriftEvent(
                        event_id=f"drift-{len(events) + 1}",
                        change_type="! WAF Edge Removed",
                        target=host,
                        previous_value=old_a.cdn_waf,
                        current_value="None",
                        severity="Critical",
                        detected_at=now,
                        details=f"Perimeter WAF/CDN protection ({old_a.cdn_waf}) was removed or bypassed on {host}.",
                    )
                )
            if old_a.tls_version == "TLSv1.3" and asset.tls_version in ("TLSv1.2", "TLSv1.1", "TLSv1.0"):
                events.append(
                    DriftEvent(
                        event_id=f"drift-{len(events) + 1}",
                        change_type="! TLS Downgrade",
                        target=host,
                        previous_value=old_a.tls_version,
                        current_value=asset.tls_version,
                        severity="High",
                        detected_at=now,
                        details=f"TLS posture downgraded from {old_a.tls_version} to {asset.tls_version} on {host}.",
                    )
                )

    for old_host in prev_hosts:
        if old_host not in curr_hosts:
            events.append(
                DriftEvent(
                    event_id=f"drift-{len(events) + 1}",
                    change_type="- Host Removed",
                    target=old_host,
                    previous_value=prev_hosts[old_host].environment.value,
                    current_value="Absent",
                    severity="Medium",
                    detected_at=now,
                    details=f"Previously observed host {old_host} is no longer resolving in latest snapshot.",
                )
            )

    # Track meaningful technology additions & version changes (Task 3 + Task 5)
    prev_techs = {(t.host, t.product): t.version for t in previous.technologies}
    for t in current.technologies:
        key = (t.host, t.product)
        if key not in prev_techs:
            events.append(
                DriftEvent(
                    event_id=f"drift-{len(events) + 1}",
                    change_type="+ New Tech Stack",
                    target=f"{t.host} ({t.product})",
                    previous_value="Absent",
                    current_value=t.version or t.category,
                    severity="Low",
                    detected_at=now,
                    details=f"Newly fingerprinted {t.category}: {t.product} {t.version or ''}".strip(),
                )
            )
        elif prev_techs[key] != t.version:
            events.append(
                DriftEvent(
                    event_id=f"drift-{len(events) + 1}",
                    change_type="! Tech Version Drift",
                    target=f"{t.host} ({t.product})",
                    previous_value=prev_techs[key] or "*",
                    current_value=t.version or "*",
                    severity="High",
                    detected_at=now,
                    details=f"Server/framework stack changed version from {prev_techs[key]} to {t.version}.",
                )
            )

    prev_apis = {(a.host, a.path) for a in previous.apis}
    for api in current.apis:
        if (api.host, api.path) not in prev_apis:
            events.append(
                DriftEvent(
                    event_id=f"drift-{len(events) + 1}",
                    change_type="+ Undoc API" if not api.is_documented else "+ New API",
                    target=f"{api.host}{api.path}",
                    previous_value="Absent",
                    current_value=f"{api.api_type.value} ({api.auth_mechanism})",
                    severity="High" if not api.is_documented else "Low",
                    detected_at=now,
                    details=f"Discovered via {api.discovery_source}.",
                )
            )

    prev_deps = {d.name for d in previous.dependencies}
    for dep in current.dependencies:
        if dep.name not in prev_deps:
            events.append(
                DriftEvent(
                    event_id=f"drift-{len(events) + 1}",
                    change_type="+ OSS Package" if dep.dep_kind.value == "OSS Package" else "+ Third-Party Dep",
                    target=dep.name,
                    previous_value="Absent",
                    current_value=f"{dep.source_type} ({dep.risk_level})",
                    severity="High" if dep.osv_cves else "Medium",
                    detected_at=now,
                    details=dep.raw_proof,
                )
            )

    prev_cves = {(c.host, c.cve_id): c for c in previous.cves}
    for cve in current.cves:
        if (cve.host, cve.cve_id) not in prev_cves:
            events.append(
                DriftEvent(
                    event_id=f"drift-{len(events) + 1}",
                    change_type="^ New CVE Finding",
                    target=f"{cve.host} ({cve.cve_id})",
                    previous_value="Absent",
                    current_value=cve.applicability_state.value,
                    severity="Critical" if cve.in_cisa_kev else "Medium",
                    detected_at=now,
                    details=cve.rationale,
                )
            )

    return events


def simulate_controls(snapshot: ScanSnapshot, controls: List[str]) -> Dict[str, Any]:
    """Deterministic What-If Security Control Impact Simulator."""
    ctrl_set = set(controls)
    before_max = max((a.risk_score for a in snapshot.assets), default=0.0)
    before_avg = round(sum(a.risk_score for a in snapshot.assets) / max(1, len(snapshot.assets)), 1)
    before_p0 = snapshot.summary.get("applicable_p0_cves", 0)
    before_paths = len(snapshot.attack_paths)

    simulated_assets = []
    eliminated_paths = 0
    mitigated_p0 = 0

    for a in snapshot.assets:
        bk = a.risk_breakdown
        exp = bk.exposure if bk else 50.0
        crit = bk.criticality if bk else 65.0
        sev = bk.severity if bk else 40.0
        expl = bk.exploitability if bk else 40.0
        blast = bk.supply_chain_blast if bk else 20.0
        conf = bk.confidence if bk else 0.90

        if "deploy_waf_nonprod" in ctrl_set and a.environment != EnvironmentClass.PRODUCTION and not a.cdn_waf:
            exp = max(25.0, exp - 60.0)
            expl = max(15.0, expl - 25.0)
        if "lock_undoc_apis" in ctrl_set:
            exp = max(20.0, exp - 10.0)
        if "patch_kev_p0" in ctrl_set and sev >= 75.0:
            sev = 20.0
            expl = 12.0
        if "remediate_dangling_cname" in ctrl_set and blast >= 90.0:
            blast = 15.0
            sev = min(sev, 15.0)
        if "pin_sri_scripts" in ctrl_set and blast == 55.0:
            blast = 20.0

        new_score = round(min(100.0, (0.25 * exp + 0.20 * crit + 0.20 * sev + 0.25 * expl + 0.10 * blast) * conf), 1)
        simulated_assets.append({
            "hostname": a.hostname,
            "environment": a.environment.value,
            "before_risk": a.risk_score,
            "after_risk": new_score,
            "delta": round(new_score - a.risk_score, 1),
        })

    for p in snapshot.attack_paths:
        title_l = p.title.lower()
        if "patch_kev_p0" in ctrl_set and (p.severity == "Critical" or "oss package" in title_l):
            eliminated_paths += 1
        elif "remediate_dangling_cname" in ctrl_set and "dangling cname" in title_l:
            eliminated_paths += 1
        elif "pin_sri_scripts" in ctrl_set and "third-party script" in title_l:
            eliminated_paths += 1
        elif "deploy_waf_nonprod" in ctrl_set and ("uat" in title_l or "development" in title_l or "qa" in title_l):
            eliminated_paths += 1
        elif "lock_undoc_apis" in ctrl_set and any("undoc" in e.get("label", "").lower() for e in p.edges):
            eliminated_paths += 1

    if "patch_kev_p0" in ctrl_set:
        mitigated_p0 = before_p0
    elif "deploy_waf_nonprod" in ctrl_set:
        mitigated_p0 = before_p0  # WAF downgrades direct unmitigated P0 exposure to Likely/Mitigated

    after_max = max((x["after_risk"] for x in simulated_assets), default=0.0)
    after_avg = round(sum(x["after_risk"] for x in simulated_assets) / max(1, len(simulated_assets)), 1)
    reduction_pct = round(((before_avg - after_avg) / max(1.0, before_avg)) * 100.0, 1)

    return {
        "controls_applied": controls,
        "before_max_risk": before_max,
        "after_max_risk": after_max,
        "before_avg_risk": before_avg,
        "after_avg_risk": after_avg,
        "avg_risk_reduction_pct": reduction_pct,
        "p0_mitigated": mitigated_p0,
        "after_p0": max(0, before_p0 - mitigated_p0),
        "paths_eliminated": min(before_paths, eliminated_paths),
        "after_paths": max(0, before_paths - eliminated_paths),
        "assets": sorted(simulated_assets, key=lambda x: x["delta"]),
    }
