"""Third-Party & OSS Supply-Chain Discovery + 5-Step CNAME Validation + OSV.dev Lookup Engine."""

import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import httpx

from ..models import CnameValidationStep, DependencyKind, DependencyRecord, EvidenceRecord

SPF_VENDORS = {
    "salesforce.com": ("Salesforce CRM", DependencyKind.CRM_HR),
    "outlook.com": ("Microsoft 365 / Exchange", DependencyKind.CRM_HR),
    "hubspot": ("HubSpot Marketing/CRM", DependencyKind.CRM_HR),
    "zendesk": ("Zendesk Support", DependencyKind.EXTERNAL_API),
    "sendgrid": ("SendGrid Email API", DependencyKind.EXTERNAL_API),
}

KNOWN_OSS_VULNS = {
    ("log4j-core", "2.14.1"): ["CVE-2021-44228"],
    ("axios", "1.5.0"): ["CVE-2023-45857"],
    ("lodash", "4.17.20"): ["CVE-2021-23337"],
    ("jackson-databind", "2.13.4"): ["CVE-2022-42003"],
}


def _query_osv_batch(packages: List[Dict[str, Any]]) -> Dict[Tuple[str, str], List[str]]:
    """Query OSV.dev batch API for uploaded/non-synthetic SBOM packages (offline-safe)."""
    out: Dict[Tuple[str, str], List[str]] = {}
    queries = []
    keys = []
    for pkg in packages:
        name = pkg.get("name", "")
        ver = str(pkg.get("version") or "")
        eco = pkg.get("ecosystem", "")
        if not name or not ver or ver in ("unknown", "unspecified"):
            continue
        if (name.lower(), ver) in KNOWN_OSS_VULNS:
            continue
        if eco in ("npm", "PyPI", "Maven"):
            queries.append({"package": {"name": name, "ecosystem": eco}, "version": ver})
            keys.append((name.lower(), ver))

    if not queries:
        return out

    try:
        resp = httpx.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries[:25]},
            timeout=4.5,
        )
        if resp.status_code == 200:
            results = resp.json().get("results", [])
            for idx, item in enumerate(results):
                vulns = item.get("vulns", [])
                if vulns and idx < len(keys):
                    out[keys[idx]] = [str(v.get("id")) for v in vulns[:5] if v.get("id")]
    except Exception:
        pass
    return out


def _classify_external_domain(dom: str) -> DependencyKind:
    d = dom.lower()
    if any(k in d for k in ("razorpay", "stripe", "payu", "cashfree")):
        return DependencyKind.PAYMENT
    if any(k in d for k in ("cloudflare", "akamai", "cloudfront", "fastly", "cdn")):
        return DependencyKind.CDN
    if any(k in d for k in ("analytics", "gtm", "segment", "mixpanel", "hotjar")):
        return DependencyKind.ANALYTICS
    if any(k in d for k in ("salesforce", "workday", "hubspot", "zoho")):
        return DependencyKind.CRM_HR
    if any(k in d for k in ("amazonaws", "azure", "googleapis")):
        return DependencyKind.CLOUD
    return DependencyKind.EXTERNAL_API


def _build_cname_validation_chain(host_data: Dict[str, Any], cname: str) -> Tuple[str, List[CnameValidationStep], str]:
    dns_resp = host_data.get("cname_dns_response", "RESOLVED")
    provider = host_data.get("cname_provider") or ("Cloudflare / CDN" if "cloudflare" in cname else "External SaaS Host")
    claim_ev = host_data.get("cname_claimable_evidence")

    steps = [
        CnameValidationStep(step="1. CNAME Discovery", status="Observed", detail=f"{host_data['hostname']} -> {cname}"),
        CnameValidationStep(step="2. DNS Response", status=dns_resp, detail=f"Upstream lookup returned {dns_resp}"),
        CnameValidationStep(step="3. Provider Identification", status="Identified", detail=provider),
    ]

    if dns_resp == "NXDOMAIN":
        steps.append(
            CnameValidationStep(
                step="4. Claimability Evidence",
                status="Insufficient",
                detail=claim_ev or "NXDOMAIN alone does not prove SaaS tenant claimability",
            )
        )
        steps.append(
            CnameValidationStep(
                step="5. Authorised Manual Validation",
                status="Required",
                detail="Verify provider deprovisioning / dangling state before confirming takeover",
            )
        )
        return "Potential Dangling CNAME", steps, "High"

    steps.append(CnameValidationStep(step="4. Claimability Evidence", status="Active", detail="Target resolves normally"))
    return "Active CNAME", steps, "Low"


def extract_supply_chain(
    hosts_data: List[Dict[str, Any]],
    sboms: List[Dict[str, Any]],
    observed_at: str,
) -> Tuple[List[DependencyRecord], Dict[str, EvidenceRecord]]:
    deps_map: Dict[str, DependencyRecord] = {}
    evidences: Dict[str, EvidenceRecord] = {}

    def _add_dep(
        key: str,
        name: str,
        kind: DependencyKind,
        version: str | None,
        source_type: str,
        host: str,
        proof: str,
        risk_level: str,
        conf: float,
        sri_present: bool | None = None,
        cname_status: str | None = None,
        cname_chain: List[CnameValidationStep] | None = None,
        osv_cves: List[str] | None = None,
    ) -> None:
        if key in deps_map:
            rec = deps_map[key]
            if host not in rec.target_hosts:
                rec.target_hosts.append(host)
            return

        ev_id = f"ev-dep-{len(evidences) + 1}"
        evidences[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            asset_host=host,
            collector_source=f"SupplyChain:{source_type}",
            observed_at=observed_at,
            raw_proof=proof,
            confidence=conf,
        )
        deps_map[key] = DependencyRecord(
            dep_id=f"dep-{len(deps_map) + 1}",
            name=name,
            dep_kind=kind,
            version=version,
            source_type=source_type,
            target_hosts=[host],
            sri_present=sri_present,
            cname_status=cname_status,
            cname_validation_chain=cname_chain or [],
            osv_cves=osv_cves or [],
            risk_level=risk_level,
            confidence=conf,
            raw_proof=proof,
            evidence_id=ev_id,
        )

    for host_data in hosts_data:
        host = host_data["hostname"].lower()
        http = host_data.get("http", {})

        for cname in host_data.get("cname_records", []):
            status, chain, risk = _build_cname_validation_chain(host_data, cname)
            _add_dep(
                key=f"cname:{cname}",
                name=cname,
                kind=_classify_external_domain(cname),
                version=None,
                source_type="CNAME",
                host=host,
                proof=f"{host} IN CNAME {cname} ({host_data.get('cname_dns_response', 'RESOLVED')})",
                risk_level=risk,
                conf=0.95,
                cname_status=status,
                cname_chain=chain,
            )

        for txt in host_data.get("txt_records", []):
            low_txt = txt.lower()
            for token, (vname, vkind) in SPF_VENDORS.items():
                if token in low_txt:
                    _add_dep(
                        key=f"spf:{vname}",
                        name=vname,
                        kind=vkind,
                        version=None,
                        source_type="SPF_TXT",
                        host=host,
                        proof=f"TXT record includes '{token}': {txt}",
                        risk_level="Low",
                        conf=0.92,
                    )

        csp = http.get("csp", "")
        for url_match in re.findall(r"https://([a-zA-Z0-9.\-]+)", csp):
            dom = url_match.lower()
            if dom != host and not dom.endswith(host.split(".", 1)[-1]):
                _add_dep(
                    key=f"ext:{dom}",
                    name=dom,
                    kind=_classify_external_domain(dom),
                    version=None,
                    source_type="CSP",
                    host=host,
                    proof=f"CSP directive allows https://{dom}",
                    risk_level="Low",
                    conf=0.90,
                )

        for scr in http.get("scripts", []):
            src = scr.get("src", "")
            parsed = urlparse(src)
            dom = (parsed.hostname or "").lower()
            if not dom or dom == host:
                continue
            has_sri = bool(scr.get("integrity"))
            _add_dep(
                key=f"ext:{dom}",
                name=dom,
                kind=_classify_external_domain(dom),
                version=None,
                source_type="DOM_SCRIPT",
                host=host,
                proof=f"<script src='{src}' integrity={scr.get('integrity')}>",
                risk_level="Medium" if not has_sri else "Low",
                conf=0.93,
                sri_present=has_sri,
            )

    # Open-Source (OSS) SBOM & Package Manifest Ingestion + Live OSV.dev Lookup
    uploaded_pkgs = [p for sb in sboms if sb.get("user_uploaded") for p in sb.get("packages", [])]
    live_osv = _query_osv_batch(uploaded_pkgs) if uploaded_pkgs else {}

    for sbom in sboms:
        fmt = sbom.get("format", "CycloneDX")
        target_host = sbom.get("target_host", "organisation")
        fname = sbom.get("filename", "sbom.json")
        for pkg in sbom.get("packages", []):
            name = pkg["name"]
            ver = str(pkg.get("version") or "unknown")
            eco = pkg.get("ecosystem", "OSS")
            cves = KNOWN_OSS_VULNS.get((name.lower(), ver), []) or live_osv.get((name.lower(), ver), [])
            risk = "Critical" if "CVE-2021-44228" in cves else ("High" if cves else "Low")
            _add_dep(
                key=f"oss:{eco}:{name}@{ver}",
                name=f"{name}@{ver} ({eco})",
                kind=DependencyKind.OSS,
                version=ver,
                source_type=fmt,
                host=target_host,
                proof=f"Ingested from {fname} ({fmt}): {name}=={ver}",
                risk_level=risk,
                conf=0.97,
                osv_cves=cves,
            )

    return list(deps_map.values()), evidences
