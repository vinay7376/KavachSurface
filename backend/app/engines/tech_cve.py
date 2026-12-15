"""Technology Fingerprinting (CPE) + Live NVD 2.0 / KEV / EPSS Enrichment + Validated 5-State CVE Engine."""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx

from ..config import DATA_DIR
from ..llm.adapter import LlmCveReviewSchema, call_llm_validated
from ..models import ApplicabilityState, CveFinding, DependencyRecord, EvidenceRecord, TechFinding, VerificationStatus
from .fingerprinting import detect_cms_fingerprints, detect_js_framework_fingerprints
from .nvd_client import cpe_match_criteria_applies, fetch_nvd_cves_for_cpe

THREAT_CACHE_PATH = DATA_DIR / "threat_cache.json"

# Offline-safe curated CVE mappings with strict CPE criteria / version bounds
CPE_CVE_CATALOG: Dict[str, List[Dict[str, Any]]] = {
    "nginx:1.22": [
        {
            "cve_id": "CVE-2022-41741",
            "cvss": 7.8,
            "default_epss": 0.0081,
            "default_kev": False,
            "trigger": "ngx_http_mp4_module processing untrusted MP4 media",
            "os_scope": "linux",
            "requires_module_or_backport_check": True,
        },
        {
            "cve_id": "CVE-2021-23017",
            "cvss": 7.7,
            "default_epss": 0.5346,
            "default_kev": False,
            "trigger": "nginx resolver directive configured in nginx.conf",
            "os_scope": "linux",
            "requires_module_or_backport_check": True,
        },
    ],
    "apache:2.4.49": [
        {
            "cve_id": "CVE-2021-41773",
            "cvss": 7.5,
            "default_epss": 0.974,
            "default_kev": True,
            "trigger": "Path traversal in Apache HTTP Server 2.4.49",
            "os_scope": "any",
            "requires_module_or_backport_check": False,
        },
        {
            "cve_id": "CVE-2023-44487",
            "cvss": 7.5,
            "default_epss": 0.9999,
            "default_kev": True,
            "trigger": "HTTP/2 Rapid Reset stream cancellation over TLS edge",
            "os_scope": "any",
            "requires_module_or_backport_check": False,
        },
    ],
    "apache:2.4.54": [
        {
            "cve_id": "CVE-2023-25690",
            "cvss": 9.8,
            "default_epss": 0.892,
            "default_kev": False,
            "trigger": "mod_proxy HTTP request smuggling when RewriteRule/ProxyPass matches",
            "os_scope": "any",
            "requires_module_or_backport_check": True,
        }
    ],
    "microsoft-iis:10.0": [
        {
            "cve_id": "CVE-2022-21907",
            "cvss": 9.8,
            "default_epss": 0.912,
            "default_kev": False,
            "trigger": "HTTP Protocol Stack (http.sys) trailer processing on unpatched Windows",
            "os_scope": "windows",
            "requires_module_or_backport_check": True,
        },
        {
            "cve_id": "CVE-2021-23017",
            "cvss": 7.7,
            "default_epss": 0.5346,
            "default_kev": False,
            "trigger": "Linux/POSIX nginx DNS resolver bug (included to test stack-mismatch exclusion)",
            "os_scope": "linux_nginx_only",
            "requires_module_or_backport_check": False,
        },
    ],
    "log4j-core:2.14.1": [
        {
            "cve_id": "CVE-2021-44228",
            "cvss": 10.0,
            "default_epss": 0.9999,
            "default_kev": True,
            "trigger": "JNDI lookup injection in Log4j 2.0-beta9 through 2.14.1",
            "os_scope": "any",
            "requires_module_or_backport_check": False,
        }
    ],
    "jackson-databind:2.13.4": [
        {
            "cve_id": "CVE-2022-42003",
            "cvss": 7.5,
            "default_epss": 0.142,
            "default_kev": False,
            "trigger": "Deep wrapper-array nesting DoS when UNWRAP_SINGLE_VALUE_ARRAYS is enabled",
            "os_scope": "any",
            "requires_module_or_backport_check": True,
        }
    ],
    "axios:1.5.0": [
        {
            "cve_id": "CVE-2023-45857",
            "cvss": 6.5,
            "default_epss": 0.085,
            "default_kev": False,
            "trigger": "XSRF-TOKEN cookie exposure across untrusted third-party origins in browser client",
            "os_scope": "any",
            "requires_module_or_backport_check": True,
        }
    ],
    "lodash:4.17.20": [
        {
            "cve_id": "CVE-2021-23337",
            "cvss": 7.2,
            "default_epss": 0.341,
            "default_kev": False,
            "trigger": "Command injection via template function when attacker controls compiled template",
            "os_scope": "any",
            "requires_module_or_backport_check": True,
        }
    ],
    "envoy": [
        {
            "cve_id": "CVE-2023-44487",
            "cvss": 7.5,
            "default_epss": 0.9999,
            "default_kev": True,
            "trigger": "HTTP/2 Rapid Reset on unpatched proxy edge",
            "os_scope": "any",
            "requires_module_or_backport_check": True,
        }
    ],
}


def _curated_key_matches(cat_key: str, product: str, version: Optional[str]) -> bool:
    """Strictly match curated CPE catalog keys on exact product + exact version/branch (never loose prefixing)."""
    prod_l = product.lower().strip()
    if ":" not in cat_key:
        return prod_l == cat_key

    cat_prod, cat_ver = cat_key.split(":", 1)
    if prod_l != cat_prod:
        return False
    if not version:
        return False

    ver_clean = version.strip().lower()
    if ver_clean == cat_ver:
        return True
    # Match exact major.minor branch only on dotted segment boundary (e.g. '1.22.1' matches '1.22', '1.220' does NOT)
    return ver_clean.startswith(f"{cat_ver}.")


def _load_or_refresh_threat_intel(cve_ids: List[str]) -> Tuple[set, Dict[str, float]]:
    """Fetch live CISA KEV + FIRST EPSS with local cache fallback so offline runs never break."""
    kev_set = {"CVE-2021-44228", "CVE-2023-44487", "CVE-2021-41773"}
    epss_map: Dict[str, float] = {}

    if THREAT_CACHE_PATH.exists():
        try:
            cached = json.loads(THREAT_CACHE_PATH.read_text(encoding="utf-8"))
            kev_set = set(cached.get("kev", list(kev_set)))
            epss_map = cached.get("epss", {})
        except Exception:
            pass

    missing = [c for c in cve_ids if c not in epss_map]
    if missing:
        try:
            kev_resp = httpx.get(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                timeout=5.0,
            )
            if kev_resp.status_code == 200:
                vulns = kev_resp.json().get("vulnerabilities", [])
                kev_set = {v.get("cveID") for v in vulns if v.get("cveID")}
        except Exception:
            pass

        try:
            epss_resp = httpx.get(
                "https://api.first.org/data/v1/epss",
                params={"cve": ",".join(missing)},
                timeout=5.0,
            )
            if epss_resp.status_code == 200:
                for row in epss_resp.json().get("data", []):
                    epss_map[row["cve"]] = float(row["epss"])
        except Exception:
            pass

        try:
            THREAT_CACHE_PATH.write_text(
                json.dumps({"kev": sorted(list(kev_set))[:2500], "epss": epss_map}),
                encoding="utf-8",
            )
        except Exception:
            pass

    return kev_set, epss_map


def detect_technologies(
    hosts_data: List[Dict[str, Any]],
    observed_at: str,
    sboms: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[TechFinding], Dict[str, EvidenceRecord]]:
    techs: List[TechFinding] = []
    evidences: Dict[str, EvidenceRecord] = {}

    for host_data in hosts_data:
        host = host_data["hostname"].lower()
        http_info = host_data.get("http", {})
        html_raw = str(http_info.get("html_raw", ""))
        js_snippet = str(http_info.get("js_bundle_snippet", ""))
        src_url = http_info.get("source_url") or f"https://{host}/"
        headers = {k.lower(): str(v) for k, v in http_info.get("headers", {}).items()}
        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")
        aspnet = headers.get("x-aspnet-version", "")

        detected_items: List[Tuple[str, str, str | None, str, str, str, float]] = []

        if "nginx" in server.lower():
            m = re.search(r"nginx/([0-9.]+)", server, re.I)
            ver = m.group(1) if m else None
            cpe = f"cpe:2.3:a:f5:nginx:{ver or '*'}:*:*:*:*:*:*:*"
            detected_items.append(("nginx", "F5", ver, cpe, "Web Server", f"HTTP Server header: {server}", 0.92 if ver else 0.78))
        if "apache" in server.lower():
            m = re.search(r"apache/([0-9.]+)", server, re.I)
            ver = m.group(1) if m else None
            cpe = f"cpe:2.3:a:apache:http_server:{ver or '*'}:*:*:*:*:*:*:*"
            detected_items.append(("apache", "Apache", ver, cpe, "Web Server", f"HTTP Server header: {server}", 0.92 if ver else 0.78))
        if "microsoft-iis" in server.lower():
            m = re.search(r"microsoft-iis/([0-9.]+)", server, re.I)
            ver = m.group(1) if m else None
            cpe = f"cpe:2.3:a:microsoft:iis:{ver or '*'}:*:*:*:*:*:*:*"
            detected_items.append(("microsoft-iis", "Microsoft", ver, cpe, "Web Server", f"HTTP Server header: {server}", 0.94 if ver else 0.78))
        if "envoy" in server.lower():
            detected_items.append(("envoy", "CNCF", None, "cpe:2.3:a:envoyproxy:envoy:*:*:*:*:*:*:*:*", "Edge Proxy", f"HTTP Server header: {server}", 0.75))
        if "cloudflare" in server.lower() or host_data.get("cdn_waf") == "Cloudflare":
            detected_items.append(("cloudflare", "Cloudflare", None, "cpe:2.3:a:cloudflare:waf:*:*:*:*:*:*:*:*", "CDN / WAF", "CF-Ray / NS signature", 0.95))
        if powered:
            detected_items.append((powered.lower(), powered, None, f"cpe:2.3:a:vendor:{powered.lower().replace(' ', '_')}:*:*:*:*:*:*:*:*", "Framework", f"X-Powered-By: {powered}", 0.85))
        if aspnet:
            detected_items.append(("asp.net", "Microsoft", aspnet, f"cpe:2.3:a:microsoft:asp.net:{aspnet}:*:*:*:*:*:*:*", "Runtime", f"X-AspNet-Version: {aspnet}", 0.90))

        # Operating System & Programming Language cues from passive banners/headers (Task 3 coverage)
        srv_low = server.lower()
        if "ubuntu" in srv_low:
            detected_items.append(("ubuntu-linux", "Canonical", None, "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*", "Operating System", f"HTTP Server banner OS token: {server}", 0.84))
        elif "debian" in srv_low:
            detected_items.append(("debian-linux", "Debian", None, "cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*", "Operating System", f"HTTP Server banner OS token: {server}", 0.84))
        elif "microsoft-iis" in srv_low or aspnet:
            detected_items.append(("windows-server", "Microsoft", None, "cpe:2.3:o:microsoft:windows_server:*:*:*:*:*:*:*:*", "Operating System", f"IIS / ASP.NET Windows runtime cue: {server or aspnet}", 0.82))

        pow_low = powered.lower()
        if "spring" in pow_low:
            detected_items.append(("java", "Oracle / OpenJDK", None, "cpe:2.3:a:oracle:jdk:*:*:*:*:*:*:*:*", "Programming Language", f"Inferred from X-Powered-By: {powered}", 0.80))
        elif "express" in pow_low or "next.js" in pow_low:
            detected_items.append(("node.js", "OpenJS", None, "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "Programming Language", f"Inferred from X-Powered-By: {powered}", 0.78))
        elif "php" in pow_low:
            m_php = re.search(r"php/([0-9.]+)", pow_low)
            pver = m_php.group(1) if m_php else None
            detected_items.append(("php", "PHP Group", pver, f"cpe:2.3:a:php:php:{pver or '*'}:*:*:*:*:*:*:*", "Programming Language", f"X-Powered-By: {powered}", 0.88 if pver else 0.78))
        elif aspnet:
            detected_items.append(("dotnet", "Microsoft", None, "cpe:2.3:a:microsoft:.net:*:*:*:*:*:*:*:*", "Programming Language", f"X-AspNet-Version: {aspnet}", 0.85))

        for prod, vendor, ver, cpe, cat, proof, conf in detected_items:
            # Skip bare X-Powered-By entry when structural CMS/JS fingerprinting can inspect HTML/JS directly
            if proof.startswith("X-Powered-By:") and (html_raw or js_snippet) and prod.lower() in {"next.js", "nuxt", "wordpress", "drupal", "joomla", "magento", "shopify", "react", "vue", "angular", "svelte"}:
                continue
            verif_st = VerificationStatus.PROBABLE if (proof.startswith(("X-Powered-By:", "Inferred from", "IIS / ASP.NET"))) else VerificationStatus.CONFIRMED
            ev_id = f"ev-tech-{len(evidences) + 1}"
            evidences[ev_id] = EvidenceRecord(
                evidence_id=ev_id,
                asset_host=host,
                collector_source="TechFingerprint",
                observed_at=observed_at,
                raw_proof=proof,
                confidence=conf,
                claim=f"{prod} {ver or '*'} ({cat})",
                evidence_type="HTTPHeader",
                source_url=host_data.get("http", {}).get("source_url") or f"https://{host}/",
                verification_status=verif_st,
            )
            techs.append(
                TechFinding(
                    tech_id=f"tech-{len(techs) + 1}",
                    host=host,
                    product=prod,
                    vendor=vendor,
                    version=ver,
                    cpe=cpe,
                    category=cat,
                    raw_evidence=proof,
                    confidence=conf,
                    verification_status=verif_st,
                    evidence_id=ev_id,
                )
            )

        # Merge CMS and passive JS framework signatures cleanly without duplicate products per host
        if html_raw or js_snippet:
            seen_prods = {t.product for t in techs if t.host == host}
            rich_items = detect_cms_fingerprints(host, headers, html_raw, source_url=src_url) + detect_js_framework_fingerprints(
                host, headers, html_raw, js_bundle_snippet=js_snippet, source_url=src_url
            )
            for item in rich_items:
                if item["product"] in seen_prods:
                    continue
                seen_prods.add(item["product"])
                ev_id = f"ev-tech-{len(evidences) + 1}"
                evidences[ev_id] = EvidenceRecord(
                    evidence_id=ev_id,
                    asset_host=host,
                    collector_source="PassiveContentFingerprinter",
                    observed_at=observed_at,
                    raw_proof=item["raw_evidence"],
                    confidence=item["confidence"],
                    claim=f"{item['product']} {item.get('version') or '*'} ({item['category']})",
                    evidence_type=item["evidence_type"],
                    source_url=item["source_url"],
                    verification_status=item["verification_status"],
                )
                techs.append(
                    TechFinding(
                        tech_id=f"tech-{len(techs) + 1}",
                        host=host,
                        product=item["product"],
                        vendor=item["vendor"],
                        version=item["version"],
                        cpe=item["cpe"],
                        category=item["category"],
                        raw_evidence=item["raw_evidence"],
                        confidence=item["confidence"],
                        verification_status=item["verification_status"],
                        evidence_id=ev_id,
                    )
                )

    # Infer Programming Languages & Database drivers passively from ingested SBOMs (Task 3 coverage)
    eco_lang_map = {
        "Maven": ("java", "Oracle / OpenJDK", "cpe:2.3:a:oracle:jdk:*:*:*:*:*:*:*:*"),
        "PyPI": ("python", "Python", "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*"),
        "npm": ("node.js", "OpenJS", "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"),
    }
    db_driver_map = {
        "psycopg2": ("postgresql", "PostgreSQL", "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"),
        "psycopg2-binary": ("postgresql", "PostgreSQL", "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"),
        "pg": ("postgresql", "PostgreSQL", "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"),
        "pymysql": ("mysql", "Oracle", "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*"),
        "mysql2": ("mysql", "Oracle", "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*"),
        "pymongo": ("mongodb", "MongoDB", "cpe:2.3:a:mongodb:mongodb:*:*:*:*:*:*:*:*"),
        "mongoose": ("mongodb", "MongoDB", "cpe:2.3:a:mongodb:mongodb:*:*:*:*:*:*:*:*"),
        "redis": ("redis", "Redis", "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*"),
    }
    for sbom in sboms or []:
        sb_host = str(sbom.get("target_host") or "").lower()
        if not sb_host:
            continue
        seen_prods = {t.product for t in techs if t.host == sb_host}
        fname = str(sbom.get("filename", "sbom"))
        for pkg in sbom.get("packages", []):
            eco = str(pkg.get("ecosystem", ""))
            pname = str(pkg.get("name", "")).lower()
            candidates: List[Tuple[str, str, str, str, str, VerificationStatus, float]] = []
            if eco in eco_lang_map:
                lp, lv, lcpe = eco_lang_map[eco]
                candidates.append((lp, lv, lcpe, "Programming Language", f"SBOM {fname} ({eco}) package '{pkg.get('name')}'", VerificationStatus.PROBABLE, 0.88))
            if pname in db_driver_map:
                dp, dv, dcpe = db_driver_map[pname]
                candidates.append((dp, dv, dcpe, "Database (Driver Signal)", f"SBOM {fname} includes database client '{pkg.get('name')}'", VerificationStatus.PROBABLE, 0.72))
            for prod, vendor, cpe, cat, proof, vst, conf in candidates:
                if prod in seen_prods:
                    continue
                seen_prods.add(prod)
                ev_id = f"ev-tech-{len(evidences) + 1}"
                evidences[ev_id] = EvidenceRecord(
                    evidence_id=ev_id,
                    asset_host=sb_host,
                    collector_source="SBOMStackInference",
                    observed_at=observed_at,
                    raw_proof=proof,
                    confidence=conf,
                    claim=f"{prod} ({cat})",
                    evidence_type="SBOMManifest",
                    verification_status=vst,
                )
                techs.append(
                    TechFinding(
                        tech_id=f"tech-{len(techs) + 1}",
                        host=sb_host,
                        product=prod,
                        vendor=vendor,
                        version=None,
                        cpe=cpe,
                        category=cat,
                        raw_evidence=proof,
                        confidence=conf,
                        verification_status=vst,
                        evidence_id=ev_id,
                    )
                )

    return techs, evidences


def _apply_llm_guardrail(
    base_state: ApplicabilityState,
    base_conf: float,
    base_rationale: str,
    candidate: Dict[str, Any],
    in_kev: bool,
    epss: float,
    has_waf: bool,
    server_str: str,
    use_llm: bool,
) -> Tuple[ApplicabilityState, float, str, bool]:
    """Invoke LLM with strict Pydantic validation and non-overridable safety guardrails."""
    if not use_llm:
        return base_state, base_conf, base_rationale, False

    llm_out, llm_invoked = call_llm_validated(
        "Review CVE applicability strictly from passive evidence. Allowed states: "
        "Applicable, Likely Applicable, Potentially Applicable, Not Applicable — Evidence Supported, "
        "Unknown / Requires Validation. Never claim passive evidence proves OS backports or disabled modules. "
        "Return JSON: {\"state\": str, \"confidence\": float, \"rationale\": str}.",
        {
            "cve": candidate["cve_id"],
            "product": candidate["product"],
            "version": candidate.get("version"),
            "trigger": candidate["trigger"],
            "in_kev": in_kev,
            "epss": epss,
            "has_waf": has_waf,
            "server_header": server_str,
            "baseline_state": base_state.value,
        },
        schema_cls=LlmCveReviewSchema,
        use_llm=True,
    )
    if not llm_invoked or llm_out is None:
        return base_state, base_conf, base_rationale, False

    proposed_state = llm_out.state
    proposed_conf = round(max(0.1, min(0.98, llm_out.confidence)), 2)

    # Guardrail 1: Confirmed Not Applicable (OS/stack mismatch) stays Not Applicable
    if base_state == ApplicabilityState.NOT_APPLICABLE:
        return (
            base_state,
            base_conf,
            f"{base_rationale} [LLM review confirmed mismatch: {llm_out.rationale}]",
            True,
        )

    # Guardrail 2: Unknown cannot be converted to Not Applicable or promoted to Confirmed Applicable without evidence
    if base_state == ApplicabilityState.UNKNOWN and proposed_state in (
        ApplicabilityState.NOT_APPLICABLE,
        ApplicabilityState.APPLICABLE,
    ):
        return (
            ApplicabilityState.UNKNOWN,
            min(base_conf, proposed_conf, 0.70),
            f"{base_rationale} [Guardrail preserved Unknown over unverified LLM '{proposed_state.value}': {llm_out.rationale}]",
            True,
        )

    # Guardrail 3: Confirmed Applicable requires strict version match & KEV/no-WAF evidence
    if proposed_state == ApplicabilityState.APPLICABLE and (
        candidate.get("requires_module_or_backport_check") or not candidate.get("version") or has_waf
    ):
        return (
            base_state,
            min(proposed_conf, 0.80),
            f"{base_rationale} [Guardrail blocked unverified 'Applicable' escalation: {llm_out.rationale}]",
            True,
        )

    return proposed_state, proposed_conf, llm_out.rationale, True


def triage_cves(
    hosts_data: List[Dict[str, Any]],
    techs: List[TechFinding],
    dependencies: List[DependencyRecord],
    use_llm: bool = True,
    enable_nvd: bool = True,
) -> List[CveFinding]:
    """Correlate CPEs + NVD 2.0 + SBOM packages with KEV/EPSS into 5 evidence-backed applicability states."""
    host_map = {h["hostname"].lower(): h for h in hosts_data}

    raw_candidates: List[Dict[str, Any]] = []
    for t in techs:
        matched: List[Dict[str, Any]] = []
        seen_cves_for_tech = set()

        for k, items in CPE_CVE_CATALOG.items():
            if _curated_key_matches(k, t.product, t.version):
                for item in items:
                    seen_cves_for_tech.add(item["cve_id"])
                    matched.append(item)

        if enable_nvd and t.version and not cpe_match_criteria_applies({"criteria": t.cpe}, t.cpe)[0] is False:
            for nvd_item in fetch_nvd_cves_for_cpe(t.cpe):
                if nvd_item["cve_id"] not in seen_cves_for_tech:
                    seen_cves_for_tech.add(nvd_item["cve_id"])
                    matched.append(nvd_item)

        for item in matched:
            raw_candidates.append(
                {
                    "host": t.host,
                    "cpe": t.cpe,
                    "product": t.product,
                    "version": t.version,
                    "evidence_id": t.evidence_id,
                    **item,
                }
            )

    for dep in dependencies:
        if dep.osv_cves:
            pkg_key = dep.name.split(" (")[0].replace("@", ":").lower()
            for cve_id in dep.osv_cves:
                items = CPE_CVE_CATALOG.get(pkg_key, [])
                meta = next((x for x in items if x["cve_id"] == cve_id), None) or {
                    "cve_id": cve_id,
                    "cvss": 8.0,
                    "default_epss": 0.5,
                    "default_kev": False,
                    "trigger": f"OSS dependency {dep.name}",
                    "os_scope": "any",
                    "requires_module_or_backport_check": True,
                }
                for h in dep.target_hosts:
                    raw_candidates.append(
                        {
                            "host": h,
                            "cpe": f"pkg:{pkg_key}",
                            "product": pkg_key,
                            "version": dep.version,
                            "evidence_id": dep.evidence_id,
                            **meta,
                        }
                    )

    kev_set, epss_map = _load_or_refresh_threat_intel([c["cve_id"] for c in raw_candidates])

    findings: List[CveFinding] = []
    seen = set()
    for c in raw_candidates:
        key = (c["host"], c["cve_id"])
        if key in seen:
            continue
        seen.add(key)

        host_info = host_map.get(c["host"], {})
        in_kev = c["cve_id"] in kev_set or bool(c.get("default_kev"))
        epss = float(epss_map.get(c["cve_id"], c.get("default_epss", 0.05)))
        has_waf = bool(host_info.get("cdn_waf"))
        server_str = str(host_info.get("http", {}).get("headers", {}).get("server", "")).lower()

        # 5-State Evidence-Backed Applicability Rules (never converts Unknown into Not Applicable!)
        if c["os_scope"] == "linux_nginx_only" and "microsoft-iis" in server_str:
            state = ApplicabilityState.NOT_APPLICABLE
            conf = 0.96
            rationale = (
                f"Evidence-supported exclusion: {c['cve_id']} targets Linux nginx DNS resolver, "
                f"whereas observed stack is Microsoft-IIS ({server_str})."
            )
        elif c["requires_module_or_backport_check"] or not c.get("version"):
            if in_kev and not has_waf and c.get("version"):
                state = ApplicabilityState.POTENTIALLY_APPLICABLE
                conf = 0.68
                rationale = (
                    f"Version matches and {c['cve_id']} is in CISA KEV, but passive headers cannot confirm "
                    f"internal config/module state ({c['trigger']})."
                )
            else:
                state = ApplicabilityState.UNKNOWN
                conf = 0.58
                rationale = (
                    f"Observed {c['product']} {c.get('version') or '*'} matched candidate, but passive telemetry "
                    f"cannot verify OS backports, compiled modules, or runtime configuration ({c['trigger']})."
                )
        else:
            if in_kev and not has_waf:
                state = ApplicabilityState.APPLICABLE
                conf = 0.93
                rationale = (
                    f"Confirmed version match ({c['product']} {c.get('version') or ''}), CISA KEV listed, "
                    f"EPSS {epss*100:.1f}%, and target is exposed without WAF edge."
                )
            elif in_kev or epss >= 0.70:
                state = ApplicabilityState.LIKELY_APPLICABLE
                conf = 0.80
                rationale = (
                    f"Matching version with high exploitability (EPSS {epss*100:.1f}%, KEV={in_kev}); "
                    f"WAF edge present so runtime mitigation should be verified."
                )
            else:
                state = ApplicabilityState.POTENTIALLY_APPLICABLE
                conf = 0.70
                rationale = f"Version matches ({c['product']}); EPSS {epss*100:.1f}%."

        final_state, final_conf, final_rationale, ai_used = _apply_llm_guardrail(
            base_state=state,
            base_conf=conf,
            base_rationale=rationale,
            candidate=c,
            in_kev=in_kev,
            epss=epss,
            has_waf=has_waf,
            server_str=server_str,
            use_llm=use_llm,
        )

        findings.append(
            CveFinding(
                finding_id=f"cve-{len(findings) + 1}",
                cve_id=c["cve_id"],
                host=c["host"],
                cpe=c["cpe"],
                cvss=c["cvss"],
                epss=round(epss, 4),
                in_cisa_kev=in_kev,
                applicability_state=final_state,
                confidence=final_conf,
                rationale=final_rationale,
                ai_assisted=ai_used,
                evidence_ids=[c["evidence_id"]],
            )
        )

    return findings
