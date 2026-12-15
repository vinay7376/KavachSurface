"""Passive, non-intrusive external discovery collectors for authorised public domains.

Uses public metadata sources only:
- Certificate Transparency (crt.sh)
- Wayback Machine CDX historical archive (web.archive.org)
- DNS-over-HTTPS (dns.google) for A, CNAME, MX, TXT, NS, DMARC
- RDAP registration & RIPEstat/RDAP ASN & Network Prefix lookup (cached in SQLite)
- Standard TLS handshake metadata (certifi verified) + days-to-expiry calculation
- Scope-safe HTTP passive homepage, bounded JS bundle inspection, robots.txt & OpenAPI/Swagger discovery
"""

from datetime import datetime, timezone
import json
import socket
import ssl
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import certifi
import httpx
import yaml
from bs4 import BeautifulSoup

from ..config import get_max_js_bytes, get_max_openapi_bytes
from ..engines.infra_intel import enrich_ip_asn, infer_cloud_provider
from ..engines.scope_gate import ScopeViolationError, enforce_scope, is_private_or_reserved_ip

OPENAPI_CANDIDATE_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/swagger/v1/swagger.json",
]


def _safe_in_scope_get(
    url: str,
    timeout: float = 5.0,
    max_bytes: int = 200_000,
    max_redirects: int = 2,
) -> Optional[Tuple[httpx.Response, bytes]]:
    """Fetch HTTP resource without ever following redirects outside the authorised scope."""
    current_url = url
    for _ in range(max_redirects + 1):
        parsed = urlparse(current_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        try:
            enforce_scope(parsed.hostname, action="passive_http_fetch")
        except ScopeViolationError:
            return None
        if is_private_or_reserved_ip(parsed.hostname):
            return None

        try:
            resp = httpx.get(
                current_url,
                timeout=timeout,
                follow_redirects=False,
                headers={"User-Agent": "KavachSurface-PassiveEASM/2.0"},
            )
        except httpx.HTTPError:
            return None
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("location")
            if not loc:
                return None
            next_url = urljoin(current_url, loc.strip())
            next_host = (urlparse(next_url).hostname or "").lower()
            if not next_host:
                return None
            try:
                enforce_scope(next_host, action="passive_http_redirect")
            except ScopeViolationError:
                return None
            current_url = next_url
            continue

        raw_bytes = resp.content[: max_bytes + 1]
        if len(raw_bytes) > max_bytes:
            return None
        return resp, raw_bytes
    return None


def _doh_query_full(domain: str, rtype: str) -> Tuple[int, List[str]]:
    try:
        resp = httpx.get(
            "https://dns.google/resolve",
            params={"name": domain, "type": rtype},
            timeout=5.0,
        )
        if resp.status_code != 200:
            return -1, []
        data = resp.json()
        status = int(data.get("Status", 0))
        answers = [str(ans.get("data", "")).strip().rstrip(".") for ans in data.get("Answer", []) if ans.get("data")]
        return status, answers
    except Exception:
        return -1, []


def _doh_query(domain: str, rtype: str) -> List[str]:
    _, answers = _doh_query_full(domain, rtype)
    return answers


def _query_crtsh(domain: str, limit: int = 20) -> List[Dict[str, Any]]:
    try:
        resp = httpx.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=6.0,
            headers={"User-Agent": "KavachSurface-PassiveEASM/2.0"},
        )
        if resp.status_code != 200:
            return []
        rows = resp.json()
        seen = set()
        results = []
        for r in rows:
            names = str(r.get("name_value", "")).splitlines()
            for n in names:
                host = n.strip().lower().lstrip("*.")
                if host and (host == domain or host.endswith(f".{domain}")) and host not in seen:
                    seen.add(host)
                    results.append(
                        {
                            "hostname": host,
                            "issuer": r.get("issuer_name", "Unknown CA"),
                            "not_after": r.get("not_after"),
                        }
                    )
                    if len(results) >= limit:
                        return results
        return results
    except Exception:
        return []


def _query_wayback(domain: str, limit: int = 20) -> Dict[str, int]:
    """Passive Wayback CDX API lookup to discover historical hostnames/URL counts."""
    counts: Dict[str, int] = {}
    try:
        resp = httpx.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original,timestamp",
                "collapse": "urlkey",
                "limit": limit,
            },
            timeout=4.5,
            headers={"User-Agent": "KavachSurface-PassiveEASM/2.0"},
        )
        if resp.status_code != 200:
            return counts
        rows = resp.json()
        for row in rows[1:]:
            if not row:
                continue
            parsed = urlparse(row[0])
            host = (parsed.hostname or "").lower()
            if host and (host == domain or host.endswith(f".{domain}")):
                counts[host] = counts.get(host, 0) + 1
    except Exception:
        pass
    return counts


def _query_rdap(domain: str) -> Dict[str, Any]:
    try:
        resp = httpx.get(f"https://rdap.org/domain/{domain}", timeout=6.0, follow_redirects=True)
        if resp.status_code != 200:
            return {}
        data = resp.json()
        return {
            "handle": data.get("handle"),
            "status": data.get("status", []),
            "nameservers": [ns.get("ldhName", "").lower() for ns in data.get("nameservers", []) if ns.get("ldhName")],
        }
    except Exception:
        return {}


def _inspect_tls(host: str) -> Dict[str, Any]:
    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((host, 443), timeout=4.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                not_after = cert.get("notAfter")
                days_rem = None
                if not_after:
                    try:
                        dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_rem = max(0, (dt - datetime.now(timezone.utc)).days)
                    except Exception:
                        pass
                return {
                    "tls_version": ssock.version(),
                    "issuer_org": issuer.get("organizationName") or issuer.get("commonName"),
                    "not_after": not_after,
                    "days_remaining": days_rem,
                    "sans": sans,
                }
    except Exception as exc:
        return {"error": str(exc)}


def _is_disallowed_by_robots(path: str, robots_paths: Optional[List[str]]) -> bool:
    low_p = path.lower()
    for line in robots_paths or []:
        low_l = line.lower().strip()
        if low_l.startswith("disallow:"):
            rule = low_l.split(":", 1)[1].strip()
            if rule == "/" or (rule and low_p.startswith(rule)):
                return True
    return False


def parse_openapi_document(raw_text: str, source_url: str) -> List[Dict[str, Any]]:
    """Safely parse OpenAPI 3.x / Swagger 2.0 JSON or YAML without invoking operations."""
    data = None
    try:
        data = json.loads(raw_text)
    except Exception:
        try:
            data = yaml.safe_load(raw_text)
        except Exception:
            return []

    if not isinstance(data, dict):
        return []
    if not (data.get("openapi") or data.get("swagger")) or not isinstance(data.get("paths"), dict):
        return []

    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    spec_ver = str(info.get("version") or "v1")
    has_security = bool(data.get("security") or (data.get("components") or {}).get("securitySchemes") or data.get("securityDefinitions"))
    auth_hint = "Spec-Declared Security Scheme" if has_security else "No Global Security Declared in Spec"

    out: List[Dict[str, Any]] = []
    valid_methods = {"get", "post", "put", "patch", "delete", "options", "head"}
    for path_key, path_item in list(data["paths"].items())[:50]:
        if not isinstance(path_item, dict):
            continue
        methods = [m.upper() for m in path_item.keys() if m.lower() in valid_methods]
        out.append(
            {
                "path": str(path_key),
                "method": methods[0] if methods else "GET",
                "methods": methods or ["GET"],
                "version": spec_ver,
                "auth_mechanism": auth_hint,
                "source_url": source_url,
            }
        )
    return out


def discover_openapi_specs(host: str, robots_paths: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Safely check bounded OpenAPI/Swagger metadata paths strictly within authorised scope."""
    try:
        enforce_scope(host, action="openapi_discovery")
    except ScopeViolationError:
        return []

    max_bytes = get_max_openapi_bytes()
    discovered: List[Dict[str, Any]] = []
    for path in OPENAPI_CANDIDATE_PATHS:
        if _is_disallowed_by_robots(path, robots_paths):
            continue
        spec_url = f"https://{host}{path}"
        res = _safe_in_scope_get(spec_url, timeout=4.0, max_bytes=max_bytes)
        if not res:
            continue
        resp, raw_bytes = res
        if resp.status_code != 200:
            continue
        ctype = resp.headers.get("content-type", "").lower()
        if ctype and not any(tok in ctype for tok in ("json", "yaml", "yml", "text/plain")):
            continue
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        endpoints = parse_openapi_document(text, source_url=str(resp.url))
        if endpoints:
            discovered.extend(endpoints)
            break
    return discovered


def _inspect_http_passive(host: str) -> Dict[str, Any]:
    """Scope-safe passive GET of root page + bounded same-origin JS bundles + robots.txt + OpenAPI."""
    out: Dict[str, Any] = {
        "headers": {},
        "scripts": [],
        "external_domains": [],
        "csp": "",
        "api_hints": [],
        "js_bundle_snippet": "",
        "html_raw": "",
        "robots_paths": [],
        "title": "",
        "source_url": f"https://{host}/",
        "discovered_openapi_endpoints": [],
    }
    res = _safe_in_scope_get(f"https://{host}/", timeout=5.5, max_bytes=200_000)
    if res:
        resp, raw_bytes = res
        try:
            html_text = raw_bytes.decode("utf-8", errors="replace")[:150_000]
        except Exception:
            html_text = ""
        headers = {k.lower(): v for k, v in resp.headers.items()}
        out["headers"] = headers
        out["status_code"] = resp.status_code
        out["csp"] = headers.get("content-security-policy", "")
        out["html_raw"] = html_text
        out["source_url"] = str(resp.url)

        soup = BeautifulSoup(html_text, "html.parser")
        if soup.title and soup.title.string:
            out["title"] = soup.title.string.strip()[:120]

        ext_domains = set()
        same_origin_js: List[str] = []
        scripts = []
        for s in soup.find_all("script", src=True):
            src = s["src"].strip()
            full = urljoin(str(resp.url), src)
            parsed = urlparse(full)
            scripts.append({"src": full, "integrity": s.get("integrity")})
            if parsed.hostname and parsed.hostname.lower() == host:
                same_origin_js.append(full)
            elif parsed.hostname:
                ext_domains.add(parsed.hostname.lower())

        out["scripts"] = scripts[:25]
        out["external_domains"] = sorted(ext_domains)

        max_js = get_max_js_bytes()
        js_chunks: List[str] = []
        for js_url in same_origin_js[:2]:
            jres = _safe_in_scope_get(js_url, timeout=4.0, max_bytes=max_js)
            if jres:
                jresp, jbytes = jres
                ctype = jresp.headers.get("content-type", "").lower()
                if jresp.status_code == 200 and (not ctype or any(t in ctype for t in ("javascript", "ecmascript", "text/plain"))):
                    js_chunks.append(jbytes.decode("utf-8", errors="ignore")[:40_000])
        if js_chunks:
            out["js_bundle_snippet"] = "\n".join(js_chunks)

        for a in soup.find_all("a", href=True):
            href = a["href"].lower()
            if any(tok in href for tok in ("swagger", "openapi", "graphql", ".wsdl", "/api/")):
                out["api_hints"].append(a["href"])

        for link in soup.find_all("link", href=True):
            lhref = str(link.get("href", "")).strip()
            if lhref.startswith(("http://", "https://", "//")):
                lfull = urljoin(str(resp.url), lhref)
                lhost = (urlparse(lfull).hostname or "").lower()
                if lhost and lhost != host:
                    ext_domains.add(lhost)
                    scripts.append({"src": lfull, "integrity": link.get("integrity")})

        for frm in soup.find_all("form", action=True):
            faction = str(frm.get("action", "")).strip()
            if faction and any(tok in faction.lower() for tok in ("/api", "graphql", "auth", "login", "search", "submit")):
                out["api_hints"].append(faction)

        out["scripts"] = scripts[:25]
        out["external_domains"] = sorted(ext_domains)

    rob_res = _safe_in_scope_get(f"https://{host}/robots.txt", timeout=3.5, max_bytes=65_536)
    if rob_res:
        rob_resp, rob_bytes = rob_res
        if rob_resp.status_code == 200:
            for line in rob_bytes.decode("utf-8", errors="ignore").splitlines():
                if line.lower().startswith(("allow:", "disallow:", "sitemap:")):
                    out["robots_paths"].append(line.strip())

    out["discovered_openapi_endpoints"] = discover_openapi_specs(host, out["robots_paths"])
    return out


def _infer_dns_provider(ns_records: List[str]) -> str:
    joined = " ".join(ns_records).lower()
    if "cloudflare" in joined:
        return "Cloudflare DNS"
    if "awsdns" in joined:
        return "AWS Route 53"
    if "azure-dns" in joined:
        return "Azure DNS"
    if "googledomains" in joined or "google" in joined:
        return "Google Cloud DNS"
    if "iana" in joined:
        return "IANA Authoritative DNS"
    return ns_records[0] if ns_records else "Unresolved DNS"


def _infer_asset_role(hostname: str, title: str, api_hints: List[str]) -> str:
    low = f"{hostname} {title}".lower()
    if "admin" in low or "console" in low:
        return "Admin Interface"
    if "legacy" in low or "iis" in low:
        return "Legacy Application"
    if "api" in hostname.lower() or len(api_hints) >= 2:
        return "API Gateway"
    if "sandbox" in low or "developer" in low or "docs" in hostname.lower():
        return "Developer Portal"
    if "offer" in low or "promo" in low:
        return "Campaign Microsite"
    if any(t in hostname.lower() for t in ("uat", "qa", "dev", "sit", "test")):
        return "Non-Prod Pre-Release App"
    return "Public Website"


def collect_passive_domain(target_domain: str) -> Dict[str, Any]:
    """Run passive metadata collection on an allowlisted public domain."""
    rdap = _query_rdap(target_domain)
    crt_hosts = _query_crtsh(target_domain, limit=15)
    wayback_counts = _query_wayback(target_domain, limit=20)

    hostnames = [target_domain]
    for item in crt_hosts:
        if item["hostname"] not in hostnames:
            hostnames.append(item["hostname"])
    for whost in wayback_counts:
        if whost not in hostnames:
            hostnames.append(whost)

    hostnames = hostnames[:6]
    hosts_payload = []

    for h in hostnames:
        a_recs = [ip for ip in _doh_query(h, "A") if not is_private_or_reserved_ip(ip)]
        cname_recs = _doh_query(h, "CNAME")
        txt_recs = _doh_query(h, "TXT")
        if h == target_domain:
            dmarc_recs = _doh_query(f"_dmarc.{h}", "TXT")
            txt_recs.extend(dmarc_recs)
        mx_recs = _doh_query(h, "MX")
        ns_recs = _doh_query(h, "NS") or rdap.get("nameservers", [])

        cname_dns_response = "RESOLVED"
        if cname_recs:
            c_status, c_ans = _doh_query_full(cname_recs[0], "A")
            if c_status == 3:
                cname_dns_response = "NXDOMAIN"
            elif c_ans:
                cname_dns_response = "RESOLVED"

        asn_info = enrich_ip_asn(a_recs[0]) if a_recs else None
        tls_info = _inspect_tls(h) if a_recs else {}
        http_info = _inspect_http_passive(h) if a_recs else {}

        headers = http_info.get("headers", {})
        cloud_info = infer_cloud_provider(
            asn_org=asn_info.get("asn_org") if asn_info else None,
            headers=headers,
            cnames=cname_recs,
            ns_records=ns_recs,
        )
        cdn_waf = None
        if cloud_info.get("cloud_provider") in ("Cloudflare", "Akamai", "Fastly"):
            cdn_waf = cloud_info["cloud_provider"]
        elif "x-amz-cf-id" in headers:
            cdn_waf = "Amazon CloudFront"

        wb_count = wayback_counts.get(h, 0)
        hosts_payload.append(
            {
                "hostname": h,
                "asset_role": _infer_asset_role(h, http_info.get("title", ""), http_info.get("api_hints", [])),
                "a_records": a_recs,
                "asn": asn_info.get("asn") if asn_info else None,
                "asn_org": asn_info.get("asn_org") if asn_info else None,
                "network_prefix": asn_info.get("network_prefix") if asn_info else None,
                "asn_source": asn_info.get("source") if asn_info else None,
                "asn_lookup_at": asn_info.get("lookup_at") if asn_info else None,
                "cloud_provider": cloud_info.get("cloud_provider"),
                "cloud_evidence_status": f"{cloud_info.get('verification_status')}: {cloud_info.get('note')}",
                "cname_records": cname_recs,
                "cname_dns_response": cname_dns_response,
                "txt_records": txt_recs,
                "mx_records": mx_recs,
                "ns_records": ns_recs,
                "dns_provider": _infer_dns_provider(ns_recs),
                "cdn_waf": cdn_waf,
                "tls": tls_info,
                "http": http_info,
                "open_ports": [443] if tls_info and "error" not in tls_info else [],
                "historical_urls_count": wb_count,
                "is_historical": wb_count > 0 and not a_recs,
                "first_seen": "Wayback/CT Passive" if wb_count > 0 else "Current Scan",
            }
        )

    return {
        "target_domain": target_domain,
        "mode": "passive",
        "rdap": rdap,
        "ct_entries": crt_hosts,
        "seed_inventory": [target_domain],
        "hosts": hosts_payload,
        "sboms": [],
    }
