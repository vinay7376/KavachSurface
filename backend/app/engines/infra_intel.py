"""ASN, Network Prefix & Cloud Hosting Intelligence Enrichment with SQLite TTL Cache."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from ..config import get_asn_cache_ttl, get_asn_provider_url, get_asn_timeout, is_asn_enrichment_enabled
from ..db import get_cached_asn, save_cached_asn
from ..models import VerificationStatus
from .scope_gate import is_private_or_reserved_ip


def infer_cloud_provider(
    asn_org: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    cnames: Optional[List[str]] = None,
    ns_records: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Identify probable hosting/CDN infrastructure without falsely claiming customer account ownership."""
    org_l = (asn_org or "").lower()
    hdrs = {k.lower(): str(v).lower() for k, v in (headers or {}).items()}
    cname_str = " ".join(cnames or []).lower()
    ns_str = " ".join(ns_records or []).lower()

    signals: List[str] = []
    provider: Optional[str] = None

    if "cf-ray" in hdrs or "cloudflare" in org_l or "cloudflare" in cname_str or "cloudflare" in ns_str:
        provider = "Cloudflare"
        if "cf-ray" in hdrs:
            signals.append("HTTP CF-Ray header")
        if "cloudflare" in org_l:
            signals.append("ASN org matches Cloudflare")
        if "cloudflare" in cname_str or "cloudflare" in ns_str:
            signals.append("DNS CNAME/NS matches Cloudflare")
    elif "x-amz-cf-id" in hdrs or "amazonaws" in cname_str or "awsdns" in ns_str or "amazon" in org_l or "aws" in org_l:
        provider = "Amazon AWS"
        if "x-amz-cf-id" in hdrs:
            signals.append("HTTP CloudFront header")
        if "amazon" in org_l or "aws" in org_l:
            signals.append("ASN org matches Amazon")
        if "amazonaws" in cname_str or "awsdns" in ns_str:
            signals.append("DNS CNAME/NS matches AWS")
    elif "azure" in org_l or "microsoft" in org_l or "azureedge" in cname_str or "azure-dns" in ns_str or "x-azure-ref" in hdrs:
        provider = "Microsoft Azure"
        if "x-azure-ref" in hdrs:
            signals.append("HTTP X-Azure-Ref header")
        if "microsoft" in org_l or "azure" in org_l:
            signals.append("ASN org matches Microsoft/Azure")
        if "azure" in cname_str or "azure-dns" in ns_str:
            signals.append("DNS CNAME/NS matches Azure")
    elif "google" in org_l or "gcp" in org_l or "googleapis" in cname_str or "googledomains" in ns_str or hdrs.get("via", "").find("google") != -1:
        provider = "Google Cloud"
        if "google" in org_l:
            signals.append("ASN org matches Google")
        if "google" in cname_str or "google" in ns_str:
            signals.append("DNS CNAME/NS matches Google")
    elif "akamai" in org_l or "akamai" in str(hdrs) or "akamaiedge" in cname_str:
        provider = "Akamai"
        signals.append("Akamai edge/ASN signature")
    elif "fastly" in org_l or "x-fastly-request-id" in hdrs:
        provider = "Fastly"
        signals.append("Fastly edge/ASN signature")

    if not provider:
        return {
            "cloud_provider": None,
            "verification_status": VerificationStatus.UNKNOWN.value,
            "note": "No cloud or CDN hosting provider identified from ASN/DNS/headers.",
            "signals": [],
        }

    # Explicit edge/DNS/ASN multi-signal or dedicated CDN header -> Probable hosting infrastructure
    # Never claim proof that a specific customer cloud account belongs to the organisation from ASN alone.
    has_edge_corroboration = len(signals) >= 2
    status = VerificationStatus.CONFIRMED.value if (provider == "Cloudflare" and "HTTP CF-Ray header" in signals) else (
        VerificationStatus.PROBABLE.value if has_edge_corroboration or signals else VerificationStatus.UNKNOWN.value
    )
    return {
        "cloud_provider": provider,
        "verification_status": status,
        "note": f"Hosted behind {provider} infrastructure ({'; '.join(signals)}); hosting ASN alone does not prove specific tenant account ownership.",
        "signals": signals,
    }


def _parse_asn_response(data: Dict[str, Any], source_name: str) -> Optional[Dict[str, Any]]:
    """Normalize RIPEstat prefix-overview, RDAP IP, or ipinfo-style JSON safely."""
    # Format 1: RIPEstat prefix-overview / network-info
    if "data" in data and isinstance(data["data"], dict):
        d = data["data"]
        asns = d.get("asns") or []
        resource = d.get("resource") or d.get("prefix")
        if asns and isinstance(asns[0], dict):
            asn_num = str(asns[0].get("asn", "")).strip()
            holder = str(asns[0].get("holder", "")).strip()
            if asn_num:
                return {
                    "asn": f"AS{asn_num}" if not asn_num.upper().startswith("AS") else asn_num.upper(),
                    "asn_org": holder or "Unknown Network Owner",
                    "network_prefix": resource,
                    "source": source_name,
                }
        elif asns and isinstance(asns[0], (str, int)):
            asn_str = str(asns[0]).strip()
            return {
                "asn": f"AS{asn_str}" if not asn_str.upper().startswith("AS") else asn_str.upper(),
                "asn_org": d.get("holder") or "RIPEstat Network",
                "network_prefix": d.get("prefix"),
                "source": source_name,
            }

    # Format 2: Generic / ipinfo JSON
    if data.get("org") or data.get("asn"):
        asn_val = str(data.get("asn") or "").strip()
        org_val = str(data.get("org") or "").strip()
        if not asn_val and org_val.upper().startswith("AS"):
            parts = org_val.split(" ", 1)
            asn_val = parts[0]
            org_val = parts[1] if len(parts) > 1 else org_val
        return {
            "asn": asn_val or None,
            "asn_org": org_val or None,
            "network_prefix": data.get("network") or data.get("prefix"),
            "source": source_name,
        }

    # Format 3: RDAP IP response
    if data.get("handle") or data.get("cidr0_cidrs"):
        cidrs = data.get("cidr0_cidrs") or []
        prefix = None
        if cidrs and isinstance(cidrs[0], dict):
            v4 = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix")
            ln = cidrs[0].get("length")
            if v4 and ln is not None:
                prefix = f"{v4}/{ln}"
        return {
            "asn": None,
            "asn_org": data.get("name") or data.get("handle"),
            "network_prefix": prefix,
            "source": source_name,
        }
    return None


def enrich_ip_asn(ip: str, now_ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Lookup ASN, network owner, and prefix for a public IP with SQLite TTL caching."""
    clean_ip = (ip or "").strip()
    if not clean_ip or is_private_or_reserved_ip(clean_ip) or not is_asn_enrichment_enabled():
        return None

    ttl = get_asn_cache_ttl()
    cached = get_cached_asn(clean_ip, ttl_seconds=ttl, now_ts=now_ts)
    if cached is not None:
        return cached

    url_tpl = get_asn_provider_url()
    url = url_tpl.format(ip=clean_ip) if "{ip}" in url_tpl else f"{url_tpl.rstrip('/')}/{clean_ip}"
    timeout = get_asn_timeout()
    lookup_at = datetime.now(timezone.utc).isoformat()

    try:
        resp = httpx.get(
            url,
            timeout=timeout,
            headers={"User-Agent": "KavachSurface-PassiveEASM/2.0"},
        )
        if resp.status_code != 200:
            return None
        parsed = _parse_asn_response(resp.json(), source_name=url.split("/")[2])
        if not parsed:
            return None
        parsed["lookup_at"] = lookup_at
        save_cached_asn(clean_ip, parsed, now_ts=now_ts)
        return parsed
    except Exception:
        return None
