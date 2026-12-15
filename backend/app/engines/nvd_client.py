"""Official NVD CVE API 2.0 Client, CPE 2.3 Version/Range Matcher & SQLite TTL Cache."""

import re
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx

from ..config import get_nvd_api_key, get_nvd_cache_ttl, get_nvd_timeout, is_nvd_enabled
from ..db import get_cached_nvd_cves, save_cached_nvd_cves

NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def parse_cpe23(cpe_uri: str) -> Optional[Tuple[str, str, str, str]]:
    """Parse CPE 2.3 string into (part, vendor, product, version), returning None if invalid."""
    parts = (cpe_uri or "").strip().lower().split(":")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return parts[2], parts[3], parts[4], parts[5]


def _ver_tuple(ver_str: str) -> Optional[Tuple[int, ...]]:
    """Convert numeric dot-separated version strings into comparable integer tuples."""
    clean = (ver_str or "").strip()
    if not clean or clean in ("*", "-"):
        return None
    # Extract leading dotted numeric segments cleanly (e.g. '2.4.49', '1.22.1', '10.0')
    m = re.match(r"^(\d+(?:\.\d+)*)", clean)
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def _cmp_ver(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    max_len = max(len(a), len(b))
    ap = a + (0,) * (max_len - len(a))
    bp = b + (0,) * (max_len - len(b))
    return -1 if ap < bp else (1 if ap > bp else 0)


def cpe_match_criteria_applies(criteria: Dict[str, Any], target_cpe: str) -> Tuple[bool, str]:
    """Strictly verify vendor, product, exact version, and NVD version range bounds.

    Returns (matches, match_precision) where match_precision is one of:
    - 'exact_or_bounded': vendor, product, and explicit version/range match strictly
    - 'ambiguous_range': vendor & product match a bare '*' criterion without range bounds
    - 'none': mismatch or non-vulnerable
    """
    if criteria.get("vulnerable") is False:
        return False, "none"

    parsed_target = parse_cpe23(target_cpe)
    parsed_crit = parse_cpe23(criteria.get("criteria", ""))
    if not parsed_target or not parsed_crit:
        return False, "none"

    t_part, t_vendor, t_product, t_ver = parsed_target
    c_part, c_vendor, c_product, c_ver = parsed_crit

    # Require exact vendor & product identity (never similarity guessing)
    if t_part != c_part or t_vendor != c_vendor or t_product != c_product:
        return False, "none"

    # If target version is wildcard/unknown, cannot prove version match
    if t_ver in ("*", "-", ""):
        return False, "none"

    t_tup = _ver_tuple(t_ver)
    v_start_inc = criteria.get("versionStartIncluding")
    v_start_exc = criteria.get("versionStartExcluding")
    v_end_inc = criteria.get("versionEndIncluding")
    v_end_exc = criteria.get("versionEndExcluding")
    has_bounds = any([v_start_inc, v_start_exc, v_end_inc, v_end_exc])

    if c_ver not in ("*", "-"):
        c_tup = _ver_tuple(c_ver)
        if t_tup is not None and c_tup is not None:
            return (_cmp_ver(t_tup, c_tup) == 0, "exact_or_bounded") if _cmp_ver(t_tup, c_tup) == 0 else (False, "none")
        return (t_ver == c_ver, "exact_or_bounded") if t_ver == c_ver else (False, "none")

    # c_ver is '*' or '-': require explicit range bounds to claim bounded match
    if not has_bounds:
        return True, "ambiguous_range"

    if t_tup is None:
        return False, "none"

    if v_start_inc:
        s_tup = _ver_tuple(v_start_inc)
        if s_tup is None or _cmp_ver(t_tup, s_tup) < 0:
            return False, "none"
    if v_start_exc:
        s_tup = _ver_tuple(v_start_exc)
        if s_tup is None or _cmp_ver(t_tup, s_tup) <= 0:
            return False, "none"
    if v_end_inc:
        e_tup = _ver_tuple(v_end_inc)
        if e_tup is None or _cmp_ver(t_tup, e_tup) > 0:
            return False, "none"
    if v_end_exc:
        e_tup = _ver_tuple(v_end_exc)
        if e_tup is None or _cmp_ver(t_tup, e_tup) >= 0:
            return False, "none"

    return True, "exact_or_bounded"


def _extract_cvss(cve_obj: Dict[str, Any]) -> float:
    metrics = cve_obj.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key) or []
        if rows and isinstance(rows[0], dict):
            score = rows[0].get("cvssData", {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return 0.0


def _extract_description(cve_obj: Dict[str, Any]) -> str:
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en" and d.get("value"):
            return str(d["value"])[:260]
    return "Matched via NVD 2.0 CPE configuration criteria"


def parse_nvd_response_for_cpe(payload: Dict[str, Any], target_cpe: str) -> List[Dict[str, Any]]:
    """Extract normalized vulnerability candidates from an NVD API 2.0 JSON payload."""
    results: List[Dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue

        matched = False
        exact_bounded = False
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                for crit in node.get("cpeMatch", []):
                    ok, precision = cpe_match_criteria_applies(crit, target_cpe)
                    if ok:
                        matched = True
                        if precision == "exact_or_bounded":
                            exact_bounded = True

        # If configurations were absent or unmatched, skip unproven match
        if not matched:
            continue

        desc = _extract_description(cve)
        desc_l = desc.lower()
        module_or_cfg_hint = not exact_bounded or any(
            tok in desc_l for tok in ("when configured", "if enabled", "module", "non-default", "specific configuration")
        )
        results.append(
            {
                "cve_id": cve_id,
                "cvss": _extract_cvss(cve),
                "default_epss": 0.05,
                "default_kev": bool(cve.get("cisaExploitAdd")),
                "trigger": desc,
                "os_scope": "any",
                "requires_module_or_backport_check": module_or_cfg_hint,
                "source": "NVD_API_2.0",
                "range_confirmed": exact_bounded,
            }
        )
    return results


def fetch_nvd_cves_for_cpe(
    target_cpe: str,
    max_pages: int = 2,
    results_per_page: int = 40,
    now_ts: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Query NVD CVE API 2.0 with SQLite TTL caching, pagination, and timeout/rate resilience.

    Never executes a wildcard lookup when version is '*', '-', or missing.
    Never raises on network outages or HTTP errors (returns [] safely).
    """
    if not is_nvd_enabled():
        return []

    parsed = parse_cpe23(target_cpe)
    if not parsed or parsed[3] in ("*", "-", ""):
        return []

    norm_cpe = f"cpe:2.3:{parsed[0]}:{parsed[1]}:{parsed[2]}:{parsed[3]}:*:*:*:*:*:*:*"
    ttl = get_nvd_cache_ttl()
    cached = get_cached_nvd_cves(norm_cpe, ttl_seconds=ttl, now_ts=now_ts)
    if cached is not None:
        return cached

    nvd_key = get_nvd_api_key()
    timeout = get_nvd_timeout()
    headers: Dict[str, str] = {"User-Agent": "KavachSurface-PassiveEASM/2.0"}
    if nvd_key:
        headers["apiKey"] = nvd_key

    collected: List[Dict[str, Any]] = []
    start_idx = 0
    fetch_succeeded = False

    for page in range(max(1, max_pages)):
        try:
            resp = httpx.get(
                NVD_CVE_API_URL,
                params={"cpeName": norm_cpe, "resultsPerPage": results_per_page, "startIndex": start_idx},
                headers=headers,
                timeout=timeout,
            )
            if resp.status_code in (429, 503):
                # Polite brief backoff once on public NVD rate limit; otherwise fail safe
                if page == 0:
                    time.sleep(0.5)
                break
            if resp.status_code != 200:
                break
            data = resp.json()
            fetch_succeeded = True
            collected.extend(parse_nvd_response_for_cpe(data, norm_cpe))
            total_res = int(data.get("totalResults", 0))
            start_idx += results_per_page
            if start_idx >= total_res:
                break
        except Exception:
            break

    if fetch_succeeded:
        # Deduplicate CVE IDs per CPE before caching
        dedup: Dict[str, Dict[str, Any]] = {}
        for item in collected:
            dedup[item["cve_id"]] = item
        final_rows = list(dedup.values())
        save_cached_nvd_cves(norm_cpe, norm_cpe, final_rows, now_ts=now_ts)
        return final_rows

    return []
