"""Passive Website & API Inventory Engine (REST, SOAP, GraphQL).

Extracts endpoints from public OpenAPI specs, Swagger documents, WSDL references, HTML links,
and client JS bundles without directory brute-forcing or invoking documented API operations.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from ..models import ApiEndpointRecord, ApiType, EvidenceRecord, VerificationStatus

JS_ENDPOINT_RE = re.compile(r"""['"](/api/v\d+/[a-zA-Z0-9_/\-{}.?=&]+|/graphql[a-zA-Z0-9_/]*|/soap/[a-zA-Z0-9_/.]+)['"]""")
VERSION_RE = re.compile(r"/(v\d+)/")


def _infer_auth(snippet: str, path: str) -> str:
    ctx = snippet.lower()
    if "x-api-key" in ctx or "apikey=" in path.lower() or "apikey=" in ctx:
        return "API Key (Header/Query)"
    if "bearer" in ctx or "authorization" in ctx:
        return "Bearer / JWT"
    if "wsdl" in path.lower():
        return "Mutual TLS / WS-Security"
    return "Unknown / Unverified"


def extract_api_inventory(
    hosts_data: List[Dict[str, Any]],
    observed_at: str,
) -> Tuple[List[ApiEndpointRecord], Dict[str, EvidenceRecord]]:
    apis: List[ApiEndpointRecord] = []
    evidences: Dict[str, EvidenceRecord] = {}
    seen = set()

    for host_data in hosts_data:
        host = host_data["hostname"].lower()
        http = host_data.get("http", {})
        spec_items: List[Dict[str, Any]] = http.get("discovered_openapi_endpoints", [])
        spec_paths = {str(item.get("path", "")).split("?")[0] for item in spec_items}
        documented_set = {p.split("?")[0] for p in http.get("openapi_paths", [])} | spec_paths

        # tuple: (path, source, proof, method, version_override, auth_override, exposure, ev_type, src_url, verif)
        candidates: List[Tuple[str, str, str, Optional[str], Optional[str], Optional[str], str, str, Optional[str], VerificationStatus]] = []

        for item in spec_items:
            p = str(item.get("path", ""))
            src_url = str(item.get("source_url") or f"https://{host}/openapi.json")
            methods_str = ", ".join(item.get("methods", [item.get("method", "GET")]))
            candidates.append(
                (
                    p,
                    "OpenAPI / Swagger Discovery",
                    f"Declared in spec {src_url} ({methods_str}); live endpoint reachability not probed passively.",
                    str(item.get("method", "GET")),
                    str(item.get("version", "v1")),
                    str(item.get("auth_mechanism", "Spec-Declared Security Scheme")),
                    "Documented in Spec (Runtime Reachability Unverified)",
                    "OpenAPI_Spec",
                    src_url,
                    VerificationStatus.PROBABLE,
                )
            )

        for p in http.get("openapi_paths", []):
            candidates.append((p, "OpenAPI / Public Spec", f"Declared in public spec: {p}", None, None, None, "Public", "SpecReference", None, VerificationStatus.CONFIRMED))

        for w in http.get("wsdl_urls", []):
            candidates.append((w, "WSDL Descriptor", f"SOAP WSDL endpoint: {w}", None, None, None, "Public", "WSDLReference", None, VerificationStatus.CONFIRMED))

        for h in http.get("api_hints", []):
            candidates.append((h, "HTML Link Reference", f"Anchor href in public HTML: {h}", None, None, None, "Public", "HTMLAnchor", http.get("source_url"), VerificationStatus.PROBABLE))

        for rob in http.get("robots_paths", []):
            if rob.lower().startswith("disallow:"):
                rpath = rob.split(":", 1)[1].strip()
                if any(tok in rpath.lower() for tok in ("/api", "/graphql", "/admin-console")):
                    candidates.append((rpath, "robots.txt Disclosure", f"Robots rule hints sensitive route: {rob}", None, None, None, "Robots Restricted Hint", "RobotsRule", f"https://{host}/robots.txt", VerificationStatus.UNKNOWN))

        js_snippet = http.get("js_bundle_snippet", "")
        if js_snippet:
            for match in JS_ENDPOINT_RE.finditer(js_snippet):
                raw_path = match.group(1)
                candidates.append((raw_path, "Client JS Bundle", f"JS reference: {match.group(0)}", None, None, None, "Public", "JSBundleMatch", http.get("source_url"), VerificationStatus.CONFIRMED))

        for raw_path, src, proof, meth_ovr, ver_ovr, auth_ovr, exposure, ev_type, src_url, verif_st in candidates:
            clean_path = raw_path.split("?")[0]
            key = (host, clean_path)
            if key in seen or not clean_path:
                continue
            seen.add(key)

            lower = clean_path.lower()
            if "graphql" in lower:
                api_type = ApiType.GRAPHQL
            elif lower.endswith(".wsdl") or "/soap/" in lower:
                api_type = ApiType.SOAP
            else:
                api_type = ApiType.REST

            vmatch = VERSION_RE.search(lower)
            version = ver_ovr or (vmatch.group(1) if vmatch else ("v2" if api_type == ApiType.GRAPHQL else "v1"))
            is_doc = clean_path in documented_set
            auth = auth_ovr or _infer_auth(js_snippet, raw_path)
            conf = 0.94 if verif_st == VerificationStatus.CONFIRMED else (0.85 if verif_st == VerificationStatus.PROBABLE else 0.55)
            method = meth_ovr or ("POST" if api_type in (ApiType.GRAPHQL, ApiType.SOAP) or "export" in lower else "GET")

            ev_id = f"ev-api-{len(evidences) + 1}"
            evidences[ev_id] = EvidenceRecord(
                evidence_id=ev_id,
                asset_host=host,
                collector_source=src,
                observed_at=observed_at,
                raw_proof=proof,
                confidence=conf,
                claim=f"{api_type.value} endpoint {clean_path} ({method})",
                evidence_type=ev_type,
                source_url=src_url,
                verification_status=verif_st,
            )

            apis.append(
                ApiEndpointRecord(
                    api_id=f"api-{len(apis) + 1}",
                    host=host,
                    path=clean_path,
                    method=method,
                    api_type=api_type,
                    version=version,
                    auth_mechanism=auth,
                    is_documented=is_doc,
                    exposure=exposure,
                    discovery_source=src,
                    confidence=conf,
                    evidence_id=ev_id,
                )
            )

    return apis, evidences
