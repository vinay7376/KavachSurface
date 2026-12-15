"""Multi-Signal Asset Attribution & Shadow IT Detector (AI Task #1)."""

from typing import Any, Dict, List, Tuple

from ..llm.adapter import LlmAttributionSchema, call_llm_validated
from .ai_engine import ai_lexical_lineage_score


def score_asset_attribution(
    host_data: Dict[str, Any],
    target_domain: str,
    seed_inventory: List[str],
    primary_asns: List[str],
    primary_favicons: List[str],
    use_llm: bool = True,
) -> Tuple[float, Dict[str, float], bool]:
    """Compute multi-signal attribution score (0.0 - 1.0) and Shadow IT status."""
    hostname = host_data["hostname"].lower()
    signals: Dict[str, float] = {}

    # 1. TLS SAN + Org Cert Overlap (+0.35)
    tls = host_data.get("tls", {})
    sans = [s.lower() for s in tls.get("sans", [])]
    if any(target_domain in s for s in sans) or any(s in seed_inventory for s in sans):
        signals["tls_san_overlap"] = 0.35
    elif hostname.endswith(f".{target_domain}") or hostname == target_domain:
        signals["tls_san_overlap"] = 0.25

    # 2. Shared ASN / IP Block (+0.25)
    asn = host_data.get("asn")
    if asn and asn in primary_asns:
        signals["shared_asn_block"] = 0.25
    elif host_data.get("a_records"):
        signals["shared_asn_block"] = 0.15

    # 3. Favicon hash / CNAME / Root Domain Lineage (+0.35)
    fav = host_data.get("favicon_hash")
    cnames = host_data.get("cname_records", [])
    if fav and fav in primary_favicons:
        signals["favicon_or_lineage"] = 0.35
    elif any(target_domain in c for c in cnames) or hostname.endswith(f".{target_domain}"):
        signals["favicon_or_lineage"] = 0.30

    # 4. Local Character-Trigram NLP Entity Similarity
    title = str(host_data.get("http", {}).get("title", ""))
    nlp_score = ai_lexical_lineage_score(hostname, target_domain, title=title)
    if nlp_score > 0:
        signals["trigram_nlp_lineage"] = nlp_score

    base_score = min(round(sum(signals.values()), 2), 0.99)

    # Optional schema-validated LLM correlation refinement on ambiguous low-score hosts
    if use_llm and 0.35 <= base_score < 0.75:
        llm_res, llm_ok = call_llm_validated(
            "You assess whether an external hostname belongs to a banking organisation based only on passive telemetry. "
            "Return JSON: {\"belongs_to_org\": bool, \"confidence_delta\": float (-0.1 to 0.1), \"reason\": str}.",
            {"hostname": hostname, "target_domain": target_domain, "tls": tls, "cnames": cnames},
            schema_cls=LlmAttributionSchema,
            use_llm=True,
        )
        if llm_ok and llm_res is not None:
            delta = max(-0.1, min(0.1, float(llm_res.confidence_delta)))
            signals["llm_entity_correlation"] = round(delta, 2)
            base_score = min(0.99, max(0.0, round(base_score + delta, 2)))

    seed_set = {s.lower() for s in seed_inventory}
    is_shadow = hostname not in seed_set and base_score >= 0.50
    return base_score, signals, is_shadow
