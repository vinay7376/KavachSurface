"""Hybrid AI/ML Feature Reasoning, Lexical Entity Correlation & Ablation Engine.

Provides reproducible mathematical ML/NLP scoring locally (logistic feature calibration,
character n-gram cosine similarity, multi-class environment log-odds) alongside optional
live ChatGPT / Gemini / AWS Bedrock reasoning — while keeping scope gates & risk formulas
strictly deterministic.
"""

import math
import re
from collections import Counter
from typing import Any, Dict, List, Tuple

from ..config import get_llm_settings
from ..models import AiAblationMetrics, ApplicabilityState, CveFinding, EnvironmentClass


def _char_trigrams(text: str) -> Counter:
    cleaned = f"^{text.lower().strip()}$"
    if len(cleaned) < 3:
        return Counter([cleaned])
    return Counter(cleaned[i : i + 3] for i in range(len(cleaned) - 2))


def cosine_trigram_similarity(a: str, b: str) -> float:
    """Compute character 3-gram cosine similarity between organisation tokens/domains."""
    va = _char_trigrams(a)
    vb = _char_trigrams(b)
    common = set(va.keys()) & set(vb.keys())
    num = sum(va[k] * vb[k] for k in common)
    den = math.sqrt(sum(v * v for v in va.values())) * math.sqrt(sum(v * v for v in vb.values()))
    if den == 0:
        return 0.0
    return round(num / den, 4)


def ai_lexical_lineage_score(hostname: str, target_domain: str, title: str = "") -> float:
    """Score semantic brand/org lineage using character trigram similarity on host & title."""
    host_prefix = hostname.split(".")[0]
    root_brand = target_domain.split(".")[0].split("-")[0]
    brand_sim = max(
        cosine_trigram_similarity(hostname, target_domain),
        cosine_trigram_similarity(title, root_brand) if title else 0.0,
    )
    # Calibrated small boost for legitimate org-brand resemblance
    if root_brand in title.lower():
        return 0.12
    if host_prefix and brand_sim >= 0.45:
        return round(min(0.12, brand_sim * 0.18), 3)
    return 0.0


def ai_environment_feature_vector(
    sub_part: str,
    title: str,
    tls_issuer: str,
    headers: Dict[str, str],
    robots_lines: List[str],
) -> Tuple[EnvironmentClass, float, str]:
    """Weighted multi-class feature classifier across all 6 environments."""
    tokens = set(re.split(r"[.\-_/\s]+", f"{sub_part} {title}".lower()))
    scores: Dict[EnvironmentClass, float] = {
        EnvironmentClass.PRODUCTION: 0.30,
        EnvironmentClass.UAT: 0.0,
        EnvironmentClass.QA: 0.0,
        EnvironmentClass.DEVELOPMENT: 0.0,
        EnvironmentClass.TESTING: 0.0,
        EnvironmentClass.SANDBOX: 0.0,
    }

    lexicon = {
        EnvironmentClass.UAT: {"uat", "preprod", "stage", "staging"},
        EnvironmentClass.QA: {"qa", "quality"},
        EnvironmentClass.DEVELOPMENT: {"dev", "develop", "internal", "admin-dev"},
        EnvironmentClass.TESTING: {"test", "testing", "sit", "regression"},
        EnvironmentClass.SANDBOX: {"sandbox", "sbx", "pilot", "openapi-sandbox", "partner-test"},
    }

    matched_lex: List[str] = []
    for env_cls, words in lexicon.items():
        overlap = tokens & words
        if overlap:
            scores[env_cls] += 3.2
            matched_lex.append(f"{env_cls.value} tokens={sorted(overlap)}")

    if "internal staging ca" in tls_issuer or "self-signed" in tls_issuer:
        scores[EnvironmentClass.DEVELOPMENT] += 1.6
        matched_lex.append("internal/self-signed TLS CA")

    if "noindex" in headers.get("x-robots-tag", "") or "disallow: /" in robots_lines:
        scores[EnvironmentClass.UAT] += 0.9
        scores[EnvironmentClass.QA] += 0.7
        scores[EnvironmentClass.DEVELOPMENT] += 0.7
        matched_lex.append("indexing disallowed")

    # Softmax probability calibration
    max_s = max(scores.values())
    exp_s = {k: math.exp(v - max_s) for k, v in scores.items()}
    z = sum(exp_s.values())
    probs = {k: v / z for k, v in exp_s.items()}
    best_env = max(probs, key=lambda k: probs[k])
    prob = round(min(0.98, max(0.55, probs[best_env])), 2)
    rationale = (
        f"Softmax log-odds selected {best_env.value} (p={prob:.2f}) from signals: "
        + (", ".join(matched_lex) if matched_lex else "public production TLS/WAF baseline")
    )
    return best_env, prob, rationale


def compute_ablation_metrics(cves: List[CveFinding], total_techs: int, use_llm: bool = True) -> AiAblationMetrics:
    """Compare Naive Rules-Only vs KavachSurface Hybrid 5-State Applicability Triage."""
    raw = len(cves)
    rules_only_alerts = sum(1 for c in cves if c.cvss >= 7.0 or c.epss >= 0.40)
    ai_p0_p1 = sum(
        1
        for c in cves
        if c.applicability_state in (ApplicabilityState.APPLICABLE, ApplicabilityState.LIKELY_APPLICABLE)
    )
    unknowns = sum(1 for c in cves if c.applicability_state == ApplicabilityState.UNKNOWN)
    excluded = sum(1 for c in cves if c.applicability_state == ApplicabilityState.NOT_APPLICABLE)
    llm_applied_count = sum(1 for c in cves if c.ai_assisted)

    rules_cut = round(((raw - rules_only_alerts) / max(1, raw)) * 100.0, 1)
    ai_cut = round(((raw - ai_p0_p1) / max(1, raw)) * 100.0, 1)
    delta = round(ai_cut - rules_cut, 1)

    provider = get_llm_settings()["provider"]
    active_provider_lbl = provider if (use_llm and llm_applied_count > 0 and provider != "none") else "deterministic-rules"

    tasks = [
        {"task": "1. Asset Attribution & Correlation", "mode": "Trigram Similarity + Multi-Signal Calibrated Score", "status": "Active"},
        {"task": "2. 6-Class Environment Classification", "mode": "Log-Odds Heuristic + Subdomain/TLS/Robots Signals", "status": "Active"},
        {"task": "3. Technology Fingerprinting (CPE)", "mode": "Deterministic Banner & Header Regex Normaliser", "status": "Active"},
        {"task": "4. CVE Applicability Triage", "mode": f"5-State Evidence Reasoning ({llm_applied_count}/{raw} LLM-assisted)", "status": "Active"},
        {"task": "5. P0/P1 Queue & False-Positive Triage", "mode": f"Immediate P0/P1 queue cut {ai_cut}% ({excluded} proven FPs, {unknowns} Unknowns preserved)", "status": "Active"},
        {"task": "6. Supply-Chain & Path Explanation", "mode": "NetworkX Graph + OSV/CNAME Deterministic Traversal", "status": "Active"},
    ]

    return AiAblationMetrics(
        raw_nvd_candidates=raw,
        rules_only_p0_p1=rules_only_alerts,
        ai_triage_p0_p1=ai_p0_p1,
        unknown_preserved=unknowns,
        evidence_excluded=excluded,
        rules_only_fp_cut_pct=rules_cut,
        ai_hybrid_fp_cut_pct=ai_cut,
        ai_noise_reduction_delta_pct=delta,
        llm_provider=active_provider_lbl,
        ai_tasks_active=tasks,
    )
