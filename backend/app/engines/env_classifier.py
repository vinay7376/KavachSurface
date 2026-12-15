"""Six-Class Environment Classifier & Exposed Non-Production Detector (AI Task #2)."""

import re
from typing import Any, Dict, List, Tuple

from ..llm.adapter import LlmEnvSchema, call_llm_validated
from ..models import EnvironmentClass
from .ai_engine import ai_environment_feature_vector

ENV_PATTERNS = [
    (EnvironmentClass.UAT, re.compile(r"(^|[.-])(uat|preprod|stage|staging)([.-]|$)")),
    (EnvironmentClass.QA, re.compile(r"(^|[.-])(qa|quality)([.-]|$)")),
    (EnvironmentClass.DEVELOPMENT, re.compile(r"(^|[.-])(dev|develop|local)([.-]|$)")),
    (EnvironmentClass.TESTING, re.compile(r"(^|[.-])(test|testing|sit)([.-]|$)")),
    (EnvironmentClass.SANDBOX, re.compile(r"(^|[.-])(sandbox|sbx|demo|pilot)([.-]|$)")),
]


def classify_environment(
    host_data: Dict[str, Any],
    root_domain: str = "",
    use_llm: bool = True,
) -> Tuple[EnvironmentClass, float, List[str], bool, str]:
    """Classify host into Production/UAT/QA/Development/Testing/Sandbox with observable + ML signals."""
    hostname = host_data["hostname"].lower()
    if root_domain and hostname.endswith(f".{root_domain}"):
        sub_part = hostname[: -(len(root_domain) + 1)]
    else:
        parts = hostname.split(".")
        sub_part = ".".join(parts[:-2]) if len(parts) > 2 else hostname

    http = host_data.get("http", {})
    headers = {k.lower(): str(v).lower() for k, v in http.get("headers", {}).items()}
    tls_issuer = str(host_data.get("tls", {}).get("issuer_org", "")).lower()
    title = str(http.get("title", "")).lower()
    robots_lines = [line.strip().lower() for line in http.get("robots_paths", [])]

    signals: List[str] = []
    chosen = EnvironmentClass.PRODUCTION
    conf = 0.85

    for env_cls, pattern in ENV_PATTERNS:
        if pattern.search(sub_part):
            chosen = env_cls
            conf = 0.94
            signals.append(f"Subdomain token matches {env_cls.value}")
            break

    if "internal staging ca" in tls_issuer or "self-signed" in tls_issuer:
        signals.append("Non-production / internal TLS issuer")
        if chosen == EnvironmentClass.PRODUCTION:
            chosen = EnvironmentClass.DEVELOPMENT
            conf = 0.80

    if ("noindex" in headers.get("x-robots-tag", "") or "disallow: /" in robots_lines) and "admin" not in sub_part:
        signals.append("Search indexing explicitly disallowed (noindex / Disallow: /)")
        if chosen == EnvironmentClass.PRODUCTION:
            chosen = EnvironmentClass.UAT
            conf = 0.72
    elif "admin" in sub_part:
        signals.append("Production Admin Interface (noindex expected for admin consoles)")

    if any(tok in title for tok in ("sandbox", "uat", "dev portal", "staging", "qa ", "sit ")):
        signals.append(f"Page title indicates non-prod ({title[:40]})")

    if chosen == EnvironmentClass.PRODUCTION and not signals:
        signals.append("No non-prod indicators; public production baseline")

    # Multi-class Softmax log-odds model calibration
    ml_env, ml_prob, ml_rationale = ai_environment_feature_vector(
        sub_part=sub_part,
        title=title,
        tls_issuer=tls_issuer,
        headers=headers,
        robots_lines=robots_lines,
    )
    if chosen == EnvironmentClass.PRODUCTION and ml_env != EnvironmentClass.PRODUCTION and ml_prob >= 0.70:
        chosen = ml_env
        conf = ml_prob
    else:
        conf = round(max(conf, ml_prob), 2)

    # Optional schema-validated LLM semantic check (cannot downgrade explicit non-prod subdomain tokens to Prod)
    has_explicit_sub_token = any(pattern.search(sub_part) for _, pattern in ENV_PATTERNS)
    if use_llm and ("noindex" in str(signals).lower() or chosen != EnvironmentClass.PRODUCTION):
        llm_res, llm_ok = call_llm_validated(
            "Classify the web asset environment into exactly one of: "
            "Production, UAT, QA, Development, Testing, Sandbox. Return JSON: {\"environment\": str, \"confidence\": float}.",
            {"hostname": hostname, "title": title, "tls_issuer": tls_issuer, "signals": signals},
            schema_cls=LlmEnvSchema,
            use_llm=True,
        )
        if llm_ok and llm_res is not None:
            if not (has_explicit_sub_token and llm_res.environment == EnvironmentClass.PRODUCTION):
                chosen = llm_res.environment
                conf = round(max(0.5, min(0.99, llm_res.confidence)), 2)
                signals.append("LLM semantic environment confirmation")
                ml_rationale = f"{ml_rationale} + LLM confirmation"

    has_waf = bool(host_data.get("cdn_waf"))
    is_reachable = bool(host_data.get("a_records") or host_data.get("open_ports"))
    is_exposed_non_prod = (chosen != EnvironmentClass.PRODUCTION) and is_reachable and not has_waf
    return chosen, conf, signals, is_exposed_non_prod, ml_rationale
