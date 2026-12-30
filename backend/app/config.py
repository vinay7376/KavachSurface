"""Application configuration, allowlist defaults, security, NVD & pluggable LLM settings."""

import os
from pathlib import Path
from typing import Dict, List

BASE_DIR = Path(__file__).resolve().parent.parent
_DEFAULT_DATA_DIR = Path("/tmp/kavach_data") if os.getenv("AWS_LAMBDA_FUNCTION_NAME") else (BASE_DIR / "data")
DATA_DIR = Path(os.getenv("KAVACH_DATA_DIR", str(_DEFAULT_DATA_DIR)))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.getenv("KAVACH_DB_PATH", str(DATA_DIR / "kavachsurface.db")))

_SSM_CACHE: Dict[str, str] = {}

# Default authorised targets: synthetic sandbox + explicitly safe public documentation domains
DEFAULT_ALLOWLIST = [
    {
        "domain": "finbank-demo.local",
        "owner": "KavachSurface Synthetic Banking Sandbox",
        "mode": "synthetic",
        "approved_by": "Authorised Demo Config",
    },
    {
        "domain": "example.com",
        "owner": "IANA Reserved Documentation Domain",
        "mode": "passive",
        "approved_by": "RFC 2606 Public Test Domain",
    },
    {
        "domain": "iana.org",
        "owner": "Internet Assigned Numbers Authority (Public Passive Demo)",
        "mode": "passive",
        "approved_by": "Authorised Public Test Allowlist",
    },
]

# Pluggable LLM provider config defaults (dynamically resolved via get_llm_settings())
LLM_PROVIDER = os.getenv("KAVACH_LLM_PROVIDER", "none").lower()
LLM_MODEL = os.getenv("KAVACH_LLM_MODEL", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")


def get_llm_settings() -> Dict[str, str]:
    """Dynamically load LLM provider config from environment without exposing secrets."""
    return {
        "provider": os.getenv("KAVACH_LLM_PROVIDER", LLM_PROVIDER).strip().lower() or "none",
        "model": os.getenv("KAVACH_LLM_MODEL", LLM_MODEL).strip(),
        "openai_key": os.getenv("OPENAI_API_KEY", OPENAI_API_KEY).strip(),
        "gemini_key": os.getenv("GEMINI_API_KEY", GEMINI_API_KEY).strip(),
        "aws_region": os.getenv("AWS_REGION", AWS_REGION).strip() or "ap-south-1",
    }


def get_llm_timeout() -> float:
    try:
        return max(1.0, float(os.getenv("KAVACH_LLM_TIMEOUT_SEC", "15.0")))
    except ValueError:
        return 15.0


def get_nvd_api_key() -> str:
    return os.getenv("NVD_API_KEY", "").strip()


def get_nvd_timeout() -> float:
    try:
        return max(1.0, float(os.getenv("KAVACH_NVD_TIMEOUT_SEC", "8.0")))
    except ValueError:
        return 8.0


def get_nvd_cache_ttl() -> int:
    try:
        return max(1, int(os.getenv("KAVACH_NVD_CACHE_TTL_SEC", "86400")))
    except ValueError:
        return 86400


def is_nvd_enabled() -> bool:
    return os.getenv("KAVACH_NVD_ENABLED", "true").strip().lower() in ("1", "true", "yes")


def get_ssm_parameter(param_name: str) -> str:
    """Lazily read a SecureString secret from AWS SSM Parameter Store (cached in-process; never logged)."""
    clean = (param_name or "").strip()
    if not clean:
        return ""
    if clean in _SSM_CACHE:
        return _SSM_CACHE[clean]
    try:
        import boto3

        ssm = boto3.client("ssm", region_name=os.getenv("AWS_REGION", AWS_REGION).strip() or "ap-south-1")
        res = ssm.get_parameter(Name=clean, WithDecryption=True)
        val = str(res.get("Parameter", {}).get("Value", "")).strip()
        if val:
            _SSM_CACHE[clean] = val
        return val
    except Exception:
        return ""


def get_configured_api_keys() -> List[str]:
    """Load API keys from env vars or optional AWS SSM Parameter Store (`KAVACH_API_KEY_SSM_PARAM`)."""
    multi = os.getenv("KAVACH_API_KEYS", "")
    single = os.getenv("KAVACH_API_KEY", "")
    raw_items = [x.strip() for x in (multi or single).split(",")]
    env_keys = [x for x in raw_items if x]
    if env_keys:
        return env_keys

    ssm_param = os.getenv("KAVACH_API_KEY_SSM_PARAM", "").strip()
    if ssm_param:
        secret_val = get_ssm_parameter(ssm_param)
        if secret_val:
            return [x.strip() for x in secret_val.split(",") if x.strip()]
    return []


def get_allowed_origins() -> List[str]:
    """Return explicit CORS origins from env (defaults to localhost Vite dev + production Vercel; never allows wildcard '*')."""
    raw = os.getenv(
        "KAVACH_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,https://kavach-surface.vercel.app",
    )
    origins = [o.strip().rstrip("/") for o in raw.split(",") if o.strip() and o.strip() != "*"]
    return origins or ["http://localhost:5173"]


def get_max_sbom_bytes() -> int:
    """Maximum permitted SBOM/manifest upload size in bytes (default 1 MiB)."""
    try:
        val = int(os.getenv("KAVACH_MAX_SBOM_BYTES", "1048576"))
        return max(1024, val)
    except ValueError:
        return 1048576


def is_asn_enrichment_enabled() -> bool:
    return os.getenv("KAVACH_ASN_ENABLED", "true").strip().lower() in ("1", "true", "yes")


def get_asn_timeout() -> float:
    try:
        return max(1.0, float(os.getenv("KAVACH_ASN_TIMEOUT_SEC", "5.0")))
    except ValueError:
        return 5.0


def get_asn_cache_ttl() -> int:
    try:
        return max(1, int(os.getenv("KAVACH_ASN_CACHE_TTL_SEC", "86400")))
    except ValueError:
        return 86400


def get_asn_provider_url() -> str:
    """Configurable ASN/network endpoint template supporting '{ip}' substitution."""
    return os.getenv(
        "KAVACH_ASN_ENDPOINT",
        "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}",
    ).strip()


def get_max_js_bytes() -> int:
    try:
        return max(4096, int(os.getenv("KAVACH_JS_MAX_BYTES", "102400")))
    except ValueError:
        return 102400


def get_max_openapi_bytes() -> int:
    try:
        return max(4096, int(os.getenv("KAVACH_OPENAPI_MAX_BYTES", "524288")))
    except ValueError:
        return 524288
