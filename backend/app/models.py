"""Pydantic v2 domain models for KavachSurface EASM & Supply-Chain Intelligence."""

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class EnvironmentClass(str, Enum):
    PRODUCTION = "Production"
    UAT = "UAT"
    QA = "QA"
    DEVELOPMENT = "Development"
    TESTING = "Testing"
    SANDBOX = "Sandbox"


class ApplicabilityState(str, Enum):
    APPLICABLE = "Applicable"
    LIKELY_APPLICABLE = "Likely Applicable"
    POTENTIALLY_APPLICABLE = "Potentially Applicable"
    NOT_APPLICABLE = "Not Applicable — Evidence Supported"
    UNKNOWN = "Unknown / Requires Validation"


class ApiType(str, Enum):
    REST = "REST"
    SOAP = "SOAP"
    GRAPHQL = "GraphQL"


class DependencyKind(str, Enum):
    CLOUD = "Cloud"
    CDN = "CDN"
    PAYMENT = "Payment"
    CRM_HR = "CRM/HR"
    ANALYTICS = "Analytics"
    EXTERNAL_API = "External API"
    OSS = "OSS Package"


class VerificationStatus(str, Enum):
    CONFIRMED = "Confirmed"
    PROBABLE = "Probable"
    UNKNOWN = "Unknown / Requires Validation"


class EvidenceRecord(BaseModel):
    evidence_id: str
    asset_host: str
    collector_source: str
    observed_at: str
    raw_proof: str
    confidence: float = Field(ge=0.0, le=1.0)
    claim: Optional[str] = None
    evidence_type: Optional[str] = None
    source_url: Optional[str] = None
    verification_status: VerificationStatus = VerificationStatus.CONFIRMED


class RiskBreakdown(BaseModel):
    exposure: float
    criticality: float
    severity: float
    exploitability: float
    supply_chain_blast: float
    confidence: float
    total_score: float
    formula_text: str


class AssetRecord(BaseModel):
    asset_id: str
    hostname: str
    root_domain: str
    asset_role: str = "Public Website"
    ip_addresses: List[str] = Field(default_factory=list)
    asn: Optional[str] = None
    asn_org: Optional[str] = None
    network_prefix: Optional[str] = None
    asn_source: Optional[str] = None
    asn_lookup_at: Optional[str] = None
    cloud_provider: Optional[str] = None
    cloud_evidence_status: Optional[str] = None
    dns_provider: Optional[str] = None
    cdn_waf: Optional[str] = None
    email_security: Optional[str] = None
    security_headers_grade: Optional[str] = None
    missing_security_headers: List[str] = Field(default_factory=list)
    tls_version: Optional[str] = None
    tls_issuer: Optional[str] = None
    tls_not_after: Optional[str] = None
    tls_days_remaining: Optional[int] = None
    tls_sans: List[str] = Field(default_factory=list)
    open_ports: List[int] = Field(default_factory=list)
    historical_urls_count: int = 0
    first_seen: Optional[str] = None
    is_historical: bool = False
    environment: EnvironmentClass = EnvironmentClass.PRODUCTION
    env_confidence: float = 0.8
    env_signals: List[str] = Field(default_factory=list)
    ai_env_rationale: Optional[str] = None
    attribution_score: float = 0.0
    attribution_signals: Dict[str, float] = Field(default_factory=dict)
    is_shadow: bool = False
    is_exposed_non_prod: bool = False
    risk_score: float = 0.0
    risk_breakdown: Optional[RiskBreakdown] = None
    evidence_ids: List[str] = Field(default_factory=list)


class ApiEndpointRecord(BaseModel):
    api_id: str
    host: str
    path: str
    method: str = "GET"
    api_type: ApiType = ApiType.REST
    version: str = "v1"
    auth_mechanism: str = "Unknown"
    is_documented: bool = False
    exposure: str = "Public"
    discovery_source: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_id: str


class TechFinding(BaseModel):
    tech_id: str
    host: str
    product: str
    vendor: str
    version: Optional[str] = None
    cpe: str
    category: str
    raw_evidence: str
    confidence: float = Field(ge=0.0, le=1.0)
    verification_status: VerificationStatus = VerificationStatus.CONFIRMED
    evidence_id: str


class CveFinding(BaseModel):
    finding_id: str
    cve_id: str
    host: str
    cpe: str
    cvss: float = 0.0
    epss: float = 0.0
    in_cisa_kev: bool = False
    applicability_state: ApplicabilityState
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str
    ai_assisted: bool = True
    evidence_ids: List[str] = Field(default_factory=list)


class CnameValidationStep(BaseModel):
    step: str
    status: str
    detail: str


class DependencyRecord(BaseModel):
    dep_id: str
    name: str
    dep_kind: DependencyKind
    version: Optional[str] = None
    source_type: str  # CNAME, SPF_TXT, CSP, DOM_SCRIPT, CycloneDX, SPDX, Manifest
    target_hosts: List[str] = Field(default_factory=list)
    sri_present: Optional[bool] = None
    cname_status: Optional[str] = None
    cname_validation_chain: List[CnameValidationStep] = Field(default_factory=list)
    osv_cves: List[str] = Field(default_factory=list)
    risk_level: str = "Medium"
    confidence: float = Field(ge=0.0, le=1.0)
    raw_proof: str
    evidence_id: str


class AttackPath(BaseModel):
    path_id: str
    title: str
    severity: str
    nodes: List[str]
    edges: List[Dict[str, str]]
    blast_radius_summary: str
    ai_explanation: str
    confidence: float = Field(ge=0.0, le=1.0)


class DriftEvent(BaseModel):
    event_id: str
    change_type: str
    target: str
    previous_value: Optional[str] = None
    current_value: Optional[str] = None
    severity: str
    detected_at: str
    details: str


class AiAblationMetrics(BaseModel):
    raw_nvd_candidates: int
    rules_only_p0_p1: int
    ai_triage_p0_p1: int
    unknown_preserved: int
    evidence_excluded: int
    rules_only_fp_cut_pct: float
    ai_hybrid_fp_cut_pct: float
    ai_noise_reduction_delta_pct: float
    llm_provider: str
    ai_tasks_active: List[Dict[str, str]] = Field(default_factory=list)


class ScanSnapshot(BaseModel):
    snapshot_id: str
    target_domain: str
    mode: str
    created_at: str
    summary: Dict[str, Any]
    assets: List[AssetRecord]
    apis: List[ApiEndpointRecord]
    technologies: List[TechFinding]
    cves: List[CveFinding]
    dependencies: List[DependencyRecord]
    attack_paths: List[AttackPath]
    graph: Dict[str, Any]
    evidence_store: Dict[str, EvidenceRecord]
    drift_events: List[DriftEvent] = Field(default_factory=list)
    ai_ablation: Optional[AiAblationMetrics] = None


class ScanRequest(BaseModel):
    target_domain: str = "finbank-demo.local"
    use_llm: bool = True
    inject_drift: bool = False


class AllowlistAddRequest(BaseModel):
    domain: str
    owner: str = "Authorised Test Target"
    mode: str = "passive"
    approved_by: str = "SOC Lead"


class SimulationRequest(BaseModel):
    target_domain: str = "finbank-demo.local"
    controls: List[str] = Field(default_factory=list)


class PassiveCollectionRequest(BaseModel):
    """Request to run passive-only discovery on an authorised domain without full EASM scan."""
    target_domain: str
    include_openapi: bool = True
    include_tls: bool = True
    include_wayback: bool = True
    max_hosts: int = 6
