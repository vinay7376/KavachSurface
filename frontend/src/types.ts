export interface EvidenceRecord {
  evidence_id: string;
  asset_host: string;
  collector_source: string;
  observed_at: string;
  raw_proof: string;
  confidence: number;
  claim?: string;
  evidence_type?: string;
  source_url?: string;
  verification_status?: "Confirmed" | "Probable" | "Unknown / Requires Validation";
}

export interface RiskBreakdown {
  exposure: number;
  criticality: number;
  severity: number;
  exploitability: number;
  supply_chain_blast: number;
  confidence: number;
  total_score: number;
  formula_text: string;
}

export interface AssetRecord {
  asset_id: string;
  hostname: string;
  root_domain: string;
  asset_role: string;
  ip_addresses: string[];
  asn?: string;
  asn_org?: string;
  network_prefix?: string;
  asn_source?: string;
  asn_lookup_at?: string;
  cloud_provider?: string;
  cloud_evidence_status?: string;
  dns_provider?: string;
  cdn_waf?: string;
  email_security?: string;
  security_headers_grade?: string;
  missing_security_headers?: string[];
  tls_version?: string;
  tls_issuer?: string;
  tls_not_after?: string;
  tls_days_remaining?: number;
  tls_sans: string[];
  open_ports: number[];
  historical_urls_count: number;
  first_seen?: string;
  is_historical: boolean;
  environment: string;
  env_confidence: number;
  env_signals: string[];
  ai_env_rationale?: string;
  attribution_score: number;
  attribution_signals: Record<string, number>;
  is_shadow: boolean;
  is_exposed_non_prod: boolean;
  risk_score: number;
  risk_breakdown?: RiskBreakdown;
  evidence_ids: string[];
}

export interface ApiEndpointRecord {
  api_id: string;
  host: string;
  path: string;
  method: string;
  api_type: "REST" | "SOAP" | "GraphQL";
  version: string;
  auth_mechanism: string;
  is_documented: boolean;
  exposure: string;
  discovery_source: string;
  confidence: number;
  evidence_id: string;
}

export interface TechFinding {
  tech_id: string;
  host: string;
  product: string;
  vendor: string;
  version?: string;
  cpe: string;
  category: string;
  raw_evidence: string;
  confidence: number;
  verification_status?: string;
  evidence_id: string;
}

export interface CveFinding {
  finding_id: string;
  cve_id: string;
  host: string;
  cpe: string;
  cvss: number;
  epss: number;
  in_cisa_kev: boolean;
  applicability_state: string;
  confidence: number;
  rationale: string;
  ai_assisted: boolean;
  evidence_ids: string[];
}

export interface CnameValidationStep {
  step: string;
  status: string;
  detail: string;
}

export interface DependencyRecord {
  dep_id: string;
  name: string;
  dep_kind: string;
  version?: string;
  source_type: string;
  target_hosts: string[];
  sri_present?: boolean | null;
  cname_status?: string | null;
  cname_validation_chain: CnameValidationStep[];
  osv_cves: string[];
  risk_level: string;
  confidence: number;
  raw_proof: string;
  evidence_id: string;
}

export interface AttackPath {
  path_id: string;
  title: string;
  severity: string;
  nodes: string[];
  edges: { from: string; to: string; label: string }[];
  blast_radius_summary: string;
  ai_explanation: string;
  confidence: number;
}

export interface DriftEvent {
  event_id: string;
  change_type: string;
  target: string;
  previous_value?: string;
  current_value?: string;
  severity: string;
  detected_at: string;
  details: string;
}

export interface AiAblationMetrics {
  raw_nvd_candidates: number;
  rules_only_p0_p1: number;
  ai_triage_p0_p1: number;
  unknown_preserved: number;
  evidence_excluded: number;
  rules_only_fp_cut_pct: number;
  ai_hybrid_fp_cut_pct: number;
  ai_noise_reduction_delta_pct: number;
  llm_provider: string;
  ai_tasks_active: Array<{ task: string; mode: string; status: string }>;
}

export interface ScanSnapshot {
  snapshot_id: string;
  target_domain: string;
  mode: string;
  created_at: string;
  summary: Record<string, any>;
  assets: AssetRecord[];
  apis: ApiEndpointRecord[];
  technologies: TechFinding[];
  cves: CveFinding[];
  dependencies: DependencyRecord[];
  attack_paths: AttackPath[];
  graph: {
    nodes: Array<Record<string, any>>;
    edges: Array<{ source: string; target: string; relation: string }>;
  };
  evidence_store: Record<string, EvidenceRecord>;
  drift_events: DriftEvent[];
  ai_ablation?: AiAblationMetrics;
}

export interface SnapshotHistoryItem {
  snapshot_id: string;
  target_domain: string;
  mode: string;
  created_at: string;
  summary: Record<string, any>;
}

export interface SimulationResult {
  controls_applied: string[];
  before_max_risk: number;
  after_max_risk: number;
  before_avg_risk: number;
  after_avg_risk: number;
  avg_risk_reduction_pct: number;
  p0_mitigated: number;
  after_p0: number;
  paths_eliminated: number;
  after_paths: number;
  assets: Array<{
    hostname: string;
    environment: string;
    before_risk: number;
    after_risk: number;
    delta: number;
  }>;
}

export interface AllowlistEntry {
  domain: string;
  owner: string;
  mode: string;
  approved_by: string;
  created_at: string;
}

export interface UploadedSbomItem {
  id: number;
  target_host: string;
  filename: string;
  format: string;
  packages_count: number;
  uploaded_at: string;
}
