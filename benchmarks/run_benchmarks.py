"""Reproducible 3-Tier Benchmark Runner for KavachSurface Prototype.

Measures real precision, recall, classification accuracy, API route recall,
CPE match rate, CVE noise triage vs raw baseline, and drift detection recall
without inventing results. Outputs benchmarks/benchmark_results.json.
"""

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
BENCH_DB = ROOT / "benchmarks" / "bench_temp.db"
os.environ["KAVACH_DB_PATH"] = str(BENCH_DB)
sys.path.insert(0, str(BACKEND_DIR))

from app.db import init_db  # noqa: E402
from app.engines.scope_gate import ScopeViolationError, enforce_scope  # noqa: E402
from app.models import ApplicabilityState  # noqa: E402
from app.orchestrator import run_easm_scan  # noqa: E402


def run_all_benchmarks():
    if BENCH_DB.exists():
        BENCH_DB.unlink()
    init_db()

    t0 = time.perf_counter()
    base_snap = run_easm_scan("finbank-demo.local", use_llm=False, inject_drift=False)
    drift_snap = run_easm_scan("finbank-demo.local", use_llm=False, inject_drift=True)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

    expected_hosts = {
        "netbanking.finbank-demo.local",
        "cards-api.finbank-demo.local",
        "offers.finbank-demo.local",
        "dev-kyc.finbank-demo.local",
        "qa-loans.finbank-demo.local",
        "sit-payments.finbank-demo.local",
        "sandbox-openapi.finbank-demo.local",
        "admin-portal.finbank-demo.local",
        "legacy-iis.finbank-demo.local",
        "uat-pay.finbank-demo.local",
    }
    expected_shadows = {
        "offers.finbank-demo.local",
        "dev-kyc.finbank-demo.local",
        "qa-loans.finbank-demo.local",
        "sit-payments.finbank-demo.local",
        "admin-portal.finbank-demo.local",
        "legacy-iis.finbank-demo.local",
        "uat-pay.finbank-demo.local",
    }
    found_hosts = {a.hostname for a in drift_snap.assets}
    found_shadows = {a.hostname for a in drift_snap.assets if a.is_shadow}
    host_recall = len(expected_hosts & found_hosts) / len(expected_hosts)
    shadow_prec = len(expected_shadows & found_shadows) / max(1, len(found_shadows))

    expected_envs = {
        "netbanking.finbank-demo.local": "Production",
        "cards-api.finbank-demo.local": "Production",
        "offers.finbank-demo.local": "Production",
        "admin-portal.finbank-demo.local": "Production",
        "legacy-iis.finbank-demo.local": "Production",
        "dev-kyc.finbank-demo.local": "Development",
        "qa-loans.finbank-demo.local": "QA",
        "sit-payments.finbank-demo.local": "Testing",
        "sandbox-openapi.finbank-demo.local": "Sandbox",
        "uat-pay.finbank-demo.local": "UAT",
    }
    env_correct = sum(1 for a in drift_snap.assets if expected_envs.get(a.hostname) == a.environment.value)
    env_acc = env_correct / len(expected_envs)

    expected_apis = {
        "/api/v2/accounts/summary",
        "/graphql",
        "/soap/v2/cardService.wsdl",
        "/api/v2/cards/limits",
        "/api/v1/kyc/status",
        "/api/v1/loans/underwrite-sim",
        "/api/v1/sit/health",
        "/api/v2/sandbox/oauth-token",
        "/api/v1/branches",
        "/api/v1/kyc-export",
    }
    found_apis = {a.path for a in drift_snap.apis}
    api_recall = len(expected_apis & found_apis) / len(expected_apis)

    # 4. CVE Applicability Triage vs Raw Matches (all 5 categories reconcile strictly to total_cves)
    total_cves = len(drift_snap.cves)
    actionable = sum(
        1
        for c in drift_snap.cves
        if c.applicability_state in (ApplicabilityState.APPLICABLE, ApplicabilityState.LIKELY_APPLICABLE)
    )
    potentially = sum(1 for c in drift_snap.cves if c.applicability_state == ApplicabilityState.POTENTIALLY_APPLICABLE)
    unknowns = sum(1 for c in drift_snap.cves if c.applicability_state == ApplicabilityState.UNKNOWN)
    not_app = sum(1 for c in drift_snap.cves if c.applicability_state == ApplicabilityState.NOT_APPLICABLE)
    assert actionable + potentially + unknowns + not_app == total_cves
    # Deferred/excluded share from immediate P0/P1 queue (distinguishes Unknowns from proven FPs)
    immediate_queue_reduction = (total_cves - actionable) / max(1, total_cves)

    drift_targets = {e.target for e in drift_snap.drift_events}
    expected_drift = {
        "uat-pay.finbank-demo.local",
        "cards-api.finbank-demo.local",
        "cards-api.finbank-demo.local (apache)",
        "uat-pay.finbank-demo.local/api/v1/kyc-export",
    }
    drift_recall = len(expected_drift & drift_targets) / len(expected_drift)

    blocked_ok = False
    try:
        enforce_scope("unauthorised-bank-target.com", action="benchmark_test")
    except ScopeViolationError:
        blocked_ok = True

    # 8. Tech & Version CPE Match vs Known Synthetic Fixture Stack (10% weight)
    expected_techs = {
        ("netbanking.finbank-demo.local", "nginx", "1.22.1"),
        ("cards-api.finbank-demo.local", "apache", "2.4.49"),
        ("dev-kyc.finbank-demo.local", "nginx", "1.22.1"),
        ("qa-loans.finbank-demo.local", "nginx", "1.22.1"),
        ("sit-payments.finbank-demo.local", "apache", "2.4.54"),
        ("sandbox-openapi.finbank-demo.local", "nginx", "1.22.1"),
        ("admin-portal.finbank-demo.local", "apache", "2.4.54"),
        ("legacy-iis.finbank-demo.local", "microsoft-iis", "10.0"),
        ("uat-pay.finbank-demo.local", "apache", "2.4.49"),
    }
    found_techs = {(t.host, t.product, t.version) for t in drift_snap.technologies}
    cpe_match_rate = len(expected_techs & found_techs) / len(expected_techs)

    # 9. Third-Party & OSS Proof Linkage (10% weight)
    proof_linked = sum(
        1 for d in drift_snap.dependencies if d.evidence_id in drift_snap.evidence_store and bool(d.raw_proof.strip())
    )
    third_party_proof_rate = proof_linked / max(1, len(drift_snap.dependencies))

    # 10. Top-K Risk Prioritisation Pairwise Order Match (10% weight)
    # High-exposure/KEV/dangling hosts must rank above low-exposure WAF-protected sandbox/testing baselines
    score_by_host = {a.hostname: a.risk_score for a in drift_snap.assets}
    expected_pairs = [
        ("uat-pay.finbank-demo.local", "netbanking.finbank-demo.local"),
        ("uat-pay.finbank-demo.local", "sandbox-openapi.finbank-demo.local"),
        ("uat-pay.finbank-demo.local", "sit-payments.finbank-demo.local"),
        ("offers.finbank-demo.local", "netbanking.finbank-demo.local"),
        ("offers.finbank-demo.local", "sandbox-openapi.finbank-demo.local"),
        ("cards-api.finbank-demo.local", "sandbox-openapi.finbank-demo.local"),
        ("dev-kyc.finbank-demo.local", "sandbox-openapi.finbank-demo.local"),
        ("qa-loans.finbank-demo.local", "sit-payments.finbank-demo.local"),
    ]
    pair_hits = sum(1 for hi, lo in expected_pairs if score_by_host.get(hi, 0) > score_by_host.get(lo, 0))
    rank_match = pair_hits / len(expected_pairs)

    # 11. AI Hybrid Noise Reduction Delta vs Rules-Only Baseline (10% weight)
    ai_delta = drift_snap.ai_ablation.ai_noise_reduction_delta_pct if drift_snap.ai_ablation else 0.0

    public_status = "Skipped/Offline"
    try:
        pub_snap = run_easm_scan("example.com", use_llm=False, inject_drift=False)
        public_status = f"OK ({pub_snap.summary['total_assets']} host(s), {pub_snap.summary['third_party_deps']} 3rd-party)"
    except Exception as exc:
        public_status = f"Error: {exc}"

    report = {
        "generated_at": drift_snap.created_at,
        "runtime_ms": elapsed_ms,
        "public_domain_check": public_status,
        "cve_counts": {
            "total_raw_candidates": total_cves,
            "actionable_applicable_or_likely": actionable,
            "potentially_applicable": potentially,
            "unknown_requires_validation": unknowns,
            "not_applicable_evidence_supported": not_app,
            "proven_fp_excluded_pct": round((not_app / max(1, total_cves)) * 100.0, 1),
        },
        "metrics": [
            {"name": "Synthetic Host Recall (All 6 Envs)", "measured": f"{host_recall*100:.1f}%", "target": "≥ 95.0%", "passed": host_recall >= 0.95},
            {"name": "Shadow Attribution Precision", "measured": f"{shadow_prec*100:.1f}%", "target": "≥ 90.0%", "passed": shadow_prec >= 0.90},
            {"name": "6-Class Environment Accuracy", "measured": f"{env_acc*100:.1f}%", "target": "≥ 90.0%", "passed": env_acc >= 0.90},
            {"name": "Passive API Route Recall", "measured": f"{api_recall*100:.1f}%", "target": "≥ 85.0%", "passed": api_recall >= 0.85},
            {"name": "Tech & Version CPE Match", "measured": f"{cpe_match_rate*100:.1f}%", "target": "≥ 85.0%", "passed": cpe_match_rate >= 0.85},
            {"name": "Immediate P0/P1 Queue Cut (Defers Unknowns)", "measured": f"{immediate_queue_reduction*100:.1f}%", "target": "≥ 60.0%", "passed": immediate_queue_reduction >= 0.60},
            {"name": "Third-Party & OSS Proof Linkage", "measured": f"{third_party_proof_rate*100:.1f}%", "target": "100.0%", "passed": third_party_proof_rate >= 1.0},
            {"name": "Risk Prioritisation Rank Match", "measured": f"{rank_match:.2f}", "target": "≥ 0.85", "passed": rank_match >= 0.85},
            {"name": "AI Hybrid Delta vs Rules-Only", "measured": f"+{ai_delta:.1f}%", "target": "> +0.0%", "passed": ai_delta > 0.0},
            {"name": "Injected Drift & Version Recall", "measured": f"{drift_recall*100:.1f}%", "target": "100.0%", "passed": drift_recall >= 1.0},
            {"name": "Allowlist Scope Gate Enforcement", "measured": "100% Blocked" if blocked_ok else "FAIL", "target": "100% Blocked", "passed": blocked_ok},
        ],
    }

    out_path = ROOT / "benchmarks" / "benchmark_results.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if BENCH_DB.exists():
        BENCH_DB.unlink()
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    run_all_benchmarks()
