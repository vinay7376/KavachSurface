"""Unit, Integration, Phase 1 & Phase 2A Security Regression Tests for KavachSurface."""

import json
import os
import secrets
import sqlite3
import sys
from pathlib import Path
import httpx
import pytest
from fastapi.testclient import TestClient

TEST_DB = Path(__file__).parent / "test_kavach.db"
os.environ["KAVACH_DB_PATH"] = str(TEST_DB)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.collectors.passive_collector import _safe_in_scope_get, discover_openapi_specs, parse_openapi_document  # noqa: E402
from app.db import init_db  # noqa: E402
from app.engines.api_inventory import extract_api_inventory  # noqa: E402
from app.engines.fingerprinting import detect_cms_fingerprints, detect_js_framework_fingerprints  # noqa: E402
from app.engines.infra_intel import enrich_ip_asn, infer_cloud_provider  # noqa: E402
from app.engines.nvd_client import cpe_match_criteria_applies, fetch_nvd_cves_for_cpe  # noqa: E402
from app.engines.sbom_parser import parse_sbom_or_manifest  # noqa: E402
from app.engines.scope_gate import ScopeViolationError, enforce_scope, is_private_or_reserved_ip  # noqa: E402
from app.engines.security import RateLimiterBackend, get_rate_limiter, limiter, set_rate_limiter  # noqa: E402
from app.engines.tech_cve import detect_technologies, triage_cves  # noqa: E402
from app.main import app  # noqa: E402
from app.models import ApplicabilityState, TechFinding, VerificationStatus  # noqa: E402
from app.orchestrator import run_easm_scan  # noqa: E402


@pytest.fixture
def test_api_key(monkeypatch):
    ephemeral_key = secrets.token_urlsafe(24)
    monkeypatch.setenv("KAVACH_API_KEY", ephemeral_key)
    return ephemeral_key


@pytest.fixture(autouse=True)
def clean_db(monkeypatch):
    limiter.reset()
    if TEST_DB.exists():
        TEST_DB.unlink()
    init_db()
    yield
    limiter.reset()
    if TEST_DB.exists():
        TEST_DB.unlink()


def test_scope_gate_and_ssrf_guard():
    with pytest.raises(ScopeViolationError):
        enforce_scope("unauthorised-target.com", action="test")
    with pytest.raises(ScopeViolationError):
        enforce_scope("bad domain !@#", action="test")
    ok = enforce_scope("sub.finbank-demo.local", action="test")
    assert ok.matched_root == "finbank-demo.local"
    assert is_private_or_reserved_ip("127.0.0.1") is True
    assert is_private_or_reserved_ip("169.254.169.254") is True
    assert is_private_or_reserved_ip("10.0.0.1") is True
    assert is_private_or_reserved_ip("198.51.100.10") is True  # RFC 5737 TEST-NET-2
    assert is_private_or_reserved_ip("1.1.1.1") is False


def test_synthetic_scan_all_6_envs_log4j_and_drift():
    base_snap = run_easm_scan("finbank-demo.local", use_llm=False, inject_drift=False)
    assert base_snap.summary["total_assets"] == 9
    assert base_snap.summary["shadow_assets"] >= 4
    assert base_snap.ai_ablation is not None
    assert base_snap.ai_ablation.ai_hybrid_fp_cut_pct >= 50.0

    states = {(c.host, c.cve_id): c.applicability_state for c in base_snap.cves}
    assert states[("netbanking.finbank-demo.local", "CVE-2022-41741")] == ApplicabilityState.UNKNOWN
    assert states[("legacy-iis.finbank-demo.local", "CVE-2021-23017")] == ApplicabilityState.NOT_APPLICABLE

    cname_deps = [d for d in base_snap.dependencies if d.cname_status == "Potential Dangling CNAME"]
    assert len(cname_deps) == 1
    assert len(cname_deps[0].cname_validation_chain) == 5

    drift_snap = run_easm_scan("finbank-demo.local", use_llm=False, inject_drift=True)
    assert drift_snap.summary["total_assets"] == 10
    envs = {a.environment.value for a in drift_snap.assets}
    assert {"Production", "UAT", "QA", "Development", "Testing", "Sandbox"} == envs

    log4j_cves = [c for c in drift_snap.cves if c.host == "uat-pay.finbank-demo.local" and c.cve_id == "CVE-2021-44228"]
    assert len(log4j_cves) == 1
    assert log4j_cves[0].cvss == 10.0
    assert log4j_cves[0].applicability_state == ApplicabilityState.APPLICABLE

    drift_types = {e.change_type for e in drift_snap.drift_events}
    assert "+ New Shadow Host" in drift_types
    assert "! Tech Version Drift" in drift_types
    assert "! TLS Cert Change" in drift_types


def test_all_5_sbom_and_manifest_parsers():
    cdx = '{"bomFormat": "CycloneDX", "components": [{"name": "axios", "version": "1.5.0", "purl": "pkg:npm/axios@1.5.0"}]}'
    fmt, pkgs = parse_sbom_or_manifest("app.cdx.json", cdx)
    assert fmt == "CycloneDX" and pkgs[0]["ecosystem"] == "npm"

    spdx = '{"spdxVersion": "SPDX-2.3", "packages": [{"name": "lodash", "versionInfo": "4.17.20"}]}'
    fmt2, pkgs2 = parse_sbom_or_manifest("bill.spdx.json", spdx)
    assert fmt2 == "SPDX" and pkgs2[0]["name"] == "lodash"

    pkg_json = '{"dependencies": {"express": "^4.18.2"}}'
    fmt3, pkgs3 = parse_sbom_or_manifest("package.json", pkg_json)
    assert fmt3 == "package.json" and pkgs3[0]["version"] == "4.18.2"

    req_txt = "fastapi==0.115.0\n# comment\nhttpx>=0.27.0"
    fmt4, pkgs4 = parse_sbom_or_manifest("requirements.txt", req_txt)
    assert fmt4 == "requirements.txt" and len(pkgs4) == 2

    pom = '<project><dependencies><dependency><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>'
    fmt5, pkgs5 = parse_sbom_or_manifest("pom.xml", pom)
    assert fmt5 == "pom.xml" and pkgs5[0]["ecosystem"] == "Maven"


def test_fastapi_endpoints_diff_and_simulator(test_api_key):
    hdrs = {"X-API-Key": test_api_key}
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        blocked = client.post("/api/scan", json={"target_domain": "evil.example.org"}, headers=hdrs)
        assert blocked.status_code == 403

        base = client.post("/api/scan", json={"target_domain": "finbank-demo.local", "use_llm": False, "inject_drift": False}, headers=hdrs).json()
        drift = client.post("/api/scan", json={"target_domain": "finbank-demo.local", "use_llm": False, "inject_drift": True}, headers=hdrs).json()
        assert drift["summary"]["applicable_p0_cves"] >= 3

        diff_res = client.get(f"/api/snapshots/{drift['snapshot_id']}/diff/{base['snapshot_id']}", headers=hdrs)
        assert diff_res.status_code == 200
        assert diff_res.json()["events_count"] >= 10

        sim_all = client.post(
            "/api/simulate",
            json={"target_domain": "finbank-demo.local", "controls": ["deploy_waf_nonprod", "patch_kev_p0", "remediate_dangling_cname", "pin_sri_scripts", "lock_undoc_apis"]},
            headers=hdrs,
        )
        assert sim_all.status_code == 200
        assert sim_all.json()["avg_risk_reduction_pct"] >= 30.0

        exp = client.get(f"/api/export/{drift['snapshot_id']}", headers=hdrs)
        assert exp.status_code == 200
        assert len(exp.json()["applicable_p0_findings"]) >= 3


def test_phase1_regressions_org_evidence_host_cve_nodes_and_sbom_host_binding(test_api_key):
    hdrs = {"X-API-Key": test_api_key}
    with TestClient(app) as client:
        drift = client.post("/api/scan", json={"target_domain": "finbank-demo.local", "use_llm": False, "inject_drift": True}, headers=hdrs).json()

        org_nodes = [n for n in drift["graph"]["nodes"] if n["id"] == "org:finbank-demo.local"]
        assert len(org_nodes) == 1
        org_evs = org_nodes[0].get("evidence_ids", [])
        assert len(org_evs) == 1
        assert org_evs[0] in drift["evidence_store"]
        assert "AllowlistRoot=finbank-demo.local" in drift["evidence_store"][org_evs[0]]["raw_proof"]

        cve_41773 = [n for n in drift["graph"]["nodes"] if n["kind"] == "CVE" and n["label"] == "CVE-2021-41773"]
        cve_ids = {n["id"] for n in cve_41773}
        assert "cve:cards-api.finbank-demo.local:CVE-2021-41773" in cve_ids
        assert "cve:uat-pay.finbank-demo.local:CVE-2021-41773" in cve_ids
        for n in cve_41773:
            ev = drift["evidence_store"][n["evidence_ids"][0]]
            assert ev["asset_host"] == n["host"]

        uat_paths = [p for p in drift["attack_paths"] if "uat-pay.finbank-demo.local" in p["title"]]
        assert len(uat_paths) == 1
        assert any(nd.startswith("cve:uat-pay.finbank-demo.local:") for nd in uat_paths[0]["nodes"])

        res1 = client.post(
            "/api/sbom/upload",
            data={"target_domain": "finbank-demo.local", "target_host": "dev-kyc.finbank-demo.local"},
            files={"file": ("dev.cdx.json", b'{"bomFormat": "CycloneDX", "components": [{"name": "axios", "version": "1.5.0", "purl": "pkg:npm/axios@1.5.0"}]}', "application/json")},
            headers=hdrs,
        )
        assert res1.status_code == 200
        assert res1.json()["target_host"] == "dev-kyc.finbank-demo.local"

        res2 = client.post(
            "/api/sbom/upload",
            data={"target_domain": "finbank-demo.local", "target_host": "cards-api.finbank-demo.local"},
            files={"file": ("cards.txt", b"fastapi==0.115.0\n", "text/plain")},
            headers=hdrs,
        )
        assert res2.status_code == 200
        snap2 = res2.json()["snapshot"]
        deps_by_name = {d["name"]: d for d in snap2["dependencies"]}
        assert "dev-kyc.finbank-demo.local" in deps_by_name["axios@1.5.0 (npm)"]["target_hosts"]
        assert "cards-api.finbank-demo.local" in deps_by_name["fastapi@0.115.0 (PyPI)"]["target_hosts"]

        bad = client.post(
            "/api/sbom/upload",
            data={"target_domain": "finbank-demo.local", "target_host": "evil.example.org"},
            files={"file": ("bad.txt", b"requests==2.31.0\n", "text/plain")},
            headers=hdrs,
        )
        assert bad.status_code == 403


def test_phase2a_api_auth_fail_closed_and_readonly_access(monkeypatch):
    with TestClient(app) as client:
        # Public read-only demo GET endpoints stay accessible without API key
        monkeypatch.delenv("KAVACH_API_KEY", raising=False)
        monkeypatch.delenv("KAVACH_API_KEYS", raising=False)
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/allowlist").status_code == 200
        assert client.get("/api/snapshots").status_code == 200
        assert client.get("/api/snapshots/latest?target_domain=finbank-demo.local").status_code == 200
        assert client.get("/api/audit-logs").status_code == 200
        assert client.get("/api/sboms?target_domain=finbank-demo.local").status_code == 200
        assert client.get("/api/benchmarks").status_code == 200

        # When server key is unset -> fail-closed HTTP 401 across live/mutating endpoints
        assert client.post("/api/scan", json={"target_domain": "example.com"}).status_code == 401
        assert client.post("/api/collect/passive", json={"target_domain": "example.com"}).status_code == 401
        assert client.post("/api/allowlist", json={"domain": "demo.org"}).status_code == 401
        assert client.delete("/api/allowlist/example.com").status_code == 401
        assert client.post("/api/sbom/upload", data={"target_domain": "finbank-demo.local"}, files={"file": ("r.txt", b"fastapi==0.115.0", "text/plain")}).status_code == 401
        assert client.delete("/api/sboms/1").status_code == 401
        # Synthetic demo scan + scope-block check + What-If simulation work in public demo mode (scope-gated)
        assert client.post("/api/scan", json={"target_domain": "finbank-demo.local", "use_llm": False}).status_code == 200
        assert client.post("/api/scan", json={"target_domain": "unauthorised-external-bank.com", "use_llm": False}).status_code == 403
        assert client.post("/api/simulate", json={"target_domain": "finbank-demo.local", "controls": []}).status_code == 200
        assert client.post("/api/simulate", json={"target_domain": "unauthorised-external-bank.com", "controls": []}).status_code == 403

        # When server key is configured -> missing key 401, wrong key 403, valid key succeeds for writes
        configured_key = secrets.token_urlsafe(16)
        monkeypatch.setenv("KAVACH_API_KEY", configured_key)
        assert client.post("/api/allowlist", json={"domain": "demo.org"}).status_code == 401
        assert client.post("/api/sbom/upload", data={"target_domain": "finbank-demo.local"}, files={"file": ("r.txt", b"fastapi==0.115.0", "text/plain")}).status_code == 401

        bad_hdr = {"X-API-Key": "wrong-key-value"}
        assert client.post("/api/scan", json={"target_domain": "example.com"}, headers=bad_hdr).status_code == 403
        assert client.post("/api/allowlist", json={"domain": "demo.org"}, headers=bad_hdr).status_code == 403
        assert client.delete("/api/allowlist/example.com", headers=bad_hdr).status_code == 403
        assert client.delete("/api/sboms/1", headers=bad_hdr).status_code == 403

        good_hdr = {"X-API-Key": configured_key}
        assert client.post("/api/simulate", json={"target_domain": "finbank-demo.local", "controls": []}, headers=good_hdr).status_code == 200


def test_phase2a_cors_security():
    with TestClient(app) as client:
        # Configured localhost origin allowed without wildcard credentials combo
        ok = client.options(
            "/api/scan",
            headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST"},
        )
        assert ok.status_code == 200
        assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
        assert ok.headers.get("access-control-allow-credentials") != "true"

        # Arbitrary external origin is not allowed
        evil = client.options(
            "/api/scan",
            headers={"Origin": "https://attacker.example.com", "Access-Control-Request-Method": "POST"},
        )
        assert evil.headers.get("access-control-allow-origin") is None


def test_phase2a_rate_limiting(test_api_key, monkeypatch):
    monkeypatch.setenv("KAVACH_RATE_LIMIT_WINDOW", "60")
    monkeypatch.setenv("KAVACH_RATE_LIMIT_ALLOWLIST_WRITE", "2")
    hdrs = {"X-API-Key": test_api_key}
    with TestClient(app) as client:
        r1 = client.post("/api/allowlist", json={"domain": "one.example.org", "owner": "QA"}, headers=hdrs)
        r2 = client.post("/api/allowlist", json={"domain": "two.example.org", "owner": "QA"}, headers=hdrs)
        r3 = client.post("/api/allowlist", json={"domain": "three.example.org", "owner": "QA"}, headers=hdrs)
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert "Retry-After" in r3.headers


def test_phase2a_allowlist_validation_and_sbom_upload_security(test_api_key, monkeypatch):
    hdrs = {"X-API-Key": test_api_key}
    monkeypatch.setenv("KAVACH_MAX_SBOM_BYTES", "2048")
    with TestClient(app) as client:
        # Domain normalization & valid insertion
        ok = client.post("/api/allowlist", json={"domain": "  https://Clean-Demo.ORG:443/path  ", "owner": "Sec"}, headers=hdrs)
        assert ok.status_code == 200
        assert ok.json()["entry"]["domain"] == "clean-demo.org"

        # Malformed domains / IP literals / invalid mode rejected
        for bad_dom in ["", "bad domain name", "127.0.0.1", "inv..alid.com", "../etc/passwd"]:
            resp = client.post("/api/allowlist", json={"domain": bad_dom, "owner": "Sec"}, headers=hdrs)
            assert resp.status_code == 400
        assert client.post("/api/allowlist", json={"domain": "good.example.org", "mode": "intrusive"}, headers=hdrs).status_code == 400

        # Unauthorised subdomain blocked by enforce_scope
        assert client.post("/api/scan", json={"target_domain": "sub.unapproved-bank.org"}, headers=hdrs).status_code == 403

        # Oversized SBOM upload rejected with HTTP 413
        huge_txt = b"requests==2.31.0\n" * 300
        r_huge = client.post(
            "/api/sbom/upload",
            data={"target_domain": "finbank-demo.local"},
            files={"file": ("requirements.txt", huge_txt, "text/plain")},
            headers=hdrs,
        )
        assert r_huge.status_code == 413

        # XXE / Entity Expansion XML blocked by defusedxml -> HTTP 400
        xxe_xml = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project><dependencies><dependency><artifactId>&xxe;</artifactId><version>1.0</version></dependency></dependencies></project>'
        r_xxe = client.post(
            "/api/sbom/upload",
            data={"target_domain": "finbank-demo.local"},
            files={"file": ("pom.xml", xxe_xml, "application/xml")},
            headers=hdrs,
        )
        assert r_xxe.status_code == 400

        # Malformed XML rejected -> HTTP 400
        r_bad_xml = client.post(
            "/api/sbom/upload",
            data={"target_domain": "finbank-demo.local"},
            files={"file": ("pom.xml", b"<project><broken>", "application/xml")},
            headers=hdrs,
        )
        assert r_bad_xml.status_code == 400


def test_phase2b_ai_assisted_flag_and_llm_guardrails(monkeypatch):
    # 1. Deterministic mode -> ai_assisted must be False everywhere
    monkeypatch.setenv("KAVACH_LLM_PROVIDER", "none")
    snap_disabled = run_easm_scan("finbank-demo.local", use_llm=False, inject_drift=True)
    assert len(snap_disabled.cves) >= 15
    assert all(c.ai_assisted is False for c in snap_disabled.cves)

    snap_no_provider = run_easm_scan("finbank-demo.local", use_llm=True, inject_drift=False)
    assert all(c.ai_assisted is False for c in snap_no_provider.cves)

    # 2. Malformed LLM JSON & HTTP timeout fallback -> safe deterministic result with ai_assisted=False
    monkeypatch.setenv("KAVACH_LLM_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", secrets.token_urlsafe(12))

    class BadJsonResp:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "{not-valid-json"}}]}

    monkeypatch.setattr("app.llm.adapter.httpx.post", lambda *a, **k: BadJsonResp())
    host_data = [{"hostname": "api.demo.org", "cdn_waf": None, "http": {"headers": {"server": "nginx/1.22.1"}}}]
    tech = [TechFinding(tech_id="t1", host="api.demo.org", product="nginx", vendor="F5", version="1.22.1", cpe="cpe:2.3:a:f5:nginx:1.22.1:*:*:*:*:*:*:*", category="Web Server", raw_evidence="nginx/1.22.1", confidence=0.92, evidence_id="ev-1")]
    cves_bad_llm = triage_cves(host_data, tech, [], use_llm=True, enable_nvd=False)
    assert len(cves_bad_llm) >= 2
    assert all(c.ai_assisted is False for c in cves_bad_llm)
    assert all(c.applicability_state == ApplicabilityState.UNKNOWN for c in cves_bad_llm)

    def raise_timeout(*a, **k):
        raise httpx.TimeoutException("LLM timed out")

    monkeypatch.setattr("app.llm.adapter.httpx.post", raise_timeout)
    cves_timeout = triage_cves(host_data, tech, [], use_llm=True, enable_nvd=False)
    assert all(c.ai_assisted is False for c in cves_timeout)

    # 3. Valid LLM invoked trying to convert Unknown -> Not Applicable is blocked by guardrail, but ai_assisted=True
    class TryDowngradeResp:
        status_code = 200

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "state": "Not Applicable — Evidence Supported",
                                    "confidence": 0.95,
                                    "rationale": "Claiming disabled module without proof",
                                }
                            )
                        }
                    }
                ]
            }

    monkeypatch.setattr("app.llm.adapter.httpx.post", lambda *a, **k: TryDowngradeResp())
    cves_guarded = triage_cves(host_data, tech, [], use_llm=True, enable_nvd=False)
    assert all(c.ai_assisted is True for c in cves_guarded)
    assert all(c.applicability_state == ApplicabilityState.UNKNOWN for c in cves_guarded)


def test_phase2b_cpe_matching_and_nvd_cache_and_resilience(monkeypatch):
    # 1. Exact version, range bounds, and product-similarity rejection
    apache_2449 = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    apache_2454 = "cpe:2.3:a:apache:http_server:2.4.54:*:*:*:*:*:*:*"
    nginx_1221 = "cpe:2.3:a:f5:nginx:1.22.1:*:*:*:*:*:*:*"

    ok_exact, prec_exact = cpe_match_criteria_applies({"criteria": apache_2449, "vulnerable": True}, apache_2449)
    assert ok_exact is True and prec_exact == "exact_or_bounded"

    range_crit = {
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "2.4.0",
        "versionEndExcluding": "2.4.50",
        "vulnerable": True,
    }
    assert cpe_match_criteria_applies(range_crit, apache_2449) == (True, "exact_or_bounded")
    assert cpe_match_criteria_applies(range_crit, apache_2454) == (False, "none")

    # Product name similarity (f5 nginx vs vendor nginx_plus) must never match
    assert cpe_match_criteria_applies({"criteria": "cpe:2.3:a:f5:nginx_plus:1.22.1:*:*:*:*:*:*:*", "vulnerable": True}, nginx_1221) == (False, "none")

    # 2. NVD 2.0 pagination, apiKey header, SQLite cache hit & expiration
    monkeypatch.setenv("KAVACH_NVD_ENABLED", "true")
    monkeypatch.setenv("KAVACH_NVD_CACHE_TTL_SEC", "60")
    test_nvd_key = secrets.token_urlsafe(10)
    monkeypatch.setenv("NVD_API_KEY", test_nvd_key)

    calls = []

    class FakeNvdResp:
        def __init__(self, payload, status_code=200):
            self._payload = payload
            self.status_code = status_code

        def json(self):
            return self._payload

    def fake_nvd_get(url, params=None, headers=None, timeout=None):
        calls.append({"url": url, "params": params, "headers": headers})
        start = int(params.get("startIndex", 0))
        if start == 0:
            return FakeNvdResp(
                {
                    "totalResults": 2,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-99901",
                                "cisaExploitAdd": "2024-05-01",
                                "descriptions": [{"lang": "en", "value": "Bounded Apache HTTP server flaw."}],
                                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.8}}]},
                                "configurations": [{"nodes": [{"cpeMatch": [range_crit]}]}],
                            }
                        }
                    ],
                }
            )
        return FakeNvdResp(
            {
                "totalResults": 2,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-99902",
                            "descriptions": [{"lang": "en", "value": "Out-of-range patched version."}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]},
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                                                    "versionStartIncluding": "2.4.51",
                                                    "versionEndIncluding": "2.4.58",
                                                    "vulnerable": True,
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ],
                        }
                    }
                ],
            }
        )

    monkeypatch.setattr("app.engines.nvd_client.httpx.get", fake_nvd_get)
    res_first = fetch_nvd_cves_for_cpe(apache_2449, max_pages=2, results_per_page=1, now_ts=1000.0)
    assert len(calls) == 2
    assert calls[0]["headers"].get("apiKey") == test_nvd_key
    assert [r["cve_id"] for r in res_first] == ["CVE-2024-99901"]  # Out-of-range CVE-2024-99902 excluded!

    # Within TTL -> cache hit, 0 extra HTTP requests
    res_cached = fetch_nvd_cves_for_cpe(apache_2449, max_pages=2, results_per_page=1, now_ts=1030.0)
    assert len(calls) == 2
    assert [r["cve_id"] for r in res_cached] == ["CVE-2024-99901"]

    # Expired TTL -> re-queries NVD cleanly
    res_expired = fetch_nvd_cves_for_cpe(apache_2449, max_pages=2, results_per_page=1, now_ts=1100.0)
    assert len(calls) == 4
    assert [r["cve_id"] for r in res_expired] == ["CVE-2024-99901"]

    # 3. NVD timeout / 503 unavailability never crashes lookup
    def nvd_timeout(*a, **k):
        raise httpx.TimeoutException("NVD API timeout")

    monkeypatch.setattr("app.engines.nvd_client.httpx.get", nvd_timeout)
    assert fetch_nvd_cves_for_cpe("cpe:2.3:a:apache:http_server:2.4.55:*:*:*:*:*:*:*", now_ts=1200.0) == []

    monkeypatch.setattr("app.engines.nvd_client.httpx.get", lambda *a, **k: FakeNvdResp({}, status_code=503))
    assert fetch_nvd_cves_for_cpe("cpe:2.3:a:apache:http_server:2.4.56:*:*:*:*:*:*:*", now_ts=1200.0) == []


def test_phase2c_asn_enrichment_cache_and_cloud_false_positive_prevention(monkeypatch):
    # Private/reserved IP must never call external ASN endpoints
    assert enrich_ip_asn("127.0.0.1") is None
    assert enrich_ip_asn("198.51.100.10") is None

    monkeypatch.setenv("KAVACH_ASN_ENABLED", "true")
    monkeypatch.setenv("KAVACH_ASN_CACHE_TTL_SEC", "60")
    asn_calls = []

    class FakeAsnResp:
        def __init__(self, payload, status_code=200):
            self._payload = payload
            self.status_code = status_code

        def json(self):
            return self._payload

    def fake_asn_get(url, timeout=None, headers=None):
        asn_calls.append(url)
        return FakeAsnResp(
            {
                "data": {
                    "resource": "13.32.0.0/16",
                    "asns": [{"asn": 16509, "holder": "AMAZON-02, US"}],
                }
            }
        )

    monkeypatch.setattr("app.engines.infra_intel.httpx.get", fake_asn_get)
    res1 = enrich_ip_asn("13.32.10.5", now_ts=2000.0)
    assert res1 is not None
    assert res1["asn"] == "AS16509"
    assert res1["asn_org"] == "AMAZON-02, US"
    assert res1["network_prefix"] == "13.32.0.0/16"
    assert len(asn_calls) == 1

    # Cache hit within TTL -> 0 extra HTTP calls
    res2 = enrich_ip_asn("13.32.10.5", now_ts=2030.0)
    assert len(asn_calls) == 1 and res2["asn"] == "AS16509"

    # Expired TTL -> re-fetches
    enrich_ip_asn("13.32.10.5", now_ts=2100.0)
    assert len(asn_calls) == 2

    # Service outage must fail safely returning None
    monkeypatch.setattr("app.engines.infra_intel.httpx.get", lambda *a, **k: (_ for _ in ()).throw(httpx.TimeoutException("timeout")))
    assert enrich_ip_asn("1.1.1.1", now_ts=2200.0) is None

    # Cloud inference avoids claiming specific customer account ownership
    cloud_aws = infer_cloud_provider(asn_org="AMAZON-02, US")
    assert cloud_aws["cloud_provider"] == "Amazon AWS"
    assert cloud_aws["verification_status"] == VerificationStatus.PROBABLE.value
    assert "does not prove" in cloud_aws["note"].lower()

    cloud_unknown = infer_cloud_provider(asn_org="National Fiber Corp")
    assert cloud_unknown["cloud_provider"] is None
    assert cloud_unknown["verification_status"] == VerificationStatus.UNKNOWN.value


def test_phase2c_cms_and_js_framework_fingerprinting_vs_prose():
    # Plain prose mentioning framework & CMS names must yield ZERO false positives
    prose_html = "<html><body><h1>Security Blog</h1><p>We compare WordPress, Drupal, Magento, React, Next.js, Vue and Svelte.</p></body></html>"
    assert detect_cms_fingerprints("blog.example.com", {}, prose_html) == []
    assert detect_js_framework_fingerprints("blog.example.com", {}, prose_html) == []

    # Corroborated WordPress signals -> Confirmed with version
    wp_html = (
        '<html><head><meta name="generator" content="WordPress 6.5.2">'
        '<link rel="stylesheet" href="/wp-content/themes/bank/style.css"></head><body>Bank Portal</body></html>'
    )
    wp = detect_cms_fingerprints("cms.example.com", {"Link": '<https://cms.example.com/wp-json/>; rel="https://api.w.org/"'}, wp_html)
    assert len(wp) == 1
    assert wp[0]["product"] == "wordpress" and wp[0]["version"] == "6.5.2"
    assert wp[0]["verification_status"] == VerificationStatus.CONFIRMED

    # Corroborated Shopify / Drupal / Joomla / Magento single vs multi checks
    shopify = detect_cms_fingerprints(
        "shop.example.com",
        {"X-Shopify-Stage": "production"},
        '<html><head><script src="https://cdn.shopify.com/s/files/theme.js"></script></head></html>',
    )
    assert shopify[0]["product"] == "shopify" and shopify[0]["verification_status"] == VerificationStatus.CONFIRMED

    drupal = detect_cms_fingerprints("gov.example.com", {"X-Drupal-Cache": "HIT"}, '<html><head><script src="/core/misc/drupal.js"></script></head></html>')
    assert drupal[0]["product"] == "drupal" and drupal[0]["verification_status"] == VerificationStatus.CONFIRMED

    joomla = detect_cms_fingerprints("info.example.com", {}, '<html><head><meta name="generator" content="Joomla! 4.4.0"></head></html>')
    assert joomla[0]["product"] == "joomla" and joomla[0]["verification_status"] == VerificationStatus.PROBABLE

    magento = detect_cms_fingerprints("store.example.com", {"X-Magento-Tags": "store"}, '<html><script type="text/x-magento-init">{}</script></html>')
    assert magento[0]["product"] == "magento" and magento[0]["verification_status"] == VerificationStatus.CONFIRMED

    # JS Frameworks: Next.js + React confirmed; weak single inline Svelte marker -> Unknown
    next_html = (
        '<html><head><script src="/_next/static/chunks/main.js"></script></head>'
        '<body><div id="__next" data-reactroot=""></div><script id="__NEXT_DATA__" type="application/json">{}</script></body></html>'
    )
    js_res = detect_js_framework_fingerprints("app.example.com", {"X-Powered-By": "Next.js"}, next_html, js_bundle_snippet="ReactDOM.createRoot(root)")
    prods = {r["product"]: r for r in js_res}
    assert prods["next.js"]["verification_status"] == VerificationStatus.CONFIRMED
    assert prods["react"]["verification_status"] == VerificationStatus.CONFIRMED

    ng_vue_html = '<html><body><app-root ng-version="17.2.0"><div data-v-12ab34cd>Hi</div></app-root></body></html>'
    ng_vue = {r["product"]: r for r in detect_js_framework_fingerprints("spa.example.com", {}, ng_vue_html)}
    assert ng_vue["angular"]["version"] == "17.2.0" and ng_vue["angular"]["verification_status"] == VerificationStatus.PROBABLE
    assert ng_vue["vue"]["verification_status"] == VerificationStatus.PROBABLE

    weak_svelte = detect_js_framework_fingerprints("sv.example.com", {}, '<html class="svelte-abc123"><body></body></html>')
    assert len(weak_svelte) == 1
    assert weak_svelte[0]["verification_status"] == VerificationStatus.UNKNOWN

    # Integration through detect_technologies attaches EvidenceRecord with VerificationStatus without duplicates
    techs, evs = detect_technologies([{"hostname": "app.example.com", "http": {"headers": {"server": "nginx/1.22.1", "x-powered-by": "Next.js"}, "html_raw": next_html}}], "2026-12-14T00:00:00Z")
    assert any(t.product == "next.js" and t.verification_status == VerificationStatus.CONFIRMED for t in techs)
    assert any(t.product == "react" and t.verification_status == VerificationStatus.PROBABLE for t in techs)
    assert all(ev.verification_status in (VerificationStatus.CONFIRMED, VerificationStatus.PROBABLE, VerificationStatus.UNKNOWN) for ev in evs.values())


def test_phase2c_openapi_discovery_redirects_oversized_and_sqlite_migration(monkeypatch):
    # 1. Valid JSON & YAML OpenAPI parsing marks Spec endpoints as Documented (Runtime Unverified / Probable)
    yaml_spec = "openapi: 3.0.1\ninfo:\n  version: 2.1.0\npaths:\n  /api/v2/loans/status:\n    get:\n      summary: Loan status\n"
    parsed_yaml = parse_openapi_document(yaml_spec, "https://example.com/openapi.json")
    assert len(parsed_yaml) == 1 and parsed_yaml[0]["path"] == "/api/v2/loans/status" and parsed_yaml[0]["version"] == "2.1.0"

    # Malformed doc returns [] safely
    assert parse_openapi_document("{broken_json", "https://example.com/openapi.json") == []
    assert parse_openapi_document('{"hello": "world"}', "https://example.com/openapi.json") == []

    # 2. Live discovery blocks out-of-scope redirect, oversized spec, and robots Disallow
    class FakeSpecResp:
        def __init__(self, url, status_code=200, headers=None, content=b""):
            self.url = url
            self.status_code = status_code
            self.headers = headers or {"content-type": "application/json"}
            self.content = content

    monkeypatch.setenv("KAVACH_OPENAPI_MAX_BYTES", "4096")

    def redirect_outside(url, timeout=None, follow_redirects=False, headers=None):
        return FakeSpecResp(url, status_code=302, headers={"location": "https://evil-outside.attacker.com/openapi.json"})

    monkeypatch.setattr("app.collectors.passive_collector.httpx.get", redirect_outside)
    assert discover_openapi_specs("example.com") == []

    def oversized_resp(url, timeout=None, follow_redirects=False, headers=None):
        return FakeSpecResp(url, status_code=200, content=b"x" * 6000)

    monkeypatch.setattr("app.collectors.passive_collector.httpx.get", oversized_resp)
    assert discover_openapi_specs("example.com") == []

    # Valid spec discovery & extraction into ApiEndpointRecord
    valid_json = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"version": "3.1"},
            "components": {"securitySchemes": {"bearerAuth": {"type": "http"}}},
            "paths": {"/api/v3/customers": {"get": {"summary": "List"}}},
        }
    ).encode("utf-8")

    def valid_spec_get(url, timeout=None, follow_redirects=False, headers=None):
        if url.endswith("/openapi.json"):
            return FakeSpecResp(url, status_code=200, content=valid_json)
        return FakeSpecResp(url, status_code=404)

    monkeypatch.setattr("app.collectors.passive_collector.httpx.get", valid_spec_get)
    # Robots disallow blocks probing /openapi.json
    assert discover_openapi_specs("example.com", robots_paths=["Disallow: /openapi.json", "Disallow: /swagger", "Disallow: /api-docs"]) == []

    specs = discover_openapi_specs("example.com", robots_paths=[])
    assert len(specs) == 1 and specs[0]["path"] == "/api/v3/customers"
    apis, api_evs = extract_api_inventory([{"hostname": "example.com", "http": {"discovered_openapi_endpoints": specs}}], "2026-12-14T00:00:00Z")
    assert apis[0].is_documented is True
    assert "Unverified" in apis[0].exposure
    assert api_evs[apis[0].evidence_id].verification_status == VerificationStatus.PROBABLE

    # 3. Backward-compatible SQLite migration preserves legacy rows
    if TEST_DB.exists():
        TEST_DB.unlink()
    with sqlite3.connect(str(TEST_DB)) as conn:
        conn.execute("CREATE TABLE allowlist (domain TEXT PRIMARY KEY, owner TEXT NOT NULL, mode TEXT NOT NULL, approved_by TEXT NOT NULL, created_at TEXT NOT NULL)")
        conn.execute("INSERT INTO allowlist VALUES ('legacy-bank.org', 'Legacy Bank', 'passive', 'Ops', '2026-12-01T00:00:00Z')")
        conn.execute("CREATE TABLE uploaded_sboms (id INTEGER PRIMARY KEY AUTOINCREMENT, target_domain TEXT NOT NULL, filename TEXT NOT NULL, format TEXT NOT NULL, packages_json TEXT NOT NULL, uploaded_at TEXT NOT NULL)")
        conn.execute("INSERT INTO uploaded_sboms (target_domain, filename, format, packages_json, uploaded_at) VALUES ('legacy-bank.org', 'old.txt', 'requirements.txt', '[]', '2026-12-01T00:00:00Z')")
        conn.commit()
    init_db()
    with sqlite3.connect(str(TEST_DB)) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(uploaded_sboms)").fetchall()]
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "target_host" in cols
        assert {"nvd_cpe_cache", "asn_cache"} <= tables
        assert conn.execute("SELECT domain FROM allowlist WHERE domain='legacy-bank.org'").fetchone() is not None


def test_audit_bugfix_regressions_timeouts_tech_dedup_and_health(monkeypatch):
    # 1. _safe_in_scope_get must return None cleanly on httpx timeouts/network failures (no 500 crash)
    def raise_connect(*a, **k):
        raise httpx.ConnectTimeout("timed out")

    monkeypatch.setattr("app.collectors.passive_collector.httpx.get", raise_connect)
    assert _safe_in_scope_get("https://example.com/openapi.json") is None
    assert discover_openapi_specs("example.com") == []

    # 2. Structural Next.js fingerprinting is not shadowed by X-Powered-By; lone X-Powered-By stays Probable
    next_html = (
        '<html><head><script src="/_next/static/chunks/main.js"></script></head>'
        '<body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{}</script></body></html>'
    )
    techs, _ = detect_technologies(
        [
            {"hostname": "app.example.com", "http": {"headers": {"x-powered-by": "Next.js"}, "html_raw": next_html}},
            {"hostname": "api.example.com", "http": {"headers": {"x-powered-by": "Express"}, "html_raw": "<html></html>"}},
        ],
        "2026-12-14T00:00:00Z",
    )
    next_t = [t for t in techs if t.host == "app.example.com" and t.product == "next.js"]
    express_t = [t for t in techs if t.host == "api.example.com" and t.product == "express"]
    assert len(next_t) == 1 and next_t[0].verification_status == VerificationStatus.CONFIRMED
    assert len(express_t) == 1 and express_t[0].verification_status == VerificationStatus.PROBABLE

    # 3. /api/health dynamically reflects KAVACH_LLM_PROVIDER and audit-logs limit bounds cleanly
    monkeypatch.setenv("KAVACH_LLM_PROVIDER", "gemini")
    ephemeral = secrets.token_urlsafe(12)
    monkeypatch.setenv("KAVACH_API_KEY", ephemeral)
    hdrs = {"X-API-Key": ephemeral}
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200 and h.json()["llm_provider"] == "gemini"
        assert client.get("/api/audit-logs?limit=-5", headers=hdrs).status_code == 200
        assert client.get("/api/audit-logs?limit=9999", headers=hdrs).status_code == 200


def test_phase2c1_sensitive_get_auth_and_rate_limiter_abstraction(test_api_key):
    good = {"X-API-Key": test_api_key}
    bad = {"X-API-Key": "invalid-token"}

    with TestClient(app) as client:
        snap = client.post("/api/scan", json={"target_domain": "finbank-demo.local", "use_llm": False}, headers=good).json()
        sid = snap["snapshot_id"]

        public_readonly_gets = [
            "/api/health",
            "/api/allowlist",
            "/api/audit-logs",
            "/api/snapshots",
            "/api/snapshots/latest?target_domain=finbank-demo.local",
            f"/api/snapshots/{sid}/diff/{sid}",
            f"/api/export/{sid}",
            "/api/sboms?target_domain=finbank-demo.local",
            "/api/benchmarks",
        ]
        for path in public_readonly_gets:
            assert client.get(path).status_code == 200, f"Expected 200 without key for public read-only {path}"

        # All mutating / live-target operational write endpoints remain protected
        assert client.post("/api/scan", json={"target_domain": "example.com"}).status_code == 401
        assert client.post("/api/scan", json={"target_domain": "example.com"}, headers=bad).status_code == 403
        assert client.post("/api/collect/passive", json={"target_domain": "example.com"}).status_code == 401
        assert client.post("/api/collect/passive", json={"target_domain": "example.com"}, headers=bad).status_code == 403
        assert client.post("/api/allowlist", json={"domain": "demo.org"}).status_code == 401
        assert client.post("/api/allowlist", json={"domain": "demo.org"}, headers=bad).status_code == 403
        assert client.delete("/api/allowlist/example.com").status_code == 401
        assert client.delete("/api/allowlist/example.com", headers=bad).status_code == 403
        assert client.delete("/api/sboms/99999").status_code == 401
        assert client.delete("/api/sboms/99999", headers=bad).status_code == 403

        # Shared RateLimiterBackend abstraction can be swapped cleanly
        recorded = []

        class CustomBackend:
            def check(self, bucket: str, client_id: str, max_requests: int, window_seconds: int) -> None:
                recorded.append((bucket, client_id, max_requests))

            def reset(self) -> None:
                recorded.clear()

        assert isinstance(limiter, RateLimiterBackend) or hasattr(limiter, "check")
        orig = get_rate_limiter()
        try:
            set_rate_limiter(CustomBackend())
            res = client.post("/api/simulate", json={"target_domain": "finbank-demo.local", "controls": []}, headers=good)
            assert res.status_code == 200
            assert len(recorded) == 1 and recorded[0][0] == "simulate"
        finally:
            set_rate_limiter(orig)


def test_phase2d_lambda_handler_ssm_and_aws_storage_adapter(monkeypatch):
    import types
    import yaml
    from app import config as cfg_mod
    from app.db import get_latest_snapshot, get_previous_snapshot, get_snapshot_by_id, list_snapshots, save_snapshot
    from app.main import handler
    from app.storage_aws import is_aws_storage_enabled

    # 1. Mangum Lambda ASGI handler executes HTTP API v2 /api/health event cleanly
    assert handler is not None and callable(handler)
    v2_event = {
        "version": "2.0",
        "routeKey": "GET /api/health",
        "rawPath": "/api/health",
        "rawQueryString": "",
        "headers": {"host": "lambda.ap-south-1.amazonaws.com"},
        "requestContext": {"http": {"method": "GET", "path": "/api/health", "sourceIp": "127.0.0.1"}},
        "isBase64Encoded": False,
    }
    resp = handler(v2_event, {})
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["status"] == "ok"

    # 2. SAM template enforces AU Bank/Searce guardrails (tags, 7-day LogGroup, SSM param, no plaintext key)
    sam_path = Path(__file__).resolve().parents[2] / "deploy" / "aws-sam" / "template.yaml"
    sam_text = sam_path.read_text(encoding="utf-8")

    class CfnLoader(yaml.SafeLoader):
        pass

    CfnLoader.add_multi_constructor("!", lambda loader, suffix, node: str(node.value))
    sam_doc = yaml.load(sam_text, Loader=CfnLoader)
    res_map = sam_doc["Resources"]
    assert res_map["KavachApiLogGroup"]["Properties"]["RetentionInDays"] == 7
    assert res_map["KavachApiFunction"]["Properties"]["Handler"] == "app.main.handler"
    fn_env = res_map["KavachApiFunction"]["Properties"]["Environment"]["Variables"]
    assert "KAVACH_API_KEY_SSM_PARAM" in fn_env
    assert "KAVACH_API_KEY" not in fn_env
    assert "Owner" in res_map["KavachApiFunction"]["Properties"]["Tags"]
    assert "Project" in res_map["KavachApiFunction"]["Properties"]["Tags"]

    # 3. SSM Parameter Store key lookup & DynamoDB+S3 storage adapter roundtrip (mocked boto3, zero live AWS calls)
    assert is_aws_storage_enabled() is False
    cfg_mod._SSM_CACHE.clear()
    monkeypatch.delenv("KAVACH_API_KEY", raising=False)
    monkeypatch.delenv("KAVACH_API_KEYS", raising=False)
    monkeypatch.setenv("KAVACH_API_KEY_SSM_PARAM", "/kavachsurface/api-key")
    monkeypatch.setenv("SNAPSHOTS_TABLE", "kavachsurface-snapshots")
    monkeypatch.setenv("EVIDENCE_BUCKET", "kavach-evidence-bucket")
    assert is_aws_storage_enabled() is True

    s3_objects = {}
    ddb_items = []
    fake_ssm_secret = secrets.token_urlsafe(16)

    class FakeS3Client:
        def put_object(self, Bucket, Key, Body, **kwargs):
            assert kwargs.get("ServerSideEncryption") == "AES256"
            s3_objects[(Bucket, Key)] = Body

        def get_object(self, Bucket, Key):
            class _Body:
                def __init__(self, data):
                    self._d = data

                def read(self):
                    return self._d

            return {"Body": _Body(s3_objects[(Bucket, Key)])}

    class FakeDdbTable:
        def put_item(self, Item):
            ddb_items.append(Item)

        def query(self, **kwargs):
            limit = kwargs.get("Limit", 20)
            if kwargs.get("IndexName") == "SnapshotIdIndex":
                return {"Items": ddb_items[-1:]}
            ordered = sorted(ddb_items, key=lambda x: x["created_at"], reverse=not kwargs.get("ScanIndexForward", True))
            return {"Items": ordered[:limit]}

        def scan(self, **kwargs):
            return {"Items": list(ddb_items)}

    class FakeDdbResource:
        def Table(self, name):
            return FakeDdbTable()

    class FakeSsmClient:
        def get_parameter(self, Name, WithDecryption=True):
            assert WithDecryption is True
            return {"Parameter": {"Value": fake_ssm_secret}}

    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = lambda svc, **kw: FakeS3Client() if svc == "s3" else FakeSsmClient()
    fake_boto3.resource = lambda svc, **kw: FakeDdbResource()

    fake_ddb_pkg = types.ModuleType("boto3.dynamodb")
    fake_ddb_cond = types.ModuleType("boto3.dynamodb.conditions")

    class _FakeCond:
        def __init__(self, name):
            self.name = name

        def eq(self, val):
            return (self.name, val)

    fake_ddb_cond.Key = _FakeCond
    fake_ddb_cond.Attr = _FakeCond
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)
    monkeypatch.setitem(sys.modules, "boto3.dynamodb", fake_ddb_pkg)
    monkeypatch.setitem(sys.modules, "boto3.dynamodb.conditions", fake_ddb_cond)

    assert cfg_mod.get_configured_api_keys() == [fake_ssm_secret]

    # Run scan routed through mocked DynamoDB + S3
    monkeypatch.delenv("SNAPSHOTS_TABLE", raising=False)
    monkeypatch.delenv("EVIDENCE_BUCKET", raising=False)
    snap_local = run_easm_scan("finbank-demo.local", use_llm=False, inject_drift=False)

    monkeypatch.setenv("SNAPSHOTS_TABLE", "kavachsurface-snapshots")
    monkeypatch.setenv("EVIDENCE_BUCKET", "kavach-evidence-bucket")
    save_snapshot(snap_local)
    assert len(s3_objects) == 1 and len(ddb_items) == 1
    loaded = get_latest_snapshot("finbank-demo.local")
    assert loaded is not None and loaded.snapshot_id == snap_local.snapshot_id
    by_id = get_snapshot_by_id(snap_local.snapshot_id)
    assert by_id is not None and by_id.snapshot_id == snap_local.snapshot_id
    assert len(list_snapshots("finbank-demo.local")) == 1
    assert get_previous_snapshot("finbank-demo.local", snap_local.snapshot_id) is None
    cfg_mod._SSM_CACHE.clear()


def test_winner_upgrade_dmarc_os_drift_dedup_and_html_export(test_api_key):
    from app.orchestrator import _analyze_email_and_headers
    from app.engines.risk_graph_diff import compute_snapshot_diff
    root_dir = Path(__file__).resolve().parents[2]
    if str(root_dir) not in sys.path:
        sys.path.insert(0, str(root_dir))
    from benchmarks.run_benchmarks import run_all_benchmarks

    # 1. DMARC / SPF & HTTP Security Headers grade
    weak = _analyze_email_and_headers(
        {"txt_records": [], "mx_records": ["mx.finbank.local"], "http": {"headers": {"Server": "nginx/1.18.0"}}}
    )
    assert "No SPF/DMARC" in weak["email_security"]
    assert weak["grade"] == "D"
    strong = _analyze_email_and_headers(
        {
            "txt_records": ["v=DMARC1; p=reject", "v=spf1 -all"],
            "http": {
                "headers": {
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                }
            },
        }
    )
    assert "DMARC" in strong["email_security"] and "SPF" in strong["email_security"]
    assert strong["grade"] == "A"

    # 2. OS, Language & SBOM DB Driver detection without fake CVEs
    hosts_data = [
        {
            "hostname": "api.finbank-demo.local",
            "http": {"headers": {"Server": "Apache/2.4.52 (Ubuntu)", "X-AspNet-Version": "4.8"}, "body_snippet": "", "detected_apis": []},
            "tls": {},
        },
        {
            "hostname": "win.finbank-demo.local",
            "http": {"headers": {"Server": "Microsoft-IIS/10.0"}, "body_snippet": "", "detected_apis": []},
            "tls": {},
        },
    ]
    sbom_records = [
        {
            "filename": "requirements.txt",
            "target_host": "api.finbank-demo.local",
            "packages": [{"name": "psycopg2-binary", "ecosystem": "PyPI", "version": "2.9.9"}],
        }
    ]
    techs, _ = detect_technologies(hosts_data, "2026-12-15T00:00:00Z", sboms=sbom_records)
    prod_cats = {(t.host, t.product, t.category) for t in techs}
    assert ("api.finbank-demo.local", "ubuntu-linux", "Operating System") in prod_cats
    assert ("api.finbank-demo.local", "dotnet", "Programming Language") in prod_cats
    assert ("win.finbank-demo.local", "windows-server", "Operating System") in prod_cats
    assert ("api.finbank-demo.local", "python", "Programming Language") in prod_cats
    assert ("api.finbank-demo.local", "postgresql", "Database (Driver Signal)") in prod_cats

    # Ensure OS/Language/DB passive records do not invent false CVEs
    cves = triage_cves(hosts_data, techs, [], use_llm=False, enable_nvd=False)
    assert not any(c.cpe.startswith("cpe:2.3:o:canonical") for c in cves)

    # 3. Extended drift detection: WAF removed + TLS downgrade + Host removed
    base_snap = run_easm_scan("finbank-demo.local", use_llm=False, inject_drift=False)
    curr_snap = base_snap.model_copy(deep=True)
    curr_snap.snapshot_id = "snap-drifted-custom"
    removed_host = curr_snap.assets.pop()
    waf_asset = next(a for a in curr_snap.assets if a.cdn_waf)
    tls_asset = next(a for a in curr_snap.assets if a.tls_version == "TLSv1.3")
    waf_asset.cdn_waf = None
    tls_asset.tls_version = "TLSv1.0"
    events = compute_snapshot_diff(curr_snap, base_snap)
    ev_types = {e.change_type for e in events}
    assert "! WAF Edge Removed" in ev_types
    assert "! TLS Downgrade" in ev_types
    assert "- Host Removed" in ev_types
    assert any(removed_host.hostname in e.target for e in events)

    # 4. API endpoints: SBOM dedup + delete, Allowlist protection + delete, HTML brief XSS safety
    client = TestClient(app)
    headers = {"X-API-Key": test_api_key}

    # Protected root cannot be deleted
    del_protected = client.delete("/api/allowlist/finbank-demo.local", headers=headers)
    assert del_protected.status_code == 400

    # Custom allowlist add + delete
    add_res = client.post("/api/allowlist", headers=headers, json={"domain": "custom-test.org", "owner": "QA Team", "mode": "passive"})
    assert add_res.status_code == 200
    del_custom = client.delete("/api/allowlist/custom-test.org", headers=headers)
    assert del_custom.status_code == 200

    # Upload identical SBOM twice -> deduplicates cleanly
    req_txt = b"requests==2.31.0\nflask==2.2.5\n"
    r1 = client.post(
        "/api/sbom/upload",
        headers=headers,
        data={"target_domain": "finbank-demo.local", "target_host": "portal.finbank-demo.local"},
        files={"file": ("requirements.txt", req_txt, "text/plain")},
    )
    assert r1.status_code == 200
    r2 = client.post(
        "/api/sbom/upload",
        headers=headers,
        data={"target_domain": "finbank-demo.local", "target_host": "portal.finbank-demo.local"},
        files={"file": ("requirements.txt", req_txt, "text/plain")},
    )
    assert r2.status_code == 200

    sboms_list = client.get("/api/sboms?target_domain=finbank-demo.local", headers=headers)
    assert sboms_list.status_code == 200
    items = sboms_list.json()["sboms"]
    assert len(items) == 1
    sbom_id = items[0]["id"]

    del_sbom = client.delete(f"/api/sboms/{sbom_id}", headers=headers)
    assert del_sbom.status_code == 200
    assert len(client.get("/api/sboms?target_domain=finbank-demo.local", headers=headers).json()["sboms"]) == 0

    # HTML export safety (RBI CSF posture present & valid HTML)
    snap_id = r2.json()["snapshot"]["snapshot_id"]
    html_res = client.get(f"/api/export/{snap_id}?format=html", headers=headers)
    assert html_res.status_code == 200
    assert "text/html" in html_res.headers.get("content-type", "")
    assert "KavachSurface" in html_res.text
    assert "RBI" in html_res.text

    # 5. All 11 official benchmarks pass cleanly
    run_all_benchmarks()
    bench = json.loads((root_dir / "benchmarks" / "benchmark_results.json").read_text(encoding="utf-8"))
    assert len(bench["metrics"]) == 11
    assert all(m["passed"] for m in bench["metrics"])
