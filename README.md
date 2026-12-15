# KavachSurface — AI-Powered EASM & Supply-Chain Intelligence Platform

**AUreka Hackathon 2026 | Theme 4 (UC4)**  
**Team:** KavachSurface | **Participant:** Vinay Pal

KavachSurface is a passive-first External Attack Surface Management (EASM) and third-party + open-source supply-chain intelligence platform designed for regulated banking teams. It answers five operational questions with traceable raw evidence and explicit confidence states:

1. **What is exposed?** (CT logs, DNS, RDAP/ASN, TLS, WAF/CDN, and CMDB Shadow IT diffing)
2. **What does the organisation depend on?** (External SaaS, CDNs, payments, CRM/HR, analytics, DOM scripts, and CycloneDX/SPDX SBOM + package manifests)
3. **What is vulnerable?** (CPE normalisation + NVD/FIRST EPSS/CISA KEV enrichment + 5-state applicability triage preserving `Unknown / Requires Validation`)
4. **What has changed?** (Deterministic `Snapshot(t) vs Snapshot(t-1)` drift detection)
5. **Where is the greatest risk?** (Transparent composite risk formula + NetworkX multi-hop attack paths + Raw Evidence Drawer)

---

## Quick Start (Local Demo)

### Option A: One-Command Launch (`start_dev.ps1`)
Generates a matching ephemeral per-session API key (`KAVACH_API_KEY` + `VITE_KAVACH_API_KEY`) automatically (zero hardcoded secrets) and starts both servers:
```powershell
.\start_dev.ps1
```

### Option B: Manual Terminal Launch (Backend + Frontend)
All operational API endpoints (except `GET /api/health`) require `X-API-Key` matching `KAVACH_API_KEY`:
1. Start the Backend API (`FastAPI` on `:8000`):
```powershell
cd backend
$env:KAVACH_API_KEY="replace-with-local-dev-token"
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```
2. Start the Dark-Mode SOC Frontend (`Vite + React` on `:5173`):
```powershell
cd frontend
$env:VITE_KAVACH_API_KEY="replace-with-local-dev-token"
npm run dev
```
Open `http://localhost:5173` in your browser.

### Option C: Docker Compose
Copy `.env.example` to `.env`, set `KAVACH_API_KEY`, and run `docker compose -f deploy/docker-compose.yml up --build`.

### Optional LLM Reasoning Configuration
By default (`KAVACH_LLM_PROVIDER=none`), KavachSurface runs in deterministic hybrid mode (100% offline-safe). To enable LLM-assisted reasoning for the 6 AI tasks:
- **OpenAI:** `$env:KAVACH_LLM_PROVIDER="openai"; $env:OPENAI_API_KEY="sk-..."`
- **Gemini:** `$env:KAVACH_LLM_PROVIDER="gemini"; $env:GEMINI_API_KEY="..."`
- **AWS Bedrock On-Demand (`ap-south-1`):** `$env:KAVACH_LLM_PROVIDER="bedrock"` (uses IAM Role / AWS SSO credentials)

---

## Run Tests & 3-Tier Benchmarks

```powershell
# Unit & API Integration Tests
.\backend\.venv\Scripts\pytest.exe -v .\backend\tests\test_core.py

# Reproducible 3-Tier Benchmark Suite
.\backend\.venv\Scripts\python.exe .\benchmarks\run_benchmarks.py
```

---

## AWS Mumbai (`ap-south-1`) Serverless Blueprint (AU Bank / Searce Guardrails)

See [`deploy/aws-sam/template.yaml`](deploy/aws-sam/template.yaml) for a serverless deployment blueprint aligned with AU Bank / Searce hackathon rules:
- **Region & Compute:** Mumbai (`ap-south-1`), AWS Lambda (`app.main.handler` via Mangum) + HTTP API Gateway
- **Serverless Storage:** DynamoDB (`PAY_PER_REQUEST` + `SnapshotIdIndex`) + encrypted private S3 bucket (`storage_aws.py` activates when `SNAPSHOTS_TABLE` & `EVIDENCE_BUCKET` are set; local dev defaults to SQLite)
- **Cost & Lifecycle Guardrails:** Zero NAT Gateways, zero OpenSearch Serverless, On-Demand Bedrock only, `RetentionInDays: 7` on CloudWatch Logs, `Owner` / `Project` resource tags
- **Secrets & IAM Auth:** Role-based execution only (no static IAM access keys); API key sourced from AWS SSM Parameter Store (`KAVACH_API_KEY_SSM_PARAM`)
