# 01 – SBOM Three-Scenario Testing Strategy

## 1. Scope & Objectives
Validate all three SBOM scanning workflows end-to-end across **Frontend UI**, **Backend APIs & Worker Orchestrator**, and **PostgreSQL (`sbom_test`)**:
1. **File & Folder Upload Scan** (`POST /api/v1/scans/local`, `POST /api/v1/scans/preflight-check`)
2. **Public Git Repository URL Scan** (`POST /api/v1/scans/github`)
3. **Bulk Scan** (`POST /api/v1/scans/bulk`)

## 2. Environment & Safety Controls
- **Database:** Isolated PostgreSQL test database (`sbom_test`), reset cleanly before test execution (`0` production rows touched).
- **Vulnerability Provider:** Live `osv.dev` (`VULN_PROVIDER=osv`).
- **Execution Mode:** FastAPI `TestClient` + synchronous worker queue execution (`app.state.orch.execute(job)`) + static/code audit of React UI components (`SecurityScans.tsx`, `ScanResultDetails.tsx`, `AppStateContext.tsx`).
- **Non-Destructive Rule:** No application code or production DB schemas were modified during this audit.

## 3. Test Data Prepared
- **Single Manifests & SBOMs:** `package.json` (`lodash@4.17.20`, `express@4.18.2`), CycloneDX 1.5 JSON (`axios@0.21.1`), SPDX 2.3 Tag-Value (`requests@2.31.0`).
- **Negative Files:** `0`-byte `package.json`, unsupported `.txt`, malformed JSON `{bad`.
- **Multi-Ecosystem Folder:** Nested `frontend/package.json` (npm) + `ml/requirements.txt` (PyPI) + `backend/Backend.csproj` (NuGet).
- **Public GitHub & SSRF Targets:** `https://github.com/jonschlinkert/is-odd` (`master`), non-existent `404` repo, `http://localhost:8080/org/repo`, `https://127.0.0.1/org/repo`, `https://169.254.169.254/latest/meta-data`, `https://gitlab.com/org/repo`.
- **Bulk CSV:** `QA_Bulk_Test.csv` containing 1 valid GitHub row (`BulkAppOne/is-odd`), 1 invalid URL row (`http://localhost:9000/bad/repo`), and 1 metadata-only registration row (`BulkAppTwo/registered-only`).
