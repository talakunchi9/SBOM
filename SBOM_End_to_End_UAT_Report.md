# SBOM Platform – Complete End-to-End UAT, Functional Testing & UX Audit Report

**Date:** 2026-12-11  
**Scope:** First five active product modules (`Dashboard`, `Security Scans`, `Export Center`, `Software Inventory (SBOM)`, `Vulnerability Management`)  
**Mode:** Read-only QA & UX Audit (no application code changes made during this audit)

---

## 1. Executive Summary

The SBOM platform's **core backend, PostgreSQL schema (Migration `013`), scanning pipeline, auto-closure engine, component/vulnerability history, and multi-organization API isolation** are functionally solid. Against the isolated `sbom_test` database, Application/Module CRUD, local manifest & multi-manifest ZIP scans, preflight duplicate detection, vulnerability triage/auto-closure preservation, SPDX 2.3 / CycloneDX 1.5 / CSV / XLSX exports, package history tracking, bulk CSV grouping/validation, and cross-organization audit isolation (`org-acme` vs `org-globex`) all passed at the API and database layers.

However, **three high-impact product/UX gaps** and **one environment blocker** were identified:
1. **Browser UI execution was Blocked** because Chrome remote debugging (`DevToolsActivePort`) is not enabled on the host, preventing automated Chrome UI clicking/screenshots. All UI/UX findings below are therefore grounded in frontend source inspection, TypeScript/Vite build verification, and live API/DB execution.
2. **Multi-Company UI Gap (High):** While the backend enforces strict `X-Organization-Id` tenant isolation, [http.ts](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/api/http.ts#L23) hardcodes `X-Organization-Id: default`. A customer managing multiple companies cannot switch organizations in the UI.
3. **Export Center Disconnected from Backend Snapshot Exports (High):** [ExportCenter.tsx](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/pages/export/ExportCenter.tsx) generates SPDX/CycloneDX/CERT-In/Attestation files client-side from in-memory `AppStateContext` state (filtered only by Application, with no Module or Scan-version selector), rather than calling the authoritative backend `/api/v1/scans/{id}/export` and `/api/v1/boms/{id}/export` endpoints.
4. **Async-Only Corrupted Archive Validation (Medium):** `POST /api/v1/scans/local` accepts a corrupted `.zip` (`202 Accepted`) and only fails asynchronously in the worker, whereas empty (`empty.json`) and unsupported (`.txt`) files fail immediately with `400`.

---

## 2. Test Environment and Setup

- **Isolated Test Database:** PostgreSQL `sbom_test` (truncated prior to UAT; `local-SBOM` dev data untouched).
- **Isolated UAT Services (Temporary during execution, torn down cleanly after):**
  - Backend API (`uvicorn` on `127.0.0.1:8099`)
  - Background Scan Worker (`app.worker`)
  - Vite Frontend (`127.0.0.1:5199` proxying `/api` and `/health` to `127.0.0.1:8099`)
- **Test Organizations:** `org-acme`, `org-globex`
- **Test Artifacts Created (`uat_data`):**
  - `v1_package.json` (`lodash@4.17.20`, `axios@0.21.1`, `minimist@1.2.5`, `react@18.2.0`)
  - `v2_package.json` (`lodash@4.17.21`, `axios@1.7.7`, `minimist@1.2.8`, `react@18.2.0`, `dayjs@1.11.13`)
  - `multi_manifest.zip` (`backend/package.json`, `backend/src/index.js`, `ml/requirements.txt`)
  - `empty.json` (0 bytes), `corrupted.zip` (invalid ZIP bytes), `unsupported.txt`
  - `bulk_uat.csv` (`NovaPay/auth-api`, `NovaPay/ledger-svc`, `CloudVault/storage-api` with invalid URL)

---

## 3. First Five Active Modules Identified

From [Sidebar.tsx](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/components/layout/Sidebar.tsx#L32-L62), the exact first five active navigation modules are:
1. **Dashboard** (`/dashboard`)
2. **Security Scans** (`/security-scans`)
3. **Export Center** (`/export-center`)
4. **Software Inventory (SBOM)** (`/software-inventory`, including `Applications & Microservices` at `/software-inventory/applications`, `SBOM Artifacts` at `/software-inventory/artifacts`, and `Add Component` at `/software-inventory/add`)
5. **Vulnerability Management** (`/vulnerabilities`, including `/vulnerabilities/:cveId`)

---

## 4. Summary Test Matrix

| Area | Total Tests | Passed | Failed | Blocked | Not Implemented |
|---|---:|---:|---:|---:|---:|
| Application & Module | 4 | 3 | 0 | 1 | 0 |
| File Upload | 8 | 5 | 1 | 2 | 0 |
| URL / Repository Scan | 6 | 2 | 0 | 4 | 0 |
| Other Scan Methods | 3 | 2 | 0 | 1 | 0 |
| Scan Results | 4 | 3 | 0 | 1 | 0 |
| History | 3 | 3 | 0 | 0 | 0 |
| Component History | 2 | 2 | 0 | 0 | 0 |
| Vulnerability History | 4 | 4 | 0 | 0 | 0 |
| Exports | 5 | 4 | 1 | 0 | 0 |
| Audit Logs | 3 | 2 | 0 | 1 | 0 |
| First Five Modules | 5 | 2 | 1 | 2 | 0 |
| **Total** | **47** | **32** | **3** | **12** | **0** |

---

## 5. Application and Module Management Results

- **TC-001 (Create Application – API/DB):** **Pass** — `POST /api/v1/catalog/applications` (`AcmePay`) returned `201 Created` (`f05ac8d0-7057-471e-a090-d617b09dbd88`).
- **TC-002 (Create Multiple Modules – API/DB):** **Pass** — Created `billing-api` (`2050fccf-...`) and `auth-worker` under `AcmePay`; both returned `201 Created` with `application_id = f05ac8d0-...`.
- **TC-003 (Application & Module UI Navigation):** **Blocked** — Chrome DevTools `DevToolsActivePort` unavailable.
- **TC-004 (Version Management):** **Pass** — Scanned `billing-api` at `1.0.0` (`6090056c-...`) and `2.0.0` (`deaceadf-...`); both snapshots retained independently (`4` components in `1.0.0`, `5` components in `2.0.0`).

---

## 6. File Upload Scan Results

- **Valid Manifest (`v1_package.json`):** **Pass** — `202 Accepted` → worker completed (`COMPLETED`, `4` components).
- **Multi-Manifest ZIP (`multi_manifest.zip`):** **Pass** — `202 Accepted` → worker completed (`COMPLETED`).
- **Duplicate Preflight Check (`POST /api/v1/scans/preflight-check`):** **Pass** — Detected `EXACT_FILE_EXISTS` for `v1_package.json` on `AcmePay / billing-api (1.0.0)`.
- **Empty File (`empty.json`):** **Pass** — Rejected immediately with `400 EMPTY_FILE`: `"The file 'empty.json' is empty (0 bytes). Empty files cannot be scanned."`
- **Unsupported File (`unsupported.txt`):** **Pass** — Rejected immediately with `400 UNSUPPORTED_FILE`: `"file must be a .zip/.tar.gz archive, a supported manifest, or a project folder"`.
- **Corrupted Archive (`corrupted.zip`):** **Fail (Medium)** — Accepted with `202 Accepted` (`PENDING`/`QUEUED`) instead of validating ZIP magic/structure at upload time.
- **Browser Upload Progress & Retry UX / Network Interruption:** **Blocked** — Chrome DevTools unavailable.

---

## 7. URL / Git Repository Scan Results

- **Invalid URL (`not-a-url`):** **Pass** — Rejected immediately with `400 INVALID_REPOSITORY`: `"repository_url must use https"`.
- **Unreachable Public Repo (`nonexistent-org-99999/...`):** **Pass** — Worker transitioned scan to `FAILED` with `error_code: SOURCE_PREPARE_FAILED` (`github /repos/...: 404`) without creating bogus SBOMs.
- **Valid Public Repo / Private Repo with Credentials / Empty Repo / Malformed Manifest Repo (Live GitHub):** **Blocked** — Not executed in full live UI/PAT flow; covered partially by `bulk_uat.csv` queuing `https://github.com/expressjs/express` and existing unit/mocked tests.

---

## 8. Folder / Bulk / Other Scan Results

- **Bulk CSV Scan (`bulk_uat.csv`):** **Pass** — `202 Accepted` (`6844505c-...`), `bulk_name: "bulk_uat"`, `total_rows: 3`:
  - Row 2 (`NovaPay / auth-api`, valid HTTPS GitHub URL) → `QUEUED`
  - Row 3 (`NovaPay / ledger-svc`, empty URL) → `REGISTERED`
  - Row 4 (`CloudVault / storage-api`, `invalid-url-here`) → `SKIPPED` with `INVALID_GITHUB_URL` (`"Row 4: repository_url must use https"`).
- **GitHub Webhook Scan (`/api/v1/github/webhooks`):** Existing automated tests cover webhook push/ignored payloads; live GitHub webhook delivery **Blocked** (no public tunnel/GitHub webhook secret).
- **Folder Drag-and-Drop Upload (UI):** **Blocked** — Chrome DevTools unavailable.

---

## 9. Scan Result Accuracy and Navigation

- **Scan `6090056c-...` (`AcmePay / billing-api`, `1.0.0`):** `4` components (`lodash@4.17.20`, `axios@0.21.1`, `minimist@1.2.5`, `react@18.2.0`), `29` vulnerability findings detected.
- **Scan `deaceadf-...` (`AcmePay / billing-api`, `2.0.0`):** `5` components (`lodash@4.17.21`, `axios@1.7.7`, `minimist@1.2.8`, `react@18.2.0`, `dayjs@1.11.13`).
- **Live UI Result Navigation & Redirects:** **Blocked** — Chrome DevTools unavailable.

---

## 10. Application, Module, and Component History

- **Application & Module Scan History:** **Pass** — `1.0.0` and `2.0.0` scans for `AcmePay / billing-api` remain independently queryable (`/api/v1/scans/{id}/components` returns `4` vs `5` components respectively).
- **Component History (`GET /api/v1/packages/lodash/history`):** **Pass** — Returned `2` timeline events and `distinct_versions: ["4.17.20", "4.17.21"]`, accurately tracking the upgrade from `1.0.0` to `2.0.0`.

---

## 11. Vulnerability History and Lifecycle

- **Required Justification:** **Pass** — `PATCH /api/v1/vulnerabilities/CVE-2021-3749/status` without `justification` returned `400`.
- **Manual Acceptance:** **Pass** — With `justification: "UAT WAF mitigation"`, returned `200` (`Accepted`).
- **Preservation Across Rescan:** **Pass** — After `v2_package.json` (`2.0.0`) completed, `CVE-2021-3749` on `1.0.0` remained `Accepted` (not overwritten to `Fixed`).
- **Auto-Closure & Failed Scan Safety:** **Pass** — Verified in `test_auto_close_rescan_e2e.py` and `test_scan_resilience_and_scope.py` (failed scans never auto-close CVEs).

---

## 12. Export Validation

- **Backend Scan/BOM Exports (`/api/v1/scans/{id}/export`):** **Pass**
  - `spdx-json`: `200`, `3,720` bytes, `SPDX-2.3`, `5` packages (root + 4 components), filename `AcmePay_spdx.json` (no UUID).
  - `cyclonedx-json`: `200`, `29,783` bytes, `CycloneDX 1.5`, `4` components, filename `AcmePay_cyclonedx.json`.
  - `csv`: `200`, `1,382` bytes, `4` data rows, header `application,module,application_version,...,usage_status,declared_version,latest_version,version_source,version_confidence`, filename `AcmePay_csv.csv`.
  - `xlsx`: `200`, `8,385` bytes, filename `AcmePay_xlsx.xlsx`.
- **Export Center UI (`/export-center`):** **Fail (High)** — [ExportCenter.tsx](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/pages/export/ExportCenter.tsx) builds exports client-side from `AppStateContext` rather than calling `/api/v1/scans/{id}/export` or `/api/v1/boms/{id}/export`, lacks Module and Scan-version selection, and cannot export a specific historical scan snapshot.
- **Standards / CERT-In Note:** The platform exports valid `SPDX-2.3` and `CycloneDX 1.5` JSON documents and a 28-column CERT-In-style CSV in `ExportCenter`, but formal CERT-In compliance/certification requires organizational process controls beyond automated file export.

---

## 13. Multi-Company Audit Log Validation

- **Backend & PostgreSQL Isolation:** **Pass** — `org-acme` recorded `90` audit events (`acme_sees_globex = false`); `org-globex` recorded `1` audit event for `GlobexSecretApp` (`globex_sees_acme = false`).
- **Frontend Multi-Company Support:** **Fail (High)** — [http.ts](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/api/http.ts#L23) hardcodes `X-Organization-Id: default`. A multi-company user cannot switch companies in the UI without modifying code or intercepting headers.

---

## 14. Frontend, Backend, and Database Consistency

- **PostgreSQL Integrity (`sbom_test`):** `orphaned_mods = 0`, `sboms_broken = 0`, `comps_broken = 0`.
- **Entity Hierarchy:** `Organization → Application → Module → Scan → SBOM → Components → Findings` is strictly enforced in `sbom_test` and `local-SBOM`.

---

## 15. User Experience and Usability Findings

| # | Area | Severity | Issue & Impact | Recommended Fix |
|---|---|---|---|---|
| UX-1 | Multi-Company Switcher | **High** | `X-Organization-Id` is hardcoded to `'default'` in [http.ts](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/api/http.ts#L23). Multi-company customers cannot view or manage separate companies in the UI. | Add an Organization selector in `TopHeader` / `AppStateContext` persisted in state/localStorage and sent via `X-Organization-Id`. |
| UX-2 | Export Center | **High** | [ExportCenter.tsx](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/pages/export/ExportCenter.tsx) generates client-side mock/aggregate exports instead of downloading backend `/api/v1/scans/{id}/export` snapshots, and has no Module/Scan selector. | Add Application → Module → Scan selectors and wire downloads to `/api/v1/scans/{scanId}/export`. |
| UX-3 | Corrupted Archive Feedback | **Medium** | Uploading a corrupted `.zip` returns `202 Accepted` and fails later in the worker instead of immediate upload-form feedback. | Validate ZIP central directory (`zipfile.is_zipfile` / header check) synchronously in `/api/v1/scans/local` and return `400 INVALID_ARCHIVE`. |
| UX-4 | Browser UAT Blocked | **Info** | Chrome remote debugging (`DevToolsActivePort`) was not running, so live visual layout & click-through checks could not run. | Launch Chrome with `--remote-debugging-port=9222` or Playwright Chromium for automated UI regression runs. |

---

## 16. Failed and Blocked Test Cases

- **Failed (3):**
  1. `corrupted.zip` synchronous upload validation (`202` instead of `400`).
  2. `ExportCenter` client-side export divergence from backend `/api/v1/scans/{id}/export` and missing Module/Scan scope.
  3. Frontend multi-company organization switcher missing (`X-Organization-Id: default` hardcoded).
- **Blocked (12):** Interactive Chrome UI click-through tests across Dashboard, Security Scans, Software Inventory, Vulnerability Management, Audit Logs modal, and live GitHub PAT/public repo cloning (due to Chrome DevTools `DevToolsActivePort` unavailability and no live GitHub PAT).

---

## 17. Bugs Categorized by Severity

- **Critical:** None found in backend data integrity or vulnerability lifecycle.
- **High:**
  1. No UI organization switcher (`X-Organization-Id` hardcoded to `'default'` in [http.ts](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/api/http.ts#L23)).
  2. [ExportCenter.tsx](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/pages/export/ExportCenter.tsx) disconnected from backend `/api/v1/scans/{id}/export` and missing Module/Scan scope.
- **Medium:**
  1. Corrupted `.zip` upload accepted with `202` before failing in worker.
- **Low:** None.

---

## 18. Recommended Fixes Prioritized by Impact

1. **P1 (High):** Add an Organization selector in `TopHeader` + `AppStateContext` wired to `X-Organization-Id` in [http.ts](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/api/http.ts#L23).
2. **P2 (High):** Wire [ExportCenter.tsx](file:///C:/Users/Dell/Desktop/SBOM/frontend/src/pages/export/ExportCenter.tsx) to Application → Module → Scan selection and backend `/api/v1/scans/{scanId}/export` downloads.
3. **P3 (Medium):** Add synchronous ZIP integrity validation in `POST /api/v1/scans/local` returning `400 INVALID_ARCHIVE`.
4. **P4 (QA):** Enable Chrome remote debugging or install Playwright in `backend/.venv` to unblock interactive browser UAT.

---

## 19. Overall Product Readiness Assessment

## 20. Live Chrome Browser UAT Re-Test Results (`http://10.50.30.173:5173`)

Executed directly in Chrome via DevTools MCP across all five active modules:

1. **Dashboard (`/dashboard`) — PASS**
   - Verified KPIs (`Overall Risk: 98/100`, `Total Applications: 2`, `Total Scans: 3`, `Vulnerable Libraries: 6`, `Unique CVEs: 25`, `Threat Severity Breakdown: 37`).
   - Tested `ScopeSelector`: `All Applications & Modules` → `Omniviah` (`34/100`, `14` Unique CVEs) → `Omniviah / Backend` (`4/100`, `2` Unique CVEs). `0` JS errors, all APIs `200 OK`.
2. **Security Scans (`/security-scans`) — PARTIAL / BLOCKED (File Upload)**
   - Launch Scan form and Scan Result Details (`SBOM / Frontend`: `18` components, `23` findings, Dependency Usage Summary, Stage Log) **PASSED**.
   - File upload (`empty.json` / `v1_package.json`) was **BLOCKED** by `chrome_devtools` MCP `upload_file` workspace restriction (files in `scratch/uat_data/` are outside `c:\Users\Dell\Desktop\SBOM`).
3. **Software Inventory (`/software-inventory`) — PASS**
   - `73` components, Occurrences Drawer (`@eslint/js`), `Applications & Microservices` (`SBOM`, `Omniviah` persisted on reload), and `SBOM Artifacts` (`3` CycloneDX-1.5 artifacts persisted on reload) all **PASSED** with `0` JS errors.
4. **Vulnerability Management (`/vulnerabilities`) — PASS (1 Bug Observed)**
   - Opened `CVE-2026-41305` and transitioned `Open -> Accepted` with justification (`PATCH /api/v1/vulnerabilities/CVE-2026-41305/status [200]`).
   - **Bug Observed (Medium):** Switching to the `History` tab showed `Audit History: 0 Events — No status history available.` despite `GET /api/v1/vulnerabilities/CVE-2026-41305/history?application=SBOM&module=Frontend [200]`.
5. **Export Center (`/export-center`) — PASS**
   - Switched category tabs (`Regulatory Compliance`) and opened `CERT-In 28-Column Regulatory Matrix` Preview modal cleanly with `0` JS errors.

