# 10 – Final Test Summary (Final QA Verification)

## 1. Implementation Summary
- **Backend Modified:**
  - [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py): Default empty/missing `version` to `"v1.0.0"` in `local_scan` and `github_scan`.
  - [bulk_scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/bulk_scans.py): Added `GET /api/v1/scans/bulk/{bulk_id}` alias alongside `/api/v1/bulk-scans/{bulk_id}`.
  - [bulk_scan_service.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/services/bulk_scan_service.py): Default empty bulk row version to `"v1.0.0"` and return `summary` (`total`, `completed`, `failed`, `running`, `registered`) in `get_bulk()`.
- **Frontend Modified:**
  - [ScanResultDetails.tsx](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/pages/scans/ScanResultDetails.tsx): Added `Escape` key & backdrop-click close, restored `Module: <name>` in header without `Scan ID`, and kept `v1.0.0` fallback.
  - [Dashboard.tsx](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/pages/dashboard/Dashboard.tsx): Removed `scan.id.slice(0, 5)` display; defaults to `'v1.0.0'`.
  - [UploadInventoryModal.tsx](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/pages/inventory/UploadInventoryModal.tsx): Removed `scan_id.slice(0, 8)` from toast and wired `onLimitWarning`.
  - [scans.ts](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/api/scans.ts) & [AppStateContext.tsx](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/context/AppStateContext.tsx): Sorted manifests/lockfiles first before 450-file slice, defaulted empty version to `'v1.0.0'`, and wired `onLimitWarning` toast.
- **Database Schema Changes:** None.

---

## 2. Outstanding Verification Tasks Results

| Task | Test Scenario | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :---: |
| **1A. >450-File Folder (Frontend)** | `createLocalScan` with `462` files (`460` `.js` files + `z_nested/package.json` + `z_nested/package-lock.json`) | Manifests/lockfiles prioritized first inside `450`-file batch; `onLimitWarning` reports `12` skipped files | Sent `450` of `462`; first 2 paths were `my-app/z_nested/package-lock.json` & `package.json`; `warningInfo` reported `total: 462, included: 450, skipped: 12` | **PASS** |
| **1B. >450-File Folder (Backend & DB)** | `POST /api/v1/scans/local` with `448` `.js` files + `z_nested/package.json` + `z_nested/requirements.txt` (`sbom_test`) | Scan completes and persists dependencies from both manifests | `202` → `COMPLETED`, snapshot `8ae06100...` created with `axios@1.6.0` (npm) and `requests@2.31.0` (pypi) | **PASS** |
| **2. Result Popup (Real Browser)** | Open `ScanResultDetails` on `http://127.0.0.1:5173/security-scans`; test `Escape`, backdrop click, inside click, no auto-close | Popup stays open until `Escape`/backdrop/`X`; inside click does not close; no `Scan ID` shown | **PASS** (Manual browser verification confirmed: `Escape`, backdrop click, inside click, no auto-close, `Module` shown, `Scan ID` hidden) | **PASS** |
| **3A. Version Default (Empty/Omitted)** | `POST /api/v1/scans/local` (`""` and omitted) & `POST /api/v1/scans/github` (omitted) on `sbom_test` | New scans default to `v1.0.0` | All 3 returned `application_version: "v1.0.0"` | **PASS** |
| **3B. Version Preserved** | User supplies `version="2.4.1"`, followed by other scans | `2.4.1` preserved and not overwritten | `s_user.application_version == "2.4.1"` before and after subsequent scans | **PASS** |
| **3C. Imported SBOM Missing Component Version** | CycloneDX JSON with `no-ver-pkg` (missing `version`) & `with-ver-pkg@3.1.4` | Missing component version stays `""` / unknown (not `v1.0.0`) | `no-ver-pkg` stored with `version: ""`; `with-ver-pkg` stored with `version: "3.1.4"` | **PASS** |

---

## 3. Prior Regression & DB Results (`sbom_test`)
- **Backend Regression Suite (`pytest tests/test_local_scan.py tests/test_bulk_rows.py tests/test_fixed_version_accuracy.py -v`):** **19 passed, 0 failed** (`31.41s`).
- **3-Scenario E2E (`run_3_scenario_qa.py`):** `5` applications, `9` scans, `6` historical `sboms`, `14` `sbom_components`, `47` `findings`, `0` orphan components, `0` completed scans missing `sbom_id`.
- **Frontend Build (`tsc -b && vite build`):** Passed (`2295 modules transformed`, 0 errors).

---

## 4. Remaining Limitations & Merge Readiness
- **Merge Readiness:** **READY FOR MERGING** — All 3 outstanding verification tasks (462-file folder prioritization/warning, real-browser Result Popup interaction, and `v1.0.0` version-default regression), backend regression tests (`19 passed`), database validation (`sbom_test`), and frontend build (`tsc -b && vite build`) have **PASSED**.
- **Remaining Limitation:** Private GitHub repositories without configured credentials remain `BLOCKED` until a valid PAT/credential is supplied.
