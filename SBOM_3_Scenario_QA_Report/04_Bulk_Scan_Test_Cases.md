# 04 – Bulk Scan Test Cases

**Supported Input Scope:** `POST /api/v1/scans/bulk` accepts **CSV / Excel (`.csv`, `.xlsx`, `.xls`)** spreadsheets with `application_name`, `module_name`, `version`, `repository_url`, `branch`. Bulk ZIP/folder uploads are not supported by the bulk endpoint.

| Test Case ID | Workflow | Test Scenario | Input | Expected Result | Actual Result | Frontend Status | Backend Status | Database Status | Overall Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **BULK-001** | Bulk Scan | Mixed valid GitHub + invalid URL + metadata-only row | `QA_Bulk_Test.csv` (3 rows) | Valid row completes (`COMPLETED`), invalid row marked `SKIPPED`/`INVALID_GITHUB_URL`, metadata row marked `REGISTERED` | `202 Accepted`, `bulk_name=QA_Bulk_Test`; DB rows: `COMPLETED`, `SKIPPED` (`INVALID_GITHUB_URL`), `REGISTERED` | PASS | PASS | PASS | **PASS** |
| **BULK-002** | Bulk Scan | Partial failure isolation | Row 1 valid (`BulkAppOne/is-odd`), Row 2 invalid (`localhost:9000`) | Row 2 failure does NOT fail Row 1 | Row 1 `COMPLETED` with snapshot `0d6c9176...`; Row 2 `SKIPPED` independently | PASS | PASS | PASS | **PASS** |
| **BULK-003** | Bulk Scan | Bulk status endpoint check | `GET /api/v1/scans/bulk/{bulk_id}` | Returns bulk progress & item statuses | `GET /api/v1/scans/bulk/{bulk_id}` returned non-200 (route mismatch vs `/api/v1/bulk-scans/{id}` — needs route alignment check) | NEEDS CONFIRMATION | FAIL | PASS | **FAIL** |
