# 07 – Frontend–Backend Integration Report

| Check ID | Integration Path | Observed Behaviour | Status |
| :--- | :--- | :--- | :---: |
| **INT-001** | `SecurityScans.tsx` / `UploadInventoryModal.tsx` → `POST /api/v1/scans/local` → `sboms` | Single manifests, CycloneDX JSON, SPDX Tag-Value, and multi-ecosystem folders all queue (`202`), complete (`COMPLETED`), and persist `sboms` + `sbom_components` + `findings`. | **PASS** |
| **INT-002** | `scans.ts` (`checkScanDuplicate` & `createLocalScan`) folder upload | Filters `bin/`, `obj/`, `.vs/`, `node_modules/`, and binaries, preventing `ERR_CONNECTION_RESET`. However, `toSend.slice(0, 450)` does not sort manifests first. | **NEEDS FIX** |
| **INT-003** | `POST /api/v1/scans/github` → `prepare_github` → `sboms` | SSRF checks block `localhost`, `127.0.0.1`, `169.254.169.254`, and non-GitHub hosts (`400`). Valid public repo completes and persists `commit_sha`. | **PASS** |
| **INT-004** | `POST /api/v1/scans/bulk` → `BulkScanService.submit_bulk` | Mixed CSV creates independent `scans` rows (`COMPLETED`, `SKIPPED`, `REGISTERED`) under `bulk_scan_id` with `bulk_name="QA_Bulk_Test"`. | **PASS** |
| **INT-005** | `GET /api/v1/scans/bulk/{id}` vs bulk status route | `GET /api/v1/scans/bulk/{bulk_id}` returned non-200 in E2E script; verify exact bulk status route (`frontend/src/api/scans.ts` vs `backend/app/api/v1/endpoints/bulk_scans.py`). | **FAIL** |
