# 08 – Bug Report (Updated Post-Implementation)

## 1. Fixed Defects

| Bug ID | Module | Layer | Description | Root Cause | Resolution & Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **BUG-01B** | Result Popup & Dashboard | Frontend | Module Name hidden in `ScanResultDetails`; `Dashboard.tsx:1432` & `UploadInventoryModal.tsx:419` leaked `scan.id` | Commented-out subtitle in `ScanResultDetails.tsx`; `scan.id.slice(0, 5)` fallback in `Dashboard.tsx`; `res.scan_id.slice(0, 8)` in `UploadInventoryModal.tsx` | **FIXED** — Restored `Module: <name>` without `Scan ID`; removed `scan.id` from `Dashboard.tsx` and `UploadInventoryModal.tsx`. |
| **BUG-03B** | Result Popup | Frontend | `Escape` key and backdrop click did not close `ScanResultDetails` | Missing `keydown` listener and backdrop `onClick` | **FIXED** — Added `Escape` listener and backdrop `onClick={onClose}` (with `stopPropagation` on modal card). |
| **BUG-04** | File/Folder Upload | Frontend | Folder upload `slice(0, 450)` did not prioritize manifests/lockfiles and silently dropped extra files | Unsorted array before `.slice(0, 450)` in `frontend/src/api/scans.ts` | **FIXED** — Sorted `isManifestRelativePath` files first before slicing and added `onLimitWarning` toast in `AppStateContext.tsx` and `UploadInventoryModal.tsx`. |
| **BUG-05** | Bulk Scan | Backend | `GET /api/v1/scans/bulk/{bulk_id}` missing route alias and `get_bulk` lacked explicit `summary` object | Route only registered at `/api/v1/bulk-scans/{bulk_id}` | **FIXED** — Added `/api/v1/scans/bulk/{bulk_id}` alias in `bulk_scans.py` and `summary` counts in `bulk_scan_service.py`. |

---

## 2. Intentional Design Decisions (Not Defects)

| Original ID | Area | Behaviour | Status |
| :--- | :--- | :--- | :--- |
| **BUG-01A** | Scan ID Visibility | Scan ID is internal-only and must stay hidden from all UI views, popups, tables, and toasts. | **INTENTIONAL** |
| **BUG-02** | Default Version `v1.0.0` | New application/scan records default to `v1.0.0` when version is empty/omitted (aligned across `scans.py`, `bulk_scan_service.py`, `scans.ts`, `AppStateContext.tsx`, `ScanResultDetails.tsx`). Imported SBOM components keep their actual or unknown versions. | **INTENTIONAL (Aligned)** |
| **BUG-03A** | Popup Auto-Close | `ScanResultDetails` intentionally stays open until manually closed; toasts remain separate (`4000ms`). | **INTENTIONAL** |
