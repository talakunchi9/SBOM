# 09 – Revised Implementation Plan

## Intentional Design Decisions (Do Not Change)
1. **Scan ID Hidden (`BUG-01` reclassified):** Scan ID is internal-only and must remain hidden across all UI views, popups, tables, and tooltips. Only **Module Name** should be restored in `ScanResultDetails.tsx`. Also remove the accidental `scan.id.slice(0, 5)` display in `Dashboard.tsx:1432`.
2. **Default Version `v1.0.0` (`BUG-02` reclassified):** New application/scan records default to `v1.0.0` when the user leaves version empty or omits it in API requests (without overwriting user-provided versions and without fabricating `v1.0.0` for imported SBOM components with unknown versions).
3. **No Popup Auto-Close (`BUG-03` reclassified):** `ScanResultDetails.tsx` intentionally stays open until manually closed. Only `Escape` key and backdrop-click close need to be added.

---

## Confirmed Fixes to Implement

1. **Module Name & Scan ID Hygiene (`BUG-01` partial + Dashboard leak):**
   - `frontend/src/pages/scans/ScanResultDetails.tsx`: Display `Module: ${job.appService || 'Main'}` in the header without `job.id` or `bulkId`.
   - `frontend/src/pages/dashboard/Dashboard.tsx`: Replace `scan.id.slice(0, 5)` fallback with `'v1.0.0'`.
2. **Result Popup Manual Close UX (`BUG-03` partial):**
   - `frontend/src/pages/scans/ScanResultDetails.tsx`: Add `Escape` key listener and backdrop `onClick={onClose}` (with `e.stopPropagation()` on the modal card).
3. **Default Version Consistency (`BUG-02` alignment):**
   - `backend/app/api/v1/endpoints/scans.py` (`local_scan`, `github_scan`) and `backend/app/services/bulk_scan_service.py` (`insert_bulk_row`, `submit_bulk`): Default empty/missing `version` to `"v1.0.0"` instead of `"UNKNOWN"`.
   - `frontend/src/api/scans.ts` (`createLocalScan`): Default empty `version` to `'v1.0.0'`.
4. **Folder Upload Manifest Prioritization & Skipped-File Warning (`BUG-04`):**
   - `frontend/src/api/scans.ts`: Sort `filterUploadableFolderFiles` so `isManifestRelativePath` manifests/lockfiles come **before** source files prior to `.slice(0, 450)`, and invoke an `onLimitWarning` callback when files are skipped so `SecurityScans.tsx` displays a clear warning toast.
5. **Bulk Scan Status Alignment (`BUG-05`):**
   - `backend/app/services/bulk_scan_service.py`: Include explicit `summary` counts (`total`, `completed`, `failed`, `running`, `registered`) in `get_bulk()`.
   - `backend/app/api/v1/endpoints/bulk_scans.py`: Expose `GET /api/v1/scans/bulk/{bulk_id}` alongside `GET /api/v1/bulk-scans/{bulk_id}` for consistent API routing.
