# 05 – Development Action Plan

Recommended execution order prioritizes **P0 Data Integrity & Compliance** fixes first, followed by **P1 Functional & UX** improvements, and **P2 Clarification & UI Polish**.

---

## Phase 1: P0 – Data Integrity, Uniqueness & Export Compliance

### Task 1.1 – Enforce Case-Insensitive Multi-Tenant Application Uniqueness (Issues 4 & 8)
- **Database (`S-BOM_update.sql` + new migration):**
  - Replace/augment `UNIQUE (organization_id, name)` on `applications` with a functional unique index:
    ```sql
    CREATE UNIQUE INDEX uq_applications_org_lower_name
    ON applications (organization_id, LOWER(btrim(name)));
    ```
  - Note: Check for any existing case-variant duplicate rows in `applications` before applying the index.
- **Backend (`backend/app/catalog/store.py` & `endpoints/catalog.py`):**
  - Update `find_application_by_name` to query `WHERE organization_id = ? AND LOWER(btrim(name)) = LOWER(?)`.
  - Keep `ensure_application` idempotent for automated scan ingestion, but add a strict `create_application_strict` path for `POST /api/v1/catalog/applications` that returns **HTTP 409 Conflict** (`DUPLICATE_APPLICATION`) if a case-insensitive match already exists in the same `organization_id`.
- **Frontend (`SecurityScans.tsx`, `AddInventoryComponent.tsx`, `ApplicationModuleSelect`):**
  - Display clear inline validation when a user types an application name matching an existing application (case-insensitive) and surface `409` errors cleanly.

### Task 1.2 – Move Export Centre Generation to Backend & Fix CERT-In Compliance (Issues 5 & 6)
- **Backend (`backend/app/export/formats.py` & `endpoints/boms.py`):**
  - Add a dedicated backend endpoint for CERT-In 28-Column Matrix generation using real persisted snapshot, component, vulnerability, and triage data.
  - Remove/replace all fabricated static values (`Target Service`, `Author Email`, `CVSS Vector`, `Remediation SLA Status`, `Digital Signature Status`, `Auditor Verification Signature`). If a field is unavailable, output `N/A` or `Not Available` rather than synthetic text.
  - For tamper-evidence/non-editability: provide a **PDF** or **signed/checksummed export bundle** (CSV/JSON + detached `SHA-256` manifest) alongside raw CSV.
- **Frontend (`frontend/src/pages/export/ExportCenter.tsx`):**
  - Wire CycloneDX, SPDX, CSV, XLSX, and CERT-In download buttons to `/api/v1/scans/{id}/export` and `/api/v1/boms/{id}/export` rather than building payloads solely from `AppStateContext`.

---

## Phase 2: P1 – Dashboard Accuracy, Inventory Upload & VM Filtering

### Task 2.1 – Align Dashboard Counts & Add Scan/Application Status Breakdown (Issues 1 & 3)
- **Backend (`backend/app/applications/dashboard.py`):**
  - Update `list_applications` `summary` to return distinct `total_applications`, `active_applications`, and `decommissioned_applications` counts.
  - Add `scan_status_counts`: `{ completed, failed, running, pending, cancelled }`.
- **Frontend (`frontend/src/pages/dashboard/Dashboard.tsx`):**
  - Filter `severityCounts` by `status === 'Open'` (or clearly label **Open Findings** vs **All Findings** and **Unique Critical CVEs** vs **Total Critical Findings**) so Card 5 (`Unique CVEs`) and `Threat Severity Breakdown` match their labels.
  - Display scan status breakdown (`Completed`, `Failed`, `Running/Pending`, `Cancelled`) in Card 3 (`Total Scans`) or its tooltip/subtext, and distinguish `Total` vs `Active` applications in Card 2.

### Task 2.2 – Restore & Unify Software Inventory SBOM Upload Workflow (Issue 9)
- **Frontend (`SoftwareInventory.tsx`, `UploadInventoryModal.tsx`):**
  - Re-enable the `"Upload File"` button in `SoftwareInventory.tsx` toolbar (currently commented out at lines 1272–1280).
  - Route CycloneDX/SPDX uploads through `POST /api/v1/scans/local` (or a unified backend SBOM ingestion endpoint) so uploaded SBOMs create proper `scans` + `sbom_snapshots` records and trigger OSV vulnerability matching instead of only inserting into `inventory_components`.

### Task 2.3 – Add Server-Side Filtering & Pagination for Vulnerability Management (Issue 10)
- **Backend (`backend/app/api/v1/endpoints/vulnerabilities.py` & `vuln_service`):**
  - Support query parameters on `GET /api/v1/vulnerabilities`: `severity`, `status`, `vex_status`, `application`, `module`, `q` (search), `sort_by`, `sort_dir`, `limit`, and `offset` (or cursor), plus server-computed summary counts.
- **Frontend (`frontend/src/pages/vulnerabilities/Vulnerabilities.tsx`):**
  - Align `criticalCount`, `highCount`, `mediumCount`, `lowCount` with active `statusFilter` (e.g., `Open` only by default or matching the filtered dataset) so `Fixed`/`Accepted` findings do not inflate active severity cards.
  - Consume server-side paginated/filtered responses when dataset size grows.

---

## Phase 3: P2 – Risk Methodology Documentation & Inventory Table Polish

### Task 3.1 – Document & Optionally Enhance Overall Risk Score (Issue 2)
- Document the current formula (`min(100, critical*10 + high*5 + medium*2 + low*1)`) in a tooltip/info popover on the `Overall Risk` card in `Dashboard.tsx`.
- Long-term: move risk calculation to the backend, exclude `Fixed`/`Accepted` findings, and factor in CVSS/EPSS/KEV and affected application count.

### Task 3.2 – Reduce Inventory Table Horizontal Clutter (Issue 7)
- In `frontend/src/pages/inventory/SoftwareInventory.tsx`, add a **Column Visibility toggle** (hiding secondary columns like `P-URL`, `FILE NAME`, or `OCCURRENCE` by default or merging `COMPONENT NAME` + `PACKAGE NAME` when identical) so the default view fits cleanly without horizontal scrolling.
