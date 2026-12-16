# 03 – Detailed Root Cause Analysis

---

## Module 1: Executive Dashboard

### Issue 1 – Critical Findings Count Discrepancy
- **Status:** Confirmed (Calculation & Metric Ambiguity)
- **Root Cause:**
  1. In `frontend/src/pages/dashboard/Dashboard.tsx`, **`Threat Severity Breakdown`** (`severityCounts`, lines 180–205) iterates over **all** rows in `filteredVulnerabilities`, counting **finding occurrences** (if the same CVE affects 3 components or modules, it is counted 3 times) and **does not filter by `status === 'Open'`**, so `Fixed` and `Accepted` findings are still counted in `Critical`, `High`, `Medium`, `Low`, and `totalCves`.
  2. By contrast, **Card 5 (`Unique CVEs`)** (lines 954–979) displays `uniqueCveSet.size` and subtext `{uniqueCriticalCveCount} critical findings`, where `uniqueCriticalCveCount` is `criticalCveSet.size` — the count of **unique Critical CVE IDs**, not total critical finding rows.
  3. Meanwhile, **Card 1 (`Overall Risk`)** footer (line 861) explicitly filters `filteredVulnerabilities.filter((v) => v.status === 'Open').length` for `active risk exposure`.
- **Impact:** Users see one number in the `Unique CVEs` card subtext (`X critical findings`) and a different number in `Threat Severity Breakdown` (`Critical: Y`), and remediating a finding to `Fixed` does not reduce the severity breakdown count.

### Issue 2 – Overall Risk Calculation
- **Status:** Confirmed (Clarification Needed + Frontend-Only Formula)
- **Exact Formula Observed (`frontend/src/pages/dashboard/Dashboard.tsx`, lines 270–289):**
  ```ts
  const rawScore =
    severityCounts.critical * 10 +
    severityCounts.high * 5 +
    severityCounts.medium * 2 +
    severityCounts.low * 1;
  // Cap at 100; if rawScore === 0 and projects exist, fallback to avg(p.riskScore) * 10
  overallRiskIndex = Math.min(100, Math.round(rawScore));
  ```
- **Thresholds (`Dashboard.tsx`):**
  - `60–100`: `CRITICAL`
  - `20–59`: `AT RISK`
  - `0–19`: `SECURE`
- **Key Gaps:**
  - Calculated **entirely in the frontend** (`Dashboard.tsx`), not in the backend.
  - Does **not** consider CVSS scores directly, EPSS exploitability, CISA KEV status, or number of affected applications.
  - Because `severityCounts` includes `Fixed` and `Accepted` findings, resolving vulnerabilities does not lower `overallRiskIndex` as expected.

### Issue 3 – Application and Scan Status Visibility
- **Status:** Confirmed (Missing Feature in Backend & Frontend)
- **Root Cause:**
  1. In `backend/app/applications/dashboard.py` (`list_applications`, lines 214–228), the `summary` object returns:
     - `"application_count": project_count`
     - `"active_applications": project_count`
     Both fields are assigned the **exact same value** (`project_count`), because decommissioned applications are filtered out before counting when `include_decommissioned=False`. There is no separate `total_applications` vs `active_applications` vs `decommissioned_applications` breakdown.
  2. `list_applications` only returns `"total_scans"` as a single integer and does **not** return per-status scan counts (`COMPLETED`, `FAILED`, `RUNNING`, `PENDING`, `CANCELLED`).
  3. In `Dashboard.tsx` (Card 3 `Total Scans`, lines 900–925), the UI renders `filteredScans.filter((s) => !s.isBulkAggregate).length` and `{completedScansCount} completed runs`, hiding failed, running, pending, and cancelled scan counts.

---

## Module 2: Security Scans

### Issue 4 – Duplicate Application Names
- **Status:** Confirmed (Backend & Database Bug)
- **Root Cause:**
  1. **Database Constraint (`S-BOM_update.sql`, line 174):**
     `CONSTRAINT projects_organization_id_name_key UNIQUE (organization_id, name)`
     PostgreSQL `TEXT` equality is **case-sensitive**. `"WorkforceEdge"`, `"workforceEdge"`, and `"WORKFORCEEDGE"` are allowed as three separate rows in the same `organization_id`.
  2. **Backend Lookup (`backend/app/catalog/store.py`, lines 197–207):**
     `find_application_by_name` runs `WHERE organization_id = ? AND name = ?`. While it calls `.strip()`, it is case-sensitive.
  3. **Silent Conflict on Explicit Create (`catalog/store.py` lines 243–282 & `endpoints/catalog.py` lines 27–65):**
     `POST /api/v1/catalog/applications` calls `create_application` → `ensure_application`, which executes `ON CONFLICT (organization_id, name) DO NOTHING` and returns HTTP `201` with the existing application rather than rejecting explicit duplicate creation with `409 Conflict`.
- **Multi-Tenant Requirement:** Uniqueness must remain scoped to `organization_id` so different tenants can use the same application name, while preventing case-insensitive duplicates within one organization: `UNIQUE (organization_id, LOWER(btrim(name)))`.

---

## Module 3: Export Centre

### Issue 5 – CERT-In CSV Editability
- **Status:** Confirmed (Expected CSV Behaviour + Fabricated Compliance Fields)
- **Root Cause:**
  1. In `frontend/src/pages/export/ExportCenter.tsx` (`handleExportCertIn28Col`, lines 311–395), the export produces a plain `.csv` file (`text/csv;charset=utf-8;`). CSV is an unencrypted, editable text format by nature.
  2. **Critical Finding — Fabricated Static Values:** `handleExportCertIn28Col` hardcodes several regulatory/security fields instead of reading real data:
     - `Target Service` (line 348): `"${c.project}-core"` (ignores actual module name)
     - `Author Email` (line 354): `"security@${c.supplier...}.org"` (synthetic)
     - `Cryptographic Hash Algorithm` (line 355): `"SHA-256"` even when `c.sha256` is empty
     - `CVSS Vector` (line 363): hardcoded `"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`
     - `Remediation SLA Status` (line 371): hardcoded `"Within SLA (4 days remaining)"`
     - `Digital Signature Status` (line 373): hardcoded `"Verified (NIST P-256 ECDSA)"`
     - `Auditor Verification Signature` (line 374): hardcoded `"SQUAD1-CERTIN-VERIFIED-V2"`

### Issue 6 – Export Data Accuracy
- **Status:** Confirmed (Architecture / Integration Gap)
- **Root Cause:**
  - `ExportCenter.tsx` generates **all** exports (CSV, JSON, CERT-In, CycloneDX 1.5, SPDX 2.3, OpenVEX, CRA Dossier, In-Toto Attestation) **client-side** from `AppStateContext` (`components` and `vulnerabilities`).
  - It does **not** invoke the backend export engine (`backend/app/export/formats.py` via `/api/v1/scans/{id}/export` or `/api/v1/boms/{id}/export`), which has access to the persisted `sbom_snapshots`, `sbom_components`, `sbom_dependencies` graph, `cpe`, `raw_metadata`, `usage_status`, `declared_version`, `latest_version`, and `version_confidence`.
  - Consequently, client-side exports miss transitive dependency graph edges, real hashes, and backend-resolved metadata.

---

## Module 4: Software Inventory

### Issue 7 – UI Clutter
- **Status:** Confirmed (Frontend Usability Issue)
- **Root Cause:**
  - `frontend/src/pages/inventory/SoftwareInventory.tsx` (lines 1420–1438) renders a **13-column** table (`min-w-[1100px]`) with `APPLICATION NAME`, `MODULE NAME`, `COMPONENT NAME`, `PACKAGE NAME`, `VERSION`, `USAGE STATUS`, `OCCURRENCE`, `FILE NAME`, `LICENSE`, `VULNERABILITIES`, `P-URL`, `AVERAGE RISK LEVEL`, and `ACTIONS`.
  - Combined with the top toolbar (`ScopeSelector`, search box, `Filters` toggle, `Show decommissioned`, `Add Inventory`, `Export CSV`) and expandable 5-dropdown filter panel, the table forces horizontal scrolling on standard laptop viewports.

### Issue 8 – Duplicate Application Entry
- **Status:** Confirmed (Same Root Cause as Issue 4 + Free-Text Entry)
- **Root Cause:**
  - `frontend/src/pages/inventory/AddInventoryComponent.tsx` (lines 213–223) uses `ApplicationModuleSelect`, which allows typing a new application name freely and submitting to `POST /api/v1/inventory/components`.
  - Backend `scan_service.bind_inventory_item` calls `catalog.ensure_named` → `ensure_application`, which performs case-sensitive lookup (`WHERE organization_id = ? AND name = ?`) against the case-sensitive `UNIQUE (organization_id, name)` constraint in `applications`. Case variants create duplicate application entries without validation warnings.

### Issue 9 – SBOM Upload Workflow
- **Status:** Confirmed (Broken / Fragmented UX + Missing Scan Pipeline)
- **Root Cause:**
  1. In `frontend/src/pages/inventory/SoftwareInventory.tsx` (lines 1272–1280), the `"Upload File"` button (`onClick={() => setUploadInventoryModalOpen(true)}`) is **commented out**, removing direct SBOM/file upload from the Inventory page toolbar.
  2. `UploadInventoryModal.tsx` is only reachable via `/software-inventory/add` (`AddInventoryComponent.tsx`), and when used (lines 391–405), it parses CycloneDX/SPDX **on the frontend** (`parseUploadedSbom.ts`) and posts raw items to `POST /api/v1/inventory/components` (`backend/app/api/v1/endpoints/inventory.py`).
  3. Unlike `/api/v1/scans/local`, `POST /api/v1/inventory/components` only writes to `inventory_components` and **does not** create a scan record, SBOM snapshot, or run OSV vulnerability matching.

---

## Module 5: Vulnerability Management

### Issue 10 – Filters & Optimization
- **Status:** Confirmed (Missing Backend Filtering/Pagination + Counter Mismatch)
- **Root Cause:**
  1. `GET /api/v1/vulnerabilities` (`backend/app/api/v1/endpoints/vulnerabilities.py`, lines 13–33) only accepts `scope` (`latest` | `all`), `scan_id`, and `include_decommissioned`. It provides **no** server-side filtering (`severity`, `status`, `vex_status`, `application`, `module`, `search`), **no** server-side sorting, and **no** pagination (`limit`/`offset` or cursor).
  2. `frontend/src/pages/vulnerabilities/Vulnerabilities.tsx` (lines 310–420) fetches the full dataset and executes all filtering, `autoClosedFromTriage` merging, and pagination client-side in `useMemo`.
  3. Severity summary counters (`criticalCount`, `highCount`, `mediumCount`, `lowCount` at lines 313–316) are computed from `projectScopedVulns` **before** `statusFilter`, `selectedSeverity`, `vexFilter`, and `searchQuery` are applied — meaning `Fixed` and `Accepted` findings still inflate the top severity counters.
