# 01 – Executive Summary

## Overview

This assessment evaluates **10 review feedback items** raised by **Rishabh Singh** across the **5 active Version 1 modules** of the SBOM platform:

1. **Executive Dashboard** (Issues 1–3)
2. **Security Scans** (Issue 4)
3. **Export Centre** (Issues 5–6)
4. **Software Inventory** (Issues 7–9)
5. **Vulnerability Management** (Issue 10)

Every issue was investigated against the live repository (`frontend/`, `backend/`, and `S-BOM_update.sql`). **All 10 issues are confirmed** as genuine bugs, calculation ambiguities, missing features, or architectural integration gaps.

---

## Key Systemic Findings

1. **Frontend-Heavy Business Logic & Metrics (Dashboard, Export Centre, Vulnerabilities)**
   - **Dashboard Risk Score & Counts:** `overallRiskIndex`, `severityCounts`, and `uniqueCveSet` are computed client-side in `Dashboard.tsx` rather than in a single canonical backend aggregation endpoint. `Dashboard.tsx` mixes finding-level counts (`Threat Severity Breakdown`) with unique-CVE-level counts (`Unique CVEs` subtext) and does not exclude `Fixed` or `Accepted` vulnerabilities from severity totals.
   - **Client-Side Exports:** `ExportCenter.tsx` generates CycloneDX, SPDX, OpenVEX, CRA Dossier, In-Toto Attestation, and CERT-In CSV exports client-side from `AppStateContext` instead of calling the backend export engine (`/api/v1/scans/{id}/export` and `/api/v1/boms/{id}/export` in `backend/app/export/formats.py`). The client-side CERT-In CSV also contains hardcoded/fabricated compliance values.
   - **Client-Side Filtering & Pagination:** `Vulnerabilities.tsx` loads all scoped vulnerabilities and performs search, severity, status, VEX filtering, triage merging, and pagination in memory, while `GET /api/v1/vulnerabilities` lacks query-level filter/pagination parameters.

2. **Case-Sensitive Application Uniqueness & Silent Deduplication (Security Scans & Inventory)**
   - The `applications` table in `S-BOM_update.sql` enforces `UNIQUE (organization_id, name)` using case-sensitive `TEXT` equality, and `CatalogStore.find_application_by_name` (`backend/app/catalog/store.py`) queries `WHERE organization_id = ? AND name = ?`.
   - Consequently, `"MyApp"` and `"myapp"` are treated as distinct applications in the same organization. Additionally, `ensure_application` uses `ON CONFLICT ... DO NOTHING` and returns HTTP `201` on `POST /api/v1/catalog/applications` instead of returning `409 Conflict` for explicit duplicate registration.

3. **Fragmented Inventory SBOM Upload Workflow**
   - In `SoftwareInventory.tsx`, the `"Upload File"` button is commented out, forcing users to navigate to `/software-inventory/add` (`AddInventoryComponent.tsx`) or `/security-scans/new`.
   - When `UploadInventoryModal.tsx` is used, it parses CycloneDX/SPDX files on the frontend (`parseUploadedSbom.ts`) and inserts directly via `POST /api/v1/inventory/components`, bypassing backend SBOM snapshot creation and OSV vulnerability scanning.

---

## Priority Breakdown

| Priority | Count | Issues |
| :--- | :---: | :--- |
| **P0 – High (Data Integrity / Security / Compliance)** | 4 | Issue 4 (Duplicate Apps), Issue 5 (CERT-In Fabricated/Editable Export), Issue 6 (Client-Side Export Accuracy), Issue 8 (Inventory Duplicate App Entry) |
| **P1 – Medium (Accuracy / Usability / Core UX)** | 4 | Issue 1 (Critical Findings Discrepancy), Issue 3 (App & Scan Status Visibility), Issue 9 (SBOM Upload Workflow), Issue 10 (VM Filtering & Backend Optimization) |
| **P2 – Low / Clarification & UI Polish** | 2 | Issue 2 (Risk Score Formula Clarification), Issue 7 (Inventory Table UI Clutter) |
