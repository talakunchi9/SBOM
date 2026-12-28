# SBOM Platform — Technical Flow, API & Database Mapping

## 1. End-to-End User & System Flow

```mermaid
flowchart TD
    A["1. Open Platform (/dashboard)"] --> B["2. Select or Create Application and Module"]
    B --> C{"3. Choose Scan / Ingestion Source"}
    C -->|"Local File / Archive / Folder (max 5 GB)"| D["POST /api/v1/scans/local"]
    C -->|"GitHub URL (+ optional PAT)"| E["POST /api/v1/credentials/github + POST /api/v1/scans/github"]
    C -->|"Bulk CSV / XLSX Matrix"| F["POST /api/v1/scans/bulk"]
    C -->|"Upload SBOM File (Inventory)"| G["POST /api/v1/scans/local"]
    D --> H["4. Background Orchestrator (QUEUED -> COMPLETED)"]
    E --> H
    F --> H
    G --> H
    H --> I{"Components Found?"}
    I -->|"0 Components"| J["NoDependenciesModal + Warning Toast"]
    I -->|"> 0 Components"| K["5. View Results Across Platform"]
    K --> L["Software Inventory (/software-inventory)"]
    K --> M["Vulnerability Management (/vulnerabilities)"]
    K --> N["Export Center (/export-center)"]
    K --> O["Executive Dashboard (/dashboard)"]
```

---

## 2. Frontend ↔ Backend Transport

- **Dev Proxy ([vite.config.ts](file:///c:/Users/Dell/Desktop/SBOM/frontend/vite.config.ts))**: Proxies `/api/*` from `:5173` to `http://127.0.0.1:8080` with a 30-minute timeout for large uploads.
- **HTTP Client ([http.ts](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/api/http.ts))**: Sends `X-Organization-Id: default` on all requests, preserves multipart boundaries for `FormData`, and unwraps the standard JSON envelope:
  ```json
  { "success": true, "data": { ... } }
  ```

---

## 3. API & Database Table Mapping by Module

### 3.1 Executive Dashboard (`/dashboard`)
| Capability | HTTP Route | Backend Handler | Database Table(s) |
|---|---|---|---|
| Portfolio risk & app counts | `GET /api/v1/applications` | [applications.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/applications.py) | `applications`, `modules`, `scans`, `findings` |
| Scan run counts & statuses | `GET /api/v1/scans` | [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py) | `scans`, `applications`, `modules` |
| Unique CVEs & severity breakdown | `GET /api/v1/vulnerabilities` | [vulnerabilities.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/vulnerabilities.py) | `findings`, `vulnerabilities`, `sbom_components`, `vulnerability_triage`, `applications` |

### 3.2 Applications & Modules (`/software-inventory/applications`)
| Capability | HTTP Route | Backend Handler | Database Table(s) |
|---|---|---|---|
| List Applications | `GET /api/v1/catalog/applications` | [catalog.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/catalog.py) | `applications` |
| Create Application | `POST /api/v1/catalog/applications` | [catalog.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/catalog.py) | `applications`, `organizations` |
| List Modules for Application | `GET /api/v1/catalog/applications/{application_id}/modules` | [catalog.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/catalog.py) | `modules`, `applications` |
| Create Module | `POST /api/v1/catalog/applications/{application_id}/modules` | [catalog.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/catalog.py) | `modules`, `applications` |
| Decommission / Reactivate App | `PATCH /api/v1/applications/{application_id}/lifecycle-status` | [applications.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/applications.py) | `applications`, `audit_logs` |

### 3.3 Security Scans (`/security-scans/*`)
| Capability | HTTP Route | Backend Handler | Database Table(s) & Storage |
|---|---|---|---|
| Preflight duplicate check | `POST /api/v1/scans/preflight-check` | [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py) | `scans`, `applications`, `modules` |
| Local / Folder / SBOM scan (max 5 GB) | `POST /api/v1/scans/local` | [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py) | `LocalStore` (disk), `scans`, `applications`, `modules`, `audit_logs` |
| GitHub repository scan | `POST /api/v1/scans/github` | [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py) | `scans`, `credentials`, `applications`, `modules`, `audit_logs` |
| Bulk CSV / XLSX scan | `POST /api/v1/scans/bulk` | [bulk_scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/bulk_scans.py) | `scans`, `applications`, `modules`, `audit_logs` |
| Bulk batch status & results | `GET /api/v1/bulk-scans/{bulk_id}` & `/results` | [bulk_scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/bulk_scans.py) | `scans`, `sboms`, `sbom_components`, `findings` |
| Bulk lifecycle toggle | `PATCH /api/v1/bulk-scans/{bulk_id}/lifecycle-status` | [bulk_scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/bulk_scans.py) | `applications`, `scans`, `audit_logs` |
| Scan details & live status | `GET /api/v1/scans/{scan_id}` & `/status` | [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py) | `scans` |
| Scan execution events | `GET /api/v1/scans/{scan_id}/events` | [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py) | `scans`, `audit_logs` |
| Rescan or Cancel job | `POST /api/v1/scans/{scan_id}/rescan` & `/cancel` | [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py) | `scans`, `audit_logs` |

### 3.4 Software Inventory (`/software-inventory/*`)
| Capability | HTTP Route | Backend Handler | Database Table(s) |
|---|---|---|---|
| List inventory components | `GET /api/v1/inventory/components` | [inventory.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/inventory.py) | `inventory_components`, `sbom_components`, `applications`, `modules` |
| Add manual components | `POST /api/v1/inventory/components` | [inventory.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/inventory.py) | `inventory_components`, `inventory_change_log`, `applications`, `modules` |
| Delete manual component | `DELETE /api/v1/inventory/components/{component_id}` | [inventory.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/inventory.py) | `inventory_components`, `inventory_change_log` |
| Upload SBOM File (Inventory) | `POST /api/v1/scans/local` | [scans.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/scans.py) | `LocalStore`, `scans`, `sboms`, `sbom_components`, `findings` |
| Package occurrences & history | `GET /api/v1/packages/occurrences` & `/{name}/history` | [inventory.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/inventory.py) | `sbom_components`, `inventory_components`, `scans`, `applications`, `modules` |
| Inventory change audit log | `GET /api/v1/inventory/audit-log` | [inventory.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/inventory.py) | `inventory_change_log` |

### 3.5 Vulnerability Management (`/vulnerabilities/*`)
| Capability | HTTP Route | Backend Handler | Database Table(s) |
|---|---|---|---|
| Filtered & paginated CVEs | `GET /api/v1/vulnerabilities` | [vulnerabilities.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/vulnerabilities.py) | `findings`, `vulnerabilities`, `sbom_components`, `vulnerability_triage`, `applications`, `modules` |
| Scan-specific findings | `GET /api/v1/scans/{scan_id}/vulnerabilities` | [vulnerabilities.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/vulnerabilities.py) | `findings`, `vulnerabilities`, `sbom_components`, `vulnerability_triage` |
| List triage states | `GET /api/v1/vulnerabilities/triage` | [vulnerabilities.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/vulnerabilities.py) | `vulnerability_triage` |
| Update CVE / VEX status | `PATCH /api/v1/vulnerabilities/{cve_id}/status` | [vulnerabilities.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/vulnerabilities.py) | `vulnerability_triage`, `findings`, `audit_logs` |
| CVE triage history | `GET /api/v1/vulnerabilities/{cve_id}/history` | [vulnerabilities.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/vulnerabilities.py) | `audit_logs`, `vulnerability_triage`, `findings` |
| Export VEX Report (JSON) | Client-side OpenVEX v0.2.0 builder | [Vulnerabilities.tsx](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/pages/vulnerabilities/Vulnerabilities.tsx) | Derived from `/api/v1/vulnerabilities` + `vulnerability_triage` |

### 3.6 Export Center & BOM Snapshots (`/export-center`)
| Capability | HTTP Route | Backend Handler | Database Table(s) |
|---|---|---|---|
| Scan SBOM & dependency graph | `GET /api/v1/scans/{scan_id}/sbom`, `/components`, `/dependencies` | [boms.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/boms.py) | `sboms`, `sbom_components`, `scans` |
| Export CycloneDX / SPDX / CSV / XLSX | `GET /api/v1/scans/{scan_id}/export?format=...` | [boms.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/boms.py) | `sboms`, `sbom_components`, `findings`, `vulnerabilities` |
| BOM snapshot lookup & export | `GET /api/v1/boms/{bom_id}` & `/export` | [boms.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/boms.py) | `sboms`, `sbom_components`, `findings` |
| Application BOM history | `GET /api/v1/applications/{application_id}/boms` | [boms.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/boms.py) | `sboms`, `scans`, `applications` |

### 3.7 Credentials, Webhooks, Audit, Health & Compatibility
| Capability | HTTP Route | Backend Handler | Database Table(s) |
|---|---|---|---|
| GitHub PAT management | `POST / GET /api/v1/credentials/github`, `DELETE /{cred_id}` | [credentials.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/credentials.py) | `credentials` |
| GitHub webhook trigger | `POST /api/v1/github/webhooks` | [webhooks.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/webhooks.py) | `scans`, `applications`, `modules`, `audit_logs` |
| Organization audit log | `GET /api/v1/audit-log` | [audit.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/audit.py) | `audit_logs` |
| Health & metrics | `GET /health/live`, `/health/ready`, `GET /metrics.json` | [health.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/health.py) | PostgreSQL connectivity & `LocalStore` |
| Legacy aliases | `/api/v1/projects`, `/api/v1/catalog/projects*`, `/api/v1/scans/bulk/{bulk_id}` | `applications.py`, `catalog.py`, `bulk_scans.py` | Mapped to `applications`, `modules`, `scans` |

---

## 4. PostgreSQL Data Ownership Summary

| Table | Stored Data | Written By | Read By |
|---|---|---|---|
| `organizations` | Tenant configuration | Migrations / Catalog init | All tenant-scoped queries |
| `applications` | Parent Applications & `lifecycle_status` | `catalog.py`, `applications.py`, `scans.py` | Dashboard, Catalog, Scans, Inventory, VM |
| `modules` | Child Modules under Applications | `catalog.py`, `scans.py`, `bulk_scans.py` | Catalog, Scans, Inventory, Export, VM |
| `scans` | Scan jobs, status, stage, source payload, bulk parent/row links | `scans.py`, `bulk_scans.py`, `orchestrator.py` | Security Scans, Dashboard, Export |
| `sboms` | Immutable SBOM snapshot metadata & dependency edges | `orchestrator.py` (`boms.save_snapshot`) | `boms.py`, Export Center, Inventory |
| `sbom_components` | Extracted packages, PURLs, licenses, `usage_status` | `orchestrator.py` | `boms.py`, Inventory, VM, Export |
| `inventory_components` | Manually added / spreadsheet inventory components | `inventory.py` | Software Inventory |
| `inventory_change_log` | Inventory additions and deletions | `inventory.py` | Inventory Audit Log |
| `vulnerabilities` | Normalized CVE advisory records & CVSS metadata | `orchestrator.py` (OSV / MITRE lookup) | `vulnerabilities.py`, Export |
| `findings` | Scan/component-to-CVE matches & fixed versions | `orchestrator.py` | Dashboard, VM, Export, Scans |
| `vulnerability_triage` | User triage (`Open`, `Fixed`, `Accepted`) & VEX status | `vulnerabilities.py`, `orchestrator.py` (auto-close) | VM, Dashboard, OpenVEX Export |
| `audit_logs` | Organization-wide scan, lifecycle & triage events | `scans.py`, `applications.py`, `vulnerabilities.py`, `orchestrator.py` | Audit Logs tab, CVE History |
| `credentials` | Encrypted GitHub PAT references | `credentials.py` | `orchestrator.py` (GitHub clone) |

---

## 5. Core Integration Sequences

### 5.1 Local Scan Upload, Polling & Zero-Dependency Handling

```mermaid
sequenceDiagram
    actor User
    participant UI as SecurityScans.tsx
    participant Ctx as AppStateContext.tsx
    participant API as scans.py
    participant Orch as orchestrator.py
    participant DB as PostgreSQL

    User->>UI: Select Application, Module, and Local Source
    UI->>API: POST /api/v1/scans/preflight-check
    API->>DB: Query scans for duplicate hash or target
    API-->>UI: DuplicateCheckResult
    User->>UI: Launch Scan
    UI->>Ctx: startScan(params)
    Ctx->>API: POST /api/v1/scans/local (4 MB chunks, max 5 GB)
    API->>DB: Insert QUEUED row in scans
    API-->>Ctx: 202 Accepted (scan_id)
    loop Every 4s while scan is open
        Ctx->>API: GET /api/v1/scans/{id}/status and /events
        API-->>Ctx: Stage and event logs
    end
    Orch->>DB: Save sboms, sbom_components, vulnerabilities, findings
    Ctx->>API: GET /api/v1/scans/{id}/components and /vulnerabilities
    API-->>Ctx: Loaded component and CVE counts
    alt componentsFound == 0 and cvesFound == 0
        UI-->>User: Show NoDependenciesModal + Warning Toast
    else componentsFound > 0
        UI-->>User: Show ScanResultDetails + Success Toast
    end
```

### 5.2 Vulnerability Triage, OpenVEX & SBOM Export

```mermaid
sequenceDiagram
    actor User
    participant VM as Vulnerabilities.tsx
    participant VAPI as vulnerabilities.py
    participant Exp as ExportCenter.tsx
    participant BAPI as boms.py
    participant DB as PostgreSQL

    User->>VM: Filter by Severity, Status, VEX, Application, Module
    VM->>VAPI: GET /api/v1/vulnerabilities?scope=latest&limit=15
    VAPI->>DB: Query findings, vulnerabilities, vulnerability_triage
    VAPI-->>VM: Paginated findings + severity counters
    User->>VM: Update CVE status / VEX decision
    VM->>VAPI: PATCH /api/v1/vulnerabilities/{cve_id}/status
    VAPI->>DB: Upsert vulnerability_triage + insert audit_logs
    User->>VM: Export VEX Report (JSON)
    VM-->>User: Download OpenVEX v0.2.0 JSON
    User->>Exp: Export CycloneDX 1.5 / SPDX 2.3 / CSV / XLSX
    Exp->>BAPI: GET /api/v1/scans/{scan_id}/export?format=...
    BAPI->>DB: Read sboms, sbom_components, findings
    BAPI-->>User: Download formatted SBOM artifact
```

---

## 6. Standardized API Error Contract

| HTTP Status | Error Code | Trigger Condition |
|---|---|---|
| `400` | `EMPTY_FILE` | Uploaded file or folder contains only 0-byte files |
| `400` | `INVALID_SBOM` | Malformed JSON, XML, or invalid CycloneDX/SPDX header |
| `400` | `UNSUPPORTED_FILE` | File or folder contains no supported archive or manifest |
| `400` | `INVALID_INPUT` | Missing required fields or unsafe path |
| `409` | `APPLICATION_DECOMMISSIONED` | Scan or bulk row targets a decommissioned Application |
| `413` | `UPLOAD_TOO_LARGE` | Single file or cumulative folder upload exceeds `5 GB` |
