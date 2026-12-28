# SBOM Platform — System Architecture

## 1. Purpose & Scope

The SBOM Platform is a full-stack Software Bill of Materials (SBOM), Software Composition Analysis (SCA), and Vulnerability Management system. It provides continuous visibility into software dependencies, licensing metadata, source-level usage status, vulnerability exposure, VEX triage, and compliance exports across multi-module applications.

### Core Functional Modules
- **Executive Dashboard (`/dashboard`)**: Portfolio risk scoring, severity distribution, active vs. total applications, scan status visibility, and risk trend telemetry.
- **Security Scans (`/security-scans`)**: Local file, archive, and folder scanning (up to 5 GB streamed), GitHub repository scanning, bulk CSV/XLSX matrix scanning, live pipeline monitoring, scan history, rescan/cancel controls, and audit logs.
- **Export Center (`/export-center`)**: Application- and module-scoped SBOM exports in **CycloneDX 1.5 JSON**, **SPDX 2.3 JSON**, **CSV**, **XLSX**, and **CERT-In** formats.
- **Software Inventory (`/software-inventory`)**: Package catalog across applications and modules, dependency usage classification, occurrence tracking, and direct **Upload SBOM File** ingestion.
- **Vulnerability Management (`/vulnerabilities`)**: Server-filtered and paginated CVE findings, CVSS scoring, VEX triage lifecycle (`Open`, `Fixed`, `Accepted`, `False Positive`), branch-aware fixed-version remediation guidance, and **OpenVEX v0.2.0 JSON** export.

---

## 2. High-Level System Architecture

```mermaid
flowchart LR
    UI["React + TypeScript SPA (Vite :5173)"] -->|"REST /api/v1/* + Multipart Upload"| API["FastAPI Application Server (:8080)"]
    API -->|"SQL Queries & Transactions"| PG[("PostgreSQL Database")]
    API -->|"Streamed Archives & SBOMs"| OBJ[("Local Object Store")]
    API -->|"Queue Scan Jobs"| ORCH["Background Scan Orchestrator (4 Workers)"]
    ORCH -->|"Read Staged Upload / Git Clone"| OBJ
    ORCH -->|"Detect, Parse & Analyze Usage"| SCAN["Scanner & Two-Way Source Engine"]
    SCAN -->|"Advisory & Fixed-Version Lookup"| OSV["OSV / MITRE Vulnerability Providers"]
    SCAN -->|"Persist Snapshots, Components & Findings"| PG
```

### Architectural Characteristics
- **Decoupled Three-Tier Design**: React SPA frontend, FastAPI stateless REST API + asynchronous worker pool, and PostgreSQL + Object Storage persistence.
- **Asynchronous Scan Execution**: Upload and Git requests validate inputs, stage artifacts, persist a `QUEUED` scan record (`202 Accepted`), and offload heavy parsing and advisory correlation to background worker threads.
- **Streamed Ingestion**: Large file/archive uploads (up to 5 GB) stream directly to disk in 4 MB chunks without buffering full payloads in application memory.

---

## 3. Domain & Data Architecture

### Entity Hierarchy

```text
Organization
 └── Application (Parent Entity — Active / Decommissioned)
      └── Module (Child Entity — Deployable Unit or Repository)
           └── Scan Execution (Local / GitHub / Bulk)
                └── SBOM Snapshot (Versioned Bill of Materials)
                     ├── SBOM Components (Packages, Versions, PURLs, Licenses, Usage Status)
                     ├── Dependency Graph Edges (Direct & Transitive)
                     └── Vulnerability Findings & Triage (CVEs, CVSS, Fixed Versions, VEX Status)
```

### Entity Relationship Diagram

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ APPLICATIONS : "owns"
    APPLICATIONS ||--o{ MODULES : "contains"
    MODULES ||--o{ SCANS : "executes"
    SCANS ||--o| SBOMS : "produces"
    SBOMS ||--o{ SBOM_COMPONENTS : "contains"
    SBOM_COMPONENTS ||--o{ FINDINGS : "exposes"
    VULNERABILITIES ||--o{ FINDINGS : "references"
    ORGANIZATIONS ||--o{ VULNERABILITY_TRIAGE : "manages"
    ORGANIZATIONS ||--o{ AUDIT_LOGS : "records"
```

### Domain Rules
- **Application vs. Module Separation**: An **Application** represents the parent product or business system; a **Module** represents an individual service, library, or repository within that Application.
- **Bulk Matrix Grouping**: Bulk spreadsheet uploads (`CSV`, `XLSX`, `XLS`) group multiple modules under their parent Applications and associate all child scans under a single Bulk Scan batch named after the uploaded file.
- **Lifecycle Isolation**: Applications marked **Decommissioned** are excluded from active Dashboard metrics, Inventory views, and Vulnerability counts unless `include_decommissioned=true` is explicitly requested.
- **Snapshot Immutability**: Every completed scan creates an immutable SBOM snapshot, preserving historical component and vulnerability states across versions.

---

## 4. Application Layer Architecture

### 4.1 Frontend Architecture (`frontend/src/`)
- **Framework & Tooling**: React 18, TypeScript, Vite 6, React Router v6, Tailwind CSS, Recharts, SheetJS (`xlsx`).
- **Global State (`context/AppStateContext.tsx`)**: Manages application/module catalogs, scan history, live polling (4-second interval for active scans), inventory components, vulnerability triage state, and user notifications.
- **Typed API Layer (`api/`)**:
  - `http.ts`: Centralized fetch client injecting `X-Organization-Id` and normalizing error envelopes (`ApiError`).
  - Domain modules: `applications.ts`, `catalog.ts`, `scans.ts`, `inventory.ts`, `vulnerabilities.ts`, `audit.ts`.
- **Page Modules (`pages/`)**: Modular views per feature area (`dashboard/`, `scans/`, `export/`, `inventory/`, `vulnerabilities/`), with route-level lazy loading and reusable modal/table components.

### 4.2 Backend Architecture (`backend/app/`)
- **API Layer (`api/v1/endpoints/`)**: Exposes 45 versioned REST endpoints across `applications`, `catalog`, `scans`, `bulk_scans`, `boms`, `inventory`, `vulnerabilities`, `audit`, `credentials`, `webhooks`, and `health`.
- **Ingestion & Validation (`scans.py`, `core/validation.py`)**:
  - Streams single files/archives in 4 MB chunks to temporary disk storage while computing incremental `SHA-256` hashes and enforcing `MAX_UPLOAD_SIZE_BYTES` (`413 UPLOAD_TOO_LARGE`).
  - Packs browser folder uploads into disk-backed `ZIP64` archives.
  - Validates uploaded CycloneDX (`1.3–1.6`) and SPDX (`2.x`) documents prior to queueing.
- **Scan Orchestrator (`scans/orchestrator.py`)**:
  - Manages job claiming, stage transitions (`QUEUED` → `VALIDATING` → `EXTRACTING` → `DETECTING_MANIFESTS` → `PARSING` → `NORMALIZING` → `VULN_LOOKUP` → `GENERATING_SBOM` → `COMPLETED`), stale job reclamation, cancellation, and audit logging.
  - Emits explicit completion events when scans yield `0` components or `0` dependency manifests.
- **Scanner & Two-Way Source Engine (`scanner/`)**:
  - Supports 15+ package ecosystems (npm, PyPI, Maven, Go, Cargo, NuGet, Composer, RubyGems, Pub, Hex, Swift, Conan, opam, CRAN, Hackage) plus CycloneDX JSON/XML and SPDX JSON/Tag-Value ingestion.
  - Cross-references declared manifest dependencies against source-code imports to classify usage (`IN_USE`, `INDIRECTLY_REQUIRED`, `NOT_DETECTED_IN_SOURCE`, `USED_BUT_NOT_DECLARED`, `DECLARED`).
- **Vulnerability Correlation Engine (`vulns/`)**:
  - Queries **OSV** (or MITRE) with strict ecosystem and package-name matching and branch-aware lowest-valid fixed-version selection.
  - Auto-closes previously `Open` findings when subsequent scans remediate the affected package while preserving `Accepted` triage decisions.
- **Export Engine (`export/formats.py`)**:
  - Generates spec-compliant **CycloneDX 1.5 JSON**, **SPDX 2.3 JSON**, **CSV**, **XLSX**, and **CERT-In** reports directly from persisted SBOM snapshots.

---

## 5. End-to-End Scan & Correlation Flow

```mermaid
sequenceDiagram
    actor User
    participant SPA as React Frontend
    participant API as FastAPI API
    participant Store as Local Object Store
    participant Worker as Scan Orchestrator
    participant OSV as OSV / MITRE
    participant DB as PostgreSQL

    User->>SPA: Select file, archive, folder, or Git URL
    SPA->>API: POST /api/v1/scans/local (streamed up to 5 GB)
    API->>Store: Stream 4 MB chunks to disk and compute SHA-256
    API->>DB: Insert QUEUED scan record
    API-->>SPA: 202 Accepted (scan queued)
    Worker->>DB: Claim queued scan
    Worker->>Store: Stage archive or clone Git repository
    Worker->>Worker: Parse manifests and run two-way source analysis
    Worker->>OSV: Query advisories (strict ecosystem and branch fix)
    OSV-->>Worker: Matched CVEs, CVSS, and fixed versions
    Worker->>DB: Persist SBOM snapshot, components, findings, and auto-closures
    SPA->>API: Poll /api/v1/scans/{id}/status
    API-->>SPA: COMPLETED + component and CVE counts
```

---

## 6. Persistence & Storage Architecture

- **PostgreSQL (`backend/migrations/` 001–013)**:
  - Stores normalized catalog, scan execution, snapshot, component, vulnerability, triage, credential, and audit records across 14 tables (`organizations`, `applications`, `modules`, `scans`, `sboms`, `sbom_components`, `inventory_components`, `inventory_change_log`, `findings`, `vulnerabilities`, `vulnerability_triage`, `audit_logs`, `credentials`, `schema_migrations`).
- **Object Storage (`storage/object_store.py`)**:
  - Persists uploaded source archives and SBOM files under `local://./data/objects` using sanitized, traversal-safe keys (`uploads/{org}/{uuid}-{filename}`).

---

## 7. Security, Multi-Tenancy & Operational Limits

| Control | Configuration / Behavior | Reference |
|---|---|---|
| Max Upload Size | `5 GB` (`5,368,709,120` bytes) streamed to disk | [config.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/core/config.py#L127) |
| Max Archive Uncompressed Size | `15 GB` | [config.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/core/config.py#L128) |
| Max Single Archive Entry | `5 GB` | [config.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/core/config.py#L130) |
| Max Files per Archive | `50,000` files (zip-slip & compression-ratio guarded) | [archives.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/scanner/archives.py) |
| Browser Folder Upload Cap | `450` files (manifests & lockfiles prioritized first) | [scans.ts](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/api/scans.ts#L261) |
| Scanner Manifest / Source Caps | `20,000` manifests / `5,000` source files | [detector.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/scanner/detector.py#L160-L162) |
| Multi-Tenant Isolation | All queries scoped by `X-Organization-Id` | [applications.py](file:///c:/Users/Dell/Desktop/SBOM/backend/app/api/v1/endpoints/applications.py) |
| Internal Identifier Privacy | Internal Scan IDs hidden across user-facing UI | [SecurityScans.tsx](file:///c:/Users/Dell/Desktop/SBOM/frontend/src/pages/scans/SecurityScans.tsx) |
