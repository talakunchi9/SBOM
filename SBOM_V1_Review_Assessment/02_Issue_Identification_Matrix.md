# 02 – Issue Identification Matrix

| ID | Module | Issue Title | Confirmed? | Classification | Severity / Priority | Primary Layer(s) |
| :---: | :--- | :--- | :---: | :--- | :---: | :--- |
| **1** | Executive Dashboard | Critical Findings Count Discrepancy | **Yes** | Calculation / Metric Ambiguity & Filtering Gap | P1 (Medium) | Frontend (`Dashboard.tsx`) |
| **2** | Executive Dashboard | Overall Risk Calculation Methodology | **Yes** | Clarification Needed + Frontend-Only Formula | P2 (Low) | Frontend (`Dashboard.tsx`) |
| **3** | Executive Dashboard | Application & Scan Status Visibility | **Yes** | Missing Feature (API + UI) | P1 (Medium) | Backend (`applications/dashboard.py`), Frontend (`Dashboard.tsx`) |
| **4** | Security Scans | Duplicate Application Names | **Yes** | Backend & Database Bug (Case-Sensitive + Silent Conflict) | P0 (High) | Database (`S-BOM_update.sql`), Backend (`catalog/store.py`, `endpoints/catalog.py`) |
| **5** | Export Centre | CERT-In CSV Editability & Static Fields | **Yes** | Expected CSV Behaviour + Fabricated Compliance Fields | P0 (High) | Frontend (`ExportCenter.tsx`), Backend (`export/formats.py`) |
| **6** | Export Centre | Export Data Accuracy (Client vs Backend) | **Yes** | Architecture / Integration Gap | P0 (High) | Frontend (`ExportCenter.tsx`), Backend (`export/formats.py`, `endpoints/boms.py`) |
| **7** | Software Inventory | UI Clutter & Horizontal Table Overflow | **Yes** | Frontend Usability Issue | P2 (Low) | Frontend (`SoftwareInventory.tsx`) |
| **8** | Software Inventory | Duplicate Application Entry | **Yes** | Backend & Database Bug + Free-Text Form Input | P0 (High) | Frontend (`AddInventoryComponent.tsx`), Backend (`catalog/store.py`), DB (`S-BOM_update.sql`) |
| **9** | Software Inventory | SBOM Upload Workflow | **Yes** | Broken / Fragmented UX + Missing Scan Pipeline | P1 (Medium) | Frontend (`SoftwareInventory.tsx`, `UploadInventoryModal.tsx`), Backend (`endpoints/inventory.py`) |
| **10** | Vulnerability Management | Filters, Severity Counters & Optimization | **Yes** | Missing Backend Filtering/Pagination + Counter Mismatch | P1 (Medium) | Frontend (`Vulnerabilities.tsx`), Backend (`endpoints/vulnerabilities.py`) |
