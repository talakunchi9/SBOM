# 06 – Testing and Validation Plan

All fixes implemented from `05_Development_Action_Plan.md` must pass the following UI, API, and database verification checks.

| Test ID | Related Issue(s) | Scenario & Steps | Expected Result (UI + API + DB) |
| :--- | :---: | :--- | :--- |
| **TC-R01** | Issue 1 | Open Dashboard with >=1 CVE affecting 2+ components and >=1 `Fixed` finding. | `Unique CVEs` shows distinct CVE IDs; `Threat Severity Breakdown` clearly labels Open findings vs Unique CVEs, and `Fixed` findings do not inflate Open severity totals. |
| **TC-R02** | Issue 2 | Hover/inspect `Overall Risk` card info tooltip and verify score against Open `Critical/High/Medium/Low` counts. | Tooltip documents exact formula (`C*10 + H*5 + M*2 + L*1`, capped at 100); resolving a finding to `Fixed` decreases the score. |
| **TC-R03** | Issue 3 | Create 1 Active + 1 Decommissioned app; trigger 1 Completed, 1 Failed, and 1 Cancelled scan. Call `GET /api/v1/applications` and check Dashboard. | API returns distinct `total_applications`, `active_applications`, and `scan_status_counts`; Dashboard displays them accurately. |
| **TC-R04** | Issues 4, 8 | Create `"WorkforceEdge"` in Org A. Attempt to create `"workforceEdge"` or `" WorkforceEdge "` in Org A via `POST /api/v1/catalog/applications`, Security Scans, and Add Inventory. | Rejected with `409 Conflict` / validation warning; only 1 row exists in `applications` for Org A. Creating `"WorkforceEdge"` in Org B succeeds. |
| **TC-R05** | Issue 5 | Export CERT-In 28-Column report from Export Centre. Inspect columns (`Author Email`, `CVSS Vector`, `Digital Signature Status`, `Target Service`). | No fabricated static values; fields reflect real DB values or `N/A`. Tamper-evident/read-only format (PDF or SHA-256 manifest) is available. |
| **TC-R06** | Issue 6 | Run a scan with transitive dependencies, then export CycloneDX 1.5 and SPDX 2.3 from Export Centre. | Exports match backend `/api/v1/scans/{id}/export` output, including full `dependencies` graph, `cpe`, and `usage_status`. |
| **TC-R07** | Issue 7 | Open Software Inventory on 1366x768 and 1440x900 viewports. | Default visible columns fit without horizontal overflow; optional columns are accessible via column toggle or drawer. |
| **TC-R08** | Issue 9 | Click `"Upload File"` directly from Software Inventory toolbar and upload a CycloneDX JSON file. | Button is visible and functional; upload triggers backend SBOM parsing + OSV vulnerability lookup and creates a scan/snapshot. |
| **TC-R09** | Issue 10 | Open Vulnerability Management, filter by `Status = Fixed` and `Severity = Critical`, and inspect API network tab. | `GET /api/v1/vulnerabilities` accepts filter/pagination params; severity summary cards reflect the active scope/status accurately. |
