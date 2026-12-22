# 02 – File & Folder Upload Test Cases

| Test Case ID | Workflow | Test Scenario | Input | Expected Result | Actual Result | Frontend Status | Backend Status | Database Status | Overall Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **FILE-001** | File Upload | Valid `package.json` upload | `QAFileApp / web-ui`, `lodash@4.17.20`, `express@4.18.2` | `202 Accepted`, scan completes, `sboms` + `sbom_components` + `findings` persisted | `202 Accepted`, `COMPLETED`, snapshot `6a5ac04f...` created | PASS | PASS | PASS | **PASS** |
| **FILE-002** | File Upload | Valid CycloneDX 1.5 JSON | `QAFileApp / cdx-mod`, `sbom.cdx.json` (`axios@0.21.1`) | `202 Accepted`, scan completes, OSV matches CVEs for `axios@0.21.1` | `202 Accepted`, `COMPLETED`, snapshot `ecf196bc...` created | PASS | PASS | PASS | **PASS** |
| **FILE-003** | File Upload | Valid SPDX 2.3 Tag-Value | `QAFileApp / spdx-mod`, `app.spdx` (`requests@2.31.0`) | `202 Accepted`, scan completes, `requests` persisted | `202 Accepted`, `COMPLETED`, snapshot `5ba7a0dc...` created | PASS | PASS | PASS | **PASS** |
| **FILE-004** | File Upload | Empty 0-byte file | `package.json` (`0 bytes`) | Rejected with `400 EMPTY_FILE` | `400 EMPTY_FILE`: `"The file 'package.json' is empty (0 bytes)..."` | PASS | PASS | PASS (no orphan) | **PASS** |
| **FILE-005** | File Upload | Unsupported file extension | `readme.txt` | Rejected with `400 UNSUPPORTED_FILE` | `400 UNSUPPORTED_FILE` | PASS | PASS | PASS | **PASS** |
| **FILE-006** | File Upload | Malformed JSON file | `package.json` (`{bad`) | Rejected with `400 INVALID_SBOM` | `400 INVALID_SBOM`: `"The file 'package.json' is not valid JSON."` | PASS | PASS | PASS | **PASS** |
| **FILE-007** | Folder Upload | Multi-ecosystem nested folder | `frontend/package.json` + `ml/requirements.txt` + `backend/Backend.csproj` | `202 Accepted`, all 3 ecosystems extracted into 1 snapshot | `202 Accepted`, `COMPLETED`, snapshot `2d822b08...` created | PASS | PASS | PASS | **PASS** |
| **FILE-008** | Folder Upload | Large folder (>450 uploadable files) | React + .NET folder | Manifests preserved even when >450 source files exist | `scans.ts` slices `toSend.slice(0, 450)` without prioritizing manifests first | FAIL (Risk) | PASS | NOT TESTED | **FAIL** |
| **FILE-009** | File Upload | Oversized file (> `max_upload_bytes`) | File exceeding `cfg.max_upload_bytes` | Rejected with `400` before buffering | Enforced in `scans.py:128-142` (`content-length` + chunk check) | NOT TESTED | PASS (Code) | N/A | **NEEDS CONFIRMATION** |
