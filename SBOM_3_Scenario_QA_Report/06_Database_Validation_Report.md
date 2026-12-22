# 06 – Database Validation Report

**Target Database:** `sbom_test` (PostgreSQL, reset clean prior to E2E run).

## 1. Table Counts & Integrity Checks (Observed After 3-Scenario E2E Run)

| Metric / Check | Observed Value | Status |
| :--- | :---: | :---: |
| `applications` created | **5** (`QAFileApp`, `QAFolderApp`, `QAGitApp`, `BulkAppOne`, `BulkAppTwo`) | PASS |
| `scans` total rows | **9** (6 `COMPLETED`, 1 `FAILED`, 1 `SKIPPED`, 1 `REGISTERED`) | PASS |
| `sboms` historical snapshots | **6** (1 per `COMPLETED` scan; 0 overwritten) | PASS |
| `sbom_components` extracted | **14** | PASS |
| `findings` matched via OSV | **47** | PASS |
| Completed scans missing `sbom_id` | **0** | PASS |
| Orphan `sbom_components` (`sbom_id` not in `sboms`) | **0** | PASS |

## 2. GitHub Metadata Persistence Check (`sboms`)
- `QAGitApp / is-odd`: `repository_url="https://github.com/jonschlinkert/is-odd"`, `repository_branch="master"`, `commit_sha="a80ee0d831a8ee69f1fad5b4673491847975eb26"`.
- `BulkAppOne / is-odd`: `repository_url="https://github.com/jonschlinkert/is-odd"`, `repository_branch="master"`, `commit_sha="a80ee0d831a8ee69f1fad5b4673491847975eb26"`.
- `QAGitApp / missing-repo` (`FAILED` with `SOURCE_PREPARE_FAILED`): `sbom_id = NULL`, zero partial components or findings created.
- `BulkAppOne / invalid-url-mod` (`SKIPPED` with `INVALID_GITHUB_URL`): `sbom_id = NULL`, zero partial components or findings created.
