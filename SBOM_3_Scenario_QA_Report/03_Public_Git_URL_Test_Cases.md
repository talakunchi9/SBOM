# 03 – Public Git Repository URL Test Cases

| Test Case ID | Workflow | Test Scenario | Input | Expected Result | Actual Result | Frontend Status | Backend Status | Database Status | Overall Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **GIT-001** | Git URL | SSRF & non-HTTPS URL blocked | `http://localhost:8080/org/repo` | Rejected with `400 INVALID_REPOSITORY` | `400 INVALID_REPOSITORY`: `"repository_url must use https"` | PASS | PASS | PASS | **PASS** |
| **GIT-002** | Git URL | SSRF loopback IP blocked | `https://127.0.0.1/org/repo` | Rejected with `400 INVALID_REPOSITORY` | `400 INVALID_REPOSITORY`: `"only github.com repositories are supported"` | PASS | PASS | PASS | **PASS** |
| **GIT-003** | Git URL | SSRF cloud metadata IP blocked | `https://169.254.169.254/latest/meta-data` | Rejected with `400 INVALID_REPOSITORY` | `400 INVALID_REPOSITORY`: `"only github.com repositories are supported"` | PASS | PASS | PASS | **PASS** |
| **GIT-004** | Git URL | Non-GitHub host rejected | `https://gitlab.com/org/repo` | Rejected with `400 INVALID_REPOSITORY` | `400 INVALID_REPOSITORY`: `"only github.com repositories are supported"` | PASS | PASS | PASS | **PASS** |
| **GIT-005** | Git URL | Valid public GitHub repository | `https://github.com/jonschlinkert/is-odd` (`master`) | `202 Accepted`, downloads tarball, extracts `package.json`, saves `commit_sha`, completes | `202 Accepted`, `COMPLETED`, snapshot `7d5e03ed...`, `commit_sha=a80ee0d8...` | PASS | PASS | PASS | **PASS** |
| **GIT-006** | Git URL | Non-existent / deleted GitHub repo | `https://github.com/nonexistent-org-xyz-99999/nonexistent-repo-xyz-99999` | Scan fails cleanly with `FAILED` + error message, no `sboms` row | `202` → `FAILED` (`SOURCE_PREPARE_FAILED`), `sbom_id=null` | PASS | PASS | PASS | **PASS** |
| **GIT-007** | Git URL | Private GitHub repo without credentials | Private repo URL | Fails cleanly without leaking credentials | Not executed (no private repo configured) | NOT TESTED | PASS (Code) | N/A | **BLOCKED** |
