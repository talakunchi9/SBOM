"""QA regression tests for multi-scan auto-close, module isolation, security, and exports."""

from __future__ import annotations

import io
import os
import zipfile
import uuid

import pytest
from fastapi.testclient import TestClient

from app.api.server import build
from app.catalog import CatalogRepo
from app.core.config import load
from app.core.db import finish
from app.repositories.store import BomRepo, ScanRepo, utcnow
from app.security.archives import ExtractLimits, UnsafeArchive
from app.sources.workspace import prepare_local
from app.storage.object_store import LocalStore


def _fresh():
    cfg = load()
    test_dsn = os.environ.get("TEST_DATABASE_URL", "").strip()
    if test_dsn:
        cfg = type(cfg)(**{**cfg.__dict__, "database_url": test_dsn})
    app = build(cfg)
    db = app.state.db
    with db.lock:
        for table in (
            "audit_logs",
            "findings",
            "sbom_components",
            "sboms",
            "scans",
            "vulnerability_triage",
            "vulnerabilities",
            "inventory_change_log",
            "inventory_components",
            "modules",
            "applications",
        ):
            db.execute(f"DELETE FROM {table}")
        finish(db)
    return app


def _seed_scan(db, project: str, module: str, version: str, cves: list[str]) -> tuple[str, dict, dict]:
    scan_id = str(uuid.uuid4())
    snap_id = str(uuid.uuid4())
    comp_id = str(uuid.uuid4())
    scan_rec = {
        "id": scan_id,
        "organization_id": "default",
        "project_id": project,
        "application_id": module,
        "application_name": module,
        "application_version": version,
        "version_strategy": "VERSION_MANUAL",
        "bom_type": "SBOM",
        "source_type": "LOCAL",
        "status": "COMPLETED",
        "stage": "COMPLETED",
        "idempotency_key": f"qa-{scan_id}",
        "created_at": utcnow(),
        "application_id": project,
        "application_name": project,
        "module_id": module,
        "module_name": module,
    }
    ScanRepo(db).create_scan(scan_rec)
    matches = [
        {
            "component_id": comp_id,
            "vulnerability_id": cve,
            "source": "mitre",
            "severity": "HIGH",
            "cvss_score": 7.5,
            "cvss_vector": "CVSS:3.1/AV:N",
            "description": f"Test {cve}",
            "fixed_version": "2.0.0",
        }
        for cve in cves
    ]
    snap_data = {
        "id": snap_id,
        "organization_id": "default",
        "application_id": project,
        "application_name": project,
        "module_id": module,
        "module_name": module,
        "scan_id": scan_id,
        "bom_type": "SBOM",
        "application_version": version,
        "version_strategy": "VERSION_MANUAL",
        "repository_url": "",
        "repository_branch": "",
        "commit_sha": "",
        "commit_author": "",
        "commit_email": "",
        "commit_message": "",
        "scanner_name": "scanner",
        "scanner_version": "1.0",
        "generated_at": utcnow(),
        "raw_metadata": {
            "vuln_lookup_completed": True,
            "vulnerability_matches": matches,
        },
        "components": [
            {
                "id": comp_id,
                "name": "demo-pkg",
                "version": "1.0.0" if cves else "2.0.0",
                "ecosystem": "npm",
                "purl": "pkg:npm/demo-pkg@1.0.0",
                "license": "MIT",
                "direct": True,
                "raw": {"vulnerabilities": [{"id": c} for c in cves]},
            }
        ],
        "dependencies": [],
    }
    BomRepo(db).save_snapshot(snap_data)
    ScanRepo(db).mark_completed(scan_id, snap_id)
    return scan_id, scan_rec, snap_data


def test_qa_multi_scan_auto_close_updates_all_prior_scans_and_preserves_accepted():
    """Scan 1 + Scan 2 Open -> Scan 3 remediated: both Scan 1 & Scan 2 become Fixed; Accepted stays Accepted."""
    app = _fresh()
    client = TestClient(app)
    db = app.state.db
    CatalogRepo(db).ensure_named("default", "QaApp", "api-mod")

    s1_id, _, _ = _seed_scan(db, "QaApp", "api-mod", "1.0.0", ["CVE-2022-23539", "CVE-2021-3749"])
    s2_id, _, _ = _seed_scan(db, "QaApp", "api-mod", "1.0.1", ["CVE-2022-23539", "CVE-2021-3749"])

    # Manually accept CVE-2021-3749 before Scan 3
    r_acc = client.patch(
        "/api/v1/vulnerabilities/CVE-2021-3749/status",
        json={
            "status": "Accepted",
            "project": "QaApp",
            "application": "api-mod",
            "justification": "Compensating controls verified",
        },
    )
    assert r_acc.status_code == 200

    _, s3_rec, s3_snap = _seed_scan(db, "QaApp", "api-mod", "1.0.2", [])
    closed = app.state.orch._auto_close_remediated_vulnerabilities(s3_rec, s3_snap)
    assert closed == 1  # Only CVE-2022-23539; Accepted CVE-2021-3749 is preserved

    # Both Scan 1 and Scan 2 must report Fixed for CVE-2022-23539 and Accepted for CVE-2021-3749
    for sid in (s1_id, s2_id):
        items = client.get(f"/api/v1/scans/{sid}/vulnerabilities").json()["data"]
        by_cve = {it["vulnerability_id"]: it["status"] for it in items}
        assert by_cve["CVE-2022-23539"] == "Fixed"
        assert by_cve["CVE-2021-3749"] == "Accepted"


def test_qa_cross_module_triage_isolation():
    """Triage status in mod-a must not leak into mod-b of the same application."""
    app = _fresh()
    client = TestClient(app)
    db = app.state.db
    CatalogRepo(db).ensure_named("default", "IsoApp", "mod-a")
    CatalogRepo(db).ensure_named("default", "IsoApp", "mod-b")

    sa_id, _, _ = _seed_scan(db, "IsoApp", "mod-a", "1.0.0", ["CVE-2022-23539"])
    sb_id, _, _ = _seed_scan(db, "IsoApp", "mod-b", "1.0.0", ["CVE-2022-23539"])

    r = client.patch(
        "/api/v1/vulnerabilities/CVE-2022-23539/status",
        json={"status": "Fixed", "project": "IsoApp", "application": "mod-a", "justification": "Patched mod-a"},
    )
    assert r.status_code == 200

    mod_a_vulns = client.get(f"/api/v1/scans/{sa_id}/vulnerabilities").json()["data"]
    mod_b_vulns = client.get(f"/api/v1/scans/{sb_id}/vulnerabilities").json()["data"]
    assert mod_a_vulns[0]["status"] == "Fixed"
    assert mod_b_vulns[0]["status"] == "Open"


def test_qa_sql_injection_org_isolation_zip_slip_and_export_headers(tmp_path):
    """Verify parameterized SQLi safety, org isolation, zip-slip protection, and Application/Module export headers."""
    app = _fresh()
    client = TestClient(app)
    db = app.state.db
    CatalogRepo(db).ensure_named("default", "SecApp", "web-mod")
    _, _, s_snap = _seed_scan(db, "SecApp", "web-mod", "1.0.0", ["CVE-2022-23539"])

    # 1. SQLi payload in audit-log & projects search
    r_sqli = client.get("/api/v1/audit-log", params={"q": "' OR '1'='1", "application": "'; DROP TABLE scans;--"})
    assert r_sqli.status_code == 200

    # 2. Org isolation: org-other cannot see default's SBOM or audit logs
    r_org = client.get("/api/v1/audit-log", headers={"X-Organization-Id": "org-other"})
    assert r_org.status_code == 200
    assert r_org.json()["data"]["total"] == 0

    # 3. Export CSV uses application,module headers (not project)
    r_csv = client.get(f"/api/v1/boms/{s_snap['id']}/export", params={"format": "csv"})
    assert r_csv.status_code == 200
    first_line = r_csv.text.splitlines()[0]
    assert first_line.startswith("application,module,")

    # 4. Zip-slip path traversal is blocked
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.txt", "pwned")
    store = LocalStore(tmp_path)
    store.put("uploads", "evil.zip", io.BytesIO(buf.getvalue()))
    with pytest.raises(UnsafeArchive):
        prepare_local(
            store,
            "uploads",
            {"object_key": "evil.zip", "file_name": "evil.zip"},
            ExtractLimits(max_total=10_000_000, max_entry=5_000_000, max_files=100, max_ratio=20),
            None,
        )
