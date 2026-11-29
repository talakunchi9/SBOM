"""Backend tests for OSV/MITRE outage handling, stable ID auto-closure, scope=latest, and stale job recovery."""

from __future__ import annotations

import base64
import io
import os
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from fastapi.testclient import TestClient

TEST_DB = os.environ.get("TEST_DATABASE_URL", "postgresql://sbom:123456789@127.0.0.1:5432/sbom_test")
os.environ["CREDENTIAL_KEK"] = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
os.environ["DATABASE_URL"] = TEST_DB
os.environ["OBJECT_STORAGE_URL"] = "local://./data/test-objects"
os.environ["API_ALLOW_ORIGINS"] = "http://127.0.0.1:5173"
os.environ["VULN_PROVIDER"] = "osv"

from app.api import build  # noqa: E402
from app.catalog.store import CatalogRepo  # noqa: E402
from app.repositories.store import BomRepo, JobQueue, ScanRepo, iso, utcnow  # noqa: E402
from app.scans.orchestrator import TerminalError  # noqa: E402
from app.vulnerabilities.provider import VulnerabilityLookupError  # noqa: E402


def _fresh():
    conn = psycopg.connect(TEST_DB, autocommit=True)
    conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
    conn.execute("CREATE SCHEMA public")
    conn.execute("GRANT ALL ON SCHEMA public TO PUBLIC")
    conn.close()
    os.environ["DATABASE_URL"] = TEST_DB
    return build()


def _make_zip_bytes(package_json: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("package.json", package_json)
    return buf.getvalue()


def test_provider_outage_fails_scan_and_never_auto_closes_cves():
    """Simulated OSV/MITRE outage marks scan FAILED at VULN_LOOKUP and keeps prior CVEs Open."""
    app = _fresh()
    db = app.state.db
    orch = app.state.orch
    store = app.state.store
    catalog = CatalogRepo(db)
    bound = catalog.ensure_named("default", "OutageApp", "api-mod")

    # 1. Baseline completed scan with 1 Open CVE
    scan1_id = str(uuid.uuid4())
    snap1_id = str(uuid.uuid4())
    comp1_id = str(uuid.uuid4())
    ScanRepo(db).create_scan(
        {
            "id": scan1_id,
            "organization_id": "default",
            "project_id": "OutageApp",
            "application_id": "api-mod",
            "application_name": "api-mod",
            "application_version": "1.0.0",
            "version_strategy": "VERSION_MANUAL",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "status": "COMPLETED",
            "stage": "COMPLETED",
            "idempotency_key": "outage-1-" + scan1_id,
            "created_at": utcnow(),
            "catalog_project_id": bound.project_id,
            "catalog_application_id": bound.application_id,
        }
    )
    BomRepo(db).save_snapshot(
        {
            "id": snap1_id,
            "organization_id": "default",
            "project_id": "OutageApp",
            "application_id": "api-mod",
            "catalog_project_id": bound.project_id,
            "catalog_application_id": bound.application_id,
            "scan_id": scan1_id,
            "bom_type": "SBOM",
            "application_version": "1.0.0",
            "version_strategy": "VERSION_MANUAL",
            "scanner_name": "bom",
            "scanner_version": "1.0.0",
            "generated_at": utcnow(),
            "components": [
                {
                    "id": comp1_id,
                    "name": "axios",
                    "version": "0.21.1",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/axios@0.21.1",
                    "license": "MIT",
                    "direct": True,
                    "raw": {"compliance_pass": True},
                }
            ],
            "dependencies": [],
            "raw_metadata": {
                "vuln_lookup_completed": True,
                "vulnerability_matches": [
                    {
                        "component_id": comp1_id,
                        "vulnerability_id": "CVE-2021-3749",
                        "source": "osv",
                        "severity": "HIGH",
                        "cvss_score": 7.5,
                        "status": "Open",
                        "vex_status": "affected",
                    }
                ],
            },
        }
    )
    ScanRepo(db).mark_completed(scan1_id, snap1_id)

    # 2. Second scan where provider raises VulnerabilityLookupError
    blob_key = "default/outage-test.zip"
    store.put("uploads", blob_key, io.BytesIO(_make_zip_bytes('{"name":"api-mod","dependencies":{"axios":"0.21.1"}}')))

    def failing_correlate(_snap):
        raise VulnerabilityLookupError("OSV API timeout")

    orch.vulns.correlate = failing_correlate

    scan2_id = str(uuid.uuid4())
    created = orch.create_scan(
        {
            "id": scan2_id,
            "organization_id": "default",
            "project_id": "OutageApp",
            "application_id": "api-mod",
            "application_name": "api-mod",
            "application_version": "1.0.1",
            "version_strategy": "VERSION_MANUAL",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "idempotency_key": "outage-2-" + scan2_id,
            "source_payload": {"object_key": blob_key, "file_name": "outage-test.zip"},
        }
    )
    job = orch.queue.claim(60)
    assert job is not None and job["scan_id"] == created["id"]

    with pytest.raises(TerminalError):
        orch.execute(job)

    failed_scan = ScanRepo(db).get_scan(created["id"])
    assert failed_scan is not None
    assert failed_scan["status"] == "FAILED"
    assert failed_scan["stage"] == "VULN_LOOKUP"
    assert failed_scan["snapshot_id"] == ""

    # Confirm previously Open CVE stayed Open
    finding = db.execute("SELECT status FROM findings WHERE sbom_id = ?", (snap1_id,)).fetchone()
    assert finding["status"] == "Open"


def test_auto_close_matches_by_stable_catalog_ids_after_rename():
    """Renaming Application/Module in catalog still auto-closes fixed CVEs via catalog_project_id & catalog_application_id."""
    app = _fresh()
    db = app.state.db
    orch = app.state.orch
    catalog = CatalogRepo(db)
    bound = catalog.ensure_named("default", "LegacyAppName", "legacy-mod")

    scan1_id = str(uuid.uuid4())
    snap1_id = str(uuid.uuid4())
    comp1_id = str(uuid.uuid4())
    ScanRepo(db).create_scan(
        {
            "id": scan1_id,
            "organization_id": "default",
            "project_id": "LegacyAppName",
            "application_id": "legacy-mod",
            "application_name": "legacy-mod",
            "application_version": "1.0.0",
            "version_strategy": "VERSION_MANUAL",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "status": "COMPLETED",
            "stage": "COMPLETED",
            "idempotency_key": "rename-1-" + scan1_id,
            "created_at": utcnow(),
            "catalog_project_id": bound.project_id,
            "catalog_application_id": bound.application_id,
        }
    )
    BomRepo(db).save_snapshot(
        {
            "id": snap1_id,
            "organization_id": "default",
            "project_id": "LegacyAppName",
            "application_id": "legacy-mod",
            "catalog_project_id": bound.project_id,
            "catalog_application_id": bound.application_id,
            "scan_id": scan1_id,
            "bom_type": "SBOM",
            "application_version": "1.0.0",
            "version_strategy": "VERSION_MANUAL",
            "scanner_name": "bom",
            "scanner_version": "1.0.0",
            "generated_at": utcnow(),
            "components": [
                {
                    "id": comp1_id,
                    "name": "lodash",
                    "version": "4.17.15",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/lodash@4.17.15",
                    "license": "MIT",
                    "direct": True,
                    "raw": {"compliance_pass": True},
                }
            ],
            "dependencies": [],
            "raw_metadata": {
                "vuln_lookup_completed": True,
                "vulnerability_matches": [
                    {
                        "component_id": comp1_id,
                        "vulnerability_id": "CVE-2020-8203",
                        "source": "osv",
                        "severity": "HIGH",
                        "cvss_score": 7.4,
                        "status": "Open",
                        "vex_status": "affected",
                    }
                ],
            },
        }
    )
    ScanRepo(db).mark_completed(scan1_id, snap1_id)

    # Rename application and module in catalog while keeping the same UUIDs
    db.execute("UPDATE applications SET name = 'RenamedApp' WHERE id = ?", (bound.project_id,))
    db.execute("UPDATE modules SET name = 'renamed-mod' WHERE id = ?", (bound.application_id,))

    scan2_id = str(uuid.uuid4())
    snap2_id = str(uuid.uuid4())
    comp2_id = str(uuid.uuid4())
    ScanRepo(db).create_scan(
        {
            "id": scan2_id,
            "organization_id": "default",
            "project_id": "RenamedApp",
            "application_id": "renamed-mod",
            "application_name": "renamed-mod",
            "application_version": "2.0.0",
            "version_strategy": "VERSION_MANUAL",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "status": "COMPLETED",
            "stage": "COMPLETED",
            "idempotency_key": "rename-2-" + scan2_id,
            "created_at": utcnow(),
            "catalog_project_id": bound.project_id,
            "catalog_application_id": bound.application_id,
        }
    )
    snap2 = {
        "id": snap2_id,
        "organization_id": "default",
        "project_id": "RenamedApp",
        "application_id": "renamed-mod",
        "catalog_project_id": bound.project_id,
        "catalog_application_id": bound.application_id,
        "scan_id": scan2_id,
        "bom_type": "SBOM",
        "application_version": "2.0.0",
        "version_strategy": "VERSION_MANUAL",
        "scanner_name": "bom",
        "scanner_version": "1.0.0",
        "generated_at": utcnow(),
        "components": [
            {
                "id": comp2_id,
                "name": "lodash",
                "version": "4.17.21",
                "ecosystem": "npm",
                "purl": "pkg:npm/lodash@4.17.21",
                "license": "MIT",
                "direct": True,
                "raw": {"compliance_pass": True},
            }
        ],
        "dependencies": [],
        "raw_metadata": {"vuln_lookup_completed": True, "vulnerability_matches": []},
    }
    BomRepo(db).save_snapshot(snap2)
    ScanRepo(db).mark_completed(scan2_id, snap2_id)

    closed = orch._auto_close_remediated_vulnerabilities(ScanRepo(db).get_scan(scan2_id), snap2)
    assert closed == 1

    finding = db.execute("SELECT status, vex_status FROM findings WHERE sbom_id = ?", (snap1_id,)).fetchone()
    assert finding["status"] == "Resolved"
    assert finding["vex_status"] == "fixed"


def test_vulnerabilities_scope_latest_deduplicates_across_three_scans():
    """Scanning the same app 3 times returns 1 CVE in scope=latest instead of tripling counts."""
    app = _fresh()
    client = TestClient(app)
    db = app.state.db
    catalog = CatalogRepo(db)
    bound = catalog.ensure_named("default", "TripleScanApp", "worker-svc")

    scan_ids = []
    base_time = datetime.now(timezone.utc) - timedelta(hours=3)
    for i in range(3):
        sid = str(uuid.uuid4())
        snap_id = str(uuid.uuid4())
        comp_id = str(uuid.uuid4())
        scan_ids.append(sid)
        ScanRepo(db).create_scan(
            {
                "id": sid,
                "organization_id": "default",
                "project_id": "TripleScanApp",
                "application_id": "worker-svc",
                "application_name": "worker-svc",
                "application_version": f"1.0.{i}",
                "version_strategy": "VERSION_MANUAL",
                "bom_type": "SBOM",
                "source_type": "LOCAL",
                "status": "COMPLETED",
                "stage": "COMPLETED",
                "idempotency_key": f"triple-{i}-{sid}",
                "created_at": base_time + timedelta(minutes=i * 10),
                "catalog_project_id": bound.project_id,
                "catalog_application_id": bound.application_id,
            }
        )
        BomRepo(db).save_snapshot(
            {
                "id": snap_id,
                "organization_id": "default",
                "project_id": "TripleScanApp",
                "application_id": "worker-svc",
                "catalog_project_id": bound.project_id,
                "catalog_application_id": bound.application_id,
                "scan_id": sid,
                "bom_type": "SBOM",
                "application_version": f"1.0.{i}",
                "version_strategy": "VERSION_MANUAL",
                "scanner_name": "bom",
                "scanner_version": "1.0.0",
                "generated_at": base_time + timedelta(minutes=i * 10),
                "components": [
                    {
                        "id": comp_id,
                        "name": "axios",
                        "version": "0.21.1",
                        "ecosystem": "npm",
                        "purl": "pkg:npm/axios@0.21.1",
                        "license": "MIT",
                        "direct": True,
                        "raw": {"compliance_pass": True},
                    }
                ],
                "dependencies": [],
                "raw_metadata": {
                    "vuln_lookup_completed": True,
                    "vulnerability_matches": [
                        {
                            "component_id": comp_id,
                            "vulnerability_id": "CVE-2021-3749",
                            "source": "osv",
                            "severity": "HIGH",
                            "cvss_score": 7.5,
                            "status": "Open",
                            "vex_status": "affected",
                        }
                    ],
                },
            }
        )
        ScanRepo(db).mark_completed(sid, snap_id)
        db.execute(
            "UPDATE scans SET completed_at = ? WHERE id = ?",
            (iso(base_time + timedelta(minutes=i * 10 + 1)), sid),
        )

    latest_res = client.get("/api/v1/vulnerabilities?scope=latest")
    assert latest_res.status_code == 200
    latest_data = latest_res.json()["data"]
    assert latest_data["summary"]["total"] == 1
    assert latest_data["summary"]["high"] == 1
    assert len(latest_data["items"]) == 1
    assert latest_data["scan_ids"] == [scan_ids[-1]]

    all_res = client.get("/api/v1/vulnerabilities?scope=all")
    assert all_res.status_code == 200
    assert all_res.json()["data"]["summary"]["total"] == 3

    older_res = client.get(f"/api/v1/vulnerabilities?scan_id={scan_ids[0]}")
    assert older_res.status_code == 200
    older_data = older_res.json()["data"]
    assert older_data["scan_ids"] == [scan_ids[0]]
    assert len(older_data["items"]) == 1


def test_job_queue_reclaims_stale_running_jobs_and_fails_after_max_attempts():
    """Stale RUNNING jobs past next_attempt_at are reclaimed until max_attempts, then marked FAILED."""
    app = _fresh()
    db = app.state.db
    queue = JobQueue(db)
    scan_id = str(uuid.uuid4())
    past_ts = iso(datetime.now(timezone.utc) - timedelta(minutes=5))

    ScanRepo(db).create_scan(
        {
            "id": scan_id,
            "organization_id": "default",
            "project_id": "StaleApp",
            "application_id": "stale-mod",
            "application_name": "stale-mod",
            "application_version": "1.0.0",
            "version_strategy": "VERSION_MANUAL",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "status": "PENDING",
            "stage": "QUEUED",
            "idempotency_key": "stale-" + scan_id,
            "created_at": utcnow(),
        }
    )
    queue.enqueue(
        {
            "id": scan_id,
            "scan_id": scan_id,
            "organization_id": "default",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "priority": 1,
            "max_attempts": 2,
            "payload": {},
            "next_attempt_at": utcnow(),
            "idempotency_key": "stale-" + scan_id,
        }
    )

    # First claim (attempts becomes 1)
    job1 = queue.claim(60)
    assert job1 is not None and job1["attempts"] == 1

    # Simulate worker crash: job remains RUNNING with expired next_attempt_at
    db.execute("UPDATE scans SET next_attempt_at = ? WHERE id = ?", (past_ts, scan_id))

    # Reclaimed on next claim (attempts becomes 2)
    job2 = queue.claim(60)
    assert job2 is not None and job2["attempts"] == 2

    # Simulate second worker crash: attempts == max_attempts (2) with expired next_attempt_at
    db.execute("UPDATE scans SET next_attempt_at = ? WHERE id = ?", (past_ts, scan_id))

    # Should now mark FAILED and return None
    job3 = queue.claim(60)
    assert job3 is None
    scan_row = ScanRepo(db).get_scan(scan_id)
    assert scan_row is not None
    assert scan_row["status"] == "FAILED"
    assert scan_row["error_code"] == "SCAN_TIMEOUT"
