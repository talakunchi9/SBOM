"""Backend tests for Application Decommissioning Lifecycle and Scope rules.

Covers:
1. Decommissioning an application excludes it and all its modules from /api/v1/projects and summary KPIs.
2. include_decommissioned=true includes decommissioned application and counts in summary KPIs.
3. List scans, inventory components, vulnerabilities, and triage endpoints exclude decommissioned by default and include with param.
4. Scan components and scan vulnerabilities return 404 for decommissioned scan when include_decommissioned is false.
5. Blocking new work: manual rescan, new local/github scan, bulk scan return 409 APPLICATION_DECOMMISSIONED.
6. Webhook push skips quietly and logs without error.
7. Mark Active restores application, modules, KPIs, and scan endpoints.
"""

from __future__ import annotations

import base64
import io
import json
import os
import uuid
import zipfile
import hmac
import hashlib

import psycopg
import pytest
from fastapi.testclient import TestClient

TEST_DB = os.environ.get("TEST_DATABASE_URL", "postgresql://sbom:123456789@127.0.0.1:5432/sbom_test")
os.environ["CREDENTIAL_KEK"] = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
os.environ["DATABASE_URL"] = TEST_DB
os.environ["OBJECT_STORAGE_URL"] = "local://./data/test-objects"
os.environ["API_ALLOW_ORIGINS"] = "http://127.0.0.1:5173"
os.environ["VULN_PROVIDER"] = "osv"
os.environ["GITHUB_WEBHOOK_SECRET"] = "test-secret"

from app.api import build  # noqa: E402
from app.catalog.store import CatalogRepo  # noqa: E402
from app.repositories.store import BomRepo, JobQueue, ScanRepo, iso, utcnow  # noqa: E402
from app.repositories.triage_repo import TriageRepo  # noqa: E402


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


def test_decommission_lifecycle_full_flow():
    app = _fresh()
    db = app.state.db
    scans_repo = ScanRepo(db)
    boms_repo = BomRepo(db)
    triage_repo = TriageRepo(db)
    catalog = CatalogRepo(db)

    # Setup two applications: AppAlpha (2 modules) and AppBeta (1 module)
    alpha = catalog.ensure_named("default", "AppAlpha", "auth-service")
    alpha_m2 = catalog.ensure_named("default", "AppAlpha", "billing-service")
    beta = catalog.ensure_named("default", "AppBeta", "frontend")

    # Add a completed scan for Alpha auth-service
    scan_a1 = str(uuid.uuid4())
    snap_a1 = str(uuid.uuid4())
    comp_a1 = str(uuid.uuid4())
    scans_repo.create_scan(
        {
            "id": scan_a1,
            "organization_id": "default",
            "application_id": "AppAlpha",
            "application_name": "AppAlpha",
            "module_id": "auth-service",
            "module_name": "auth-service",
            "application_version": "1.0.0",
            "version_strategy": "VERSION_MANUAL",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "status": "COMPLETED",
            "stage": "COMPLETED",
            "idempotency_key": "scan-" + scan_a1,
            "created_at": utcnow(),
            "catalog_application_id": alpha.application_id,
            "catalog_module_id": alpha.module_id,
        }
    )
    boms_repo.save_snapshot(
        {
            "id": snap_a1,
            "organization_id": "default",
            "application_id": "AppAlpha",
            "application_name": "AppAlpha",
            "module_id": "auth-service",
            "module_name": "auth-service",
            "catalog_application_id": alpha.application_id,
            "catalog_module_id": alpha.module_id,
            "scan_id": scan_a1,
            "bom_type": "SBOM",
            "application_version": "1.0.0",
            "version_strategy": "VERSION_MANUAL",
            "components": [
                {
                    "id": comp_a1,
                    "name": "lodash",
                    "version": "4.17.20",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/lodash@4.17.20",
                    "direct": True,
                }
            ],
            "dependencies": [],
            "raw_metadata": {
                "vulnerability_matches": [
                    {
                        "id": str(uuid.uuid4()),
                        "component_id": comp_a1,
                        "vulnerability_id": "CVE-2021-23337",
                        "cve": "CVE-2021-23337",
                        "package": "lodash",
                        "version": "4.17.20",
                        "severity": "High",
                        "ecosystem": "npm",
                        "purl": "pkg:npm/lodash@4.17.20",
                        "status": "Open",
                    }
                ]
            },
            "vulnerabilities": [
                {
                    "id": str(uuid.uuid4()),
                    "component_id": comp_a1,
                    "cve": "CVE-2021-23337",
                    "package": "lodash",
                    "version": "4.17.20",
                    "severity": "High",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/lodash@4.17.20",
                    "status": "Open",
                }
            ],
        }
    )
    scans_repo.mark_completed(scan_a1, snap_a1)

    # Add a completed scan for Beta frontend
    scan_b1 = str(uuid.uuid4())
    snap_b1 = str(uuid.uuid4())
    scans_repo.create_scan(
        {
            "id": scan_b1,
            "organization_id": "default",
            "application_id": "AppBeta",
            "application_name": "AppBeta",
            "module_id": "frontend",
            "module_name": "frontend",
            "application_version": "2.0.0",
            "version_strategy": "VERSION_MANUAL",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "status": "COMPLETED",
            "stage": "COMPLETED",
            "idempotency_key": "scan-" + scan_b1,
            "created_at": utcnow(),
            "catalog_application_id": beta.application_id,
            "catalog_module_id": beta.module_id,
        }
    )
    boms_repo.save_snapshot(
        {
            "id": snap_b1,
            "organization_id": "default",
            "application_id": "AppBeta",
            "application_name": "AppBeta",
            "module_id": "frontend",
            "module_name": "frontend",
            "catalog_application_id": beta.application_id,
            "catalog_module_id": beta.module_id,
            "scan_id": scan_b1,
            "bom_type": "SBOM",
            "application_version": "2.0.0",
            "version_strategy": "VERSION_MANUAL",
            "components": [
                {
                    "id": str(uuid.uuid4()),
                    "name": "react",
                    "version": "18.2.0",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/react@18.2.0",
                    "direct": True,
                }
            ],
            "dependencies": [],
            "raw_metadata": {"vulnerability_matches": []},
            "vulnerabilities": [],
        }
    )
    scans_repo.mark_completed(scan_b1, snap_b1)

    # Also add inventory components
    boms_repo.add_inventory_components(
        "default",
        [
            {
                "id": str(uuid.uuid4()),
                "organization_id": "default",
                "application_id": alpha.application_id,
                "module_id": alpha.module_id,
                "project_name": "AppAlpha",
                "project_application": "auth-service",
                "name": "lodash",
                "version": "4.17.20",
                "ecosystem": "npm",
            },
            {
                "id": str(uuid.uuid4()),
                "organization_id": "default",
                "application_id": beta.application_id,
                "module_id": beta.module_id,
                "project_name": "AppBeta",
                "project_application": "frontend",
                "name": "react",
                "version": "18.2.0",
                "ecosystem": "npm",
            },
        ],
    )

    # Add triage entry for Alpha
    triage_repo.upsert_triage(
        org="default",
        clean_cve="CVE-2021-23337",
        application_name="AppAlpha",
        module_name="auth-service",
        status="Open",
        vex_status="affected",
        ticket_id="SEC-101",
        owner="security-team",
        justification="Pending review",
    )

    client = TestClient(app)
    headers = {"X-Organization-Id": "default"}

    # 1. Verify before decommission: 2 projects visible
    r = client.get("/api/v1/projects", headers=headers)
    assert r.status_code == 200
    data = r.json()["data"]
    assert len(data["projects"]) == 2
    assert data["summary"]["project_count"] == 2
    assert data["summary"]["total_scans"] == 2

    # 2. Decommission AppAlpha via PATCH /api/v1/applications/{target}/lifecycle-status
    r = client.patch(
        f"/api/v1/applications/{alpha.application_id}/lifecycle-status",
        headers=headers,
        json={"lifecycle_status": "Decommissioned"},
    )
    assert r.status_code == 200
    assert r.json()["data"]["lifecycle_status"] == "Decommissioned"

    # 3. Verify /api/v1/projects excludes AppAlpha by default
    r = client.get("/api/v1/projects", headers=headers)
    assert r.status_code == 200
    data = r.json()["data"]
    assert len(data["projects"]) == 1
    assert data["projects"][0]["name"] == "AppBeta"
    assert data["summary"]["project_count"] == 1
    assert data["summary"]["active_projects"] == 1
    assert data["summary"]["total_scans"] == 1
    assert data["summary"]["sbom_files"] == 1

    # 4. Verify include_decommissioned=true returns both and summary includes them
    r = client.get("/api/v1/projects?include_decommissioned=true", headers=headers)
    assert r.status_code == 200
    data = r.json()["data"]
    assert len(data["projects"]) == 2
    assert data["summary"]["project_count"] == 2
    assert data["summary"]["total_scans"] == 2
    alpha_row = next(p for p in data["projects"] if p["name"] == "AppAlpha")
    assert alpha_row["lifecycle_status"] == "Decommissioned"

    # 5. Verify /api/v1/scans excludes decommissioned app's scan by default
    r = client.get("/api/v1/scans", headers=headers)
    assert r.status_code == 200
    scans_list = r.json()["data"]
    assert len(scans_list) == 1
    assert scans_list[0]["id"] == scan_b1

    # Verify include_decommissioned=true on /api/v1/scans
    r = client.get("/api/v1/scans?include_decommissioned=true", headers=headers)
    assert r.status_code == 200
    assert len(r.json()["data"]) == 2

    # 6. Verify inventory components excludes AppAlpha components by default
    r = client.get("/api/v1/inventory/components", headers=headers)
    assert r.status_code == 200
    inv_items = r.json()["data"]["items"]
    assert len(inv_items) == 1
    assert inv_items[0]["name"] == "react"

    r = client.get("/api/v1/inventory/components?include_decommissioned=true", headers=headers)
    assert r.status_code == 200
    assert len(r.json()["data"]["items"]) == 2

    # 7. Verify vulnerabilities endpoint excludes AppAlpha findings by default
    r = client.get("/api/v1/vulnerabilities", headers=headers)
    assert r.status_code == 200
    vulns = r.json()["data"]["items"]
    assert len(vulns) == 0

    r = client.get("/api/v1/vulnerabilities?include_decommissioned=true", headers=headers)
    assert r.status_code == 200
    assert len(r.json()["data"]["items"]) == 1

    # 8. Verify triage endpoint excludes AppAlpha triage by default
    r = client.get("/api/v1/vulnerabilities/triage", headers=headers)
    assert r.status_code == 200
    assert len(r.json()["data"]) == 0

    r = client.get("/api/v1/vulnerabilities/triage?include_decommissioned=true", headers=headers)
    assert r.status_code == 200
    assert len(r.json()["data"]) == 1

    # 9. Verify scan components and vulnerabilities return 404 for decommissioned scan
    r = client.get(f"/api/v1/scans/{scan_a1}/components", headers=headers)
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "APPLICATION_DECOMMISSIONED"

    r = client.get(f"/api/v1/scans/{scan_a1}/components?include_decommissioned=true", headers=headers)
    assert r.status_code == 200

    r = client.get(f"/api/v1/scans/{scan_a1}/vulnerabilities", headers=headers)
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "APPLICATION_DECOMMISSIONED"

    r = client.get(f"/api/v1/scans/{scan_a1}/vulnerabilities?include_decommissioned=true", headers=headers)
    assert r.status_code == 200

    # 10. Verify manual rescan returns 409 APPLICATION_DECOMMISSIONED
    app.state.queue.enqueue(
        {
            "id": str(uuid.uuid4()),
            "scan_id": scan_a1,
            "organization_id": "default",
            "bom_type": "SBOM",
            "source_type": "LOCAL",
            "payload": {"object_key": "test", "file_name": "test.zip"},
            "created_at": utcnow(),
            "next_attempt_at": utcnow(),
            "idempotency_key": "rescan-payload-" + scan_a1,
        }
    )
    r = client.post(f"/api/v1/scans/{scan_a1}/rescan", headers=headers)
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "APPLICATION_DECOMMISSIONED"
    assert "Application is decommissioned. Mark it Active first." in r.json()["error"]["message"]

    # 11. Verify new scan submission returns 409 APPLICATION_DECOMMISSIONED
    zip_bytes = _make_zip_bytes(json.dumps({"name": "test-pkg", "version": "1.0.0"}))
    r = client.post(
        "/api/v1/scans/local",
        headers=headers,
        data={
            "project_name": "AppAlpha",
            "application_name": "auth-service",
            "version": "1.0.1",
        },
        files={"file": ("package.json.zip", zip_bytes, "application/zip")},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "APPLICATION_DECOMMISSIONED"
    assert "Application is decommissioned. Mark it Active first." in r.json()["error"]["message"]

    # GitHub scan submission to decommissioned app
    r = client.post(
        "/api/v1/scans/github",
        headers=headers,
        json={
            "project_name": "AppAlpha",
            "application_name": "auth-service",
            "repository_url": "https://github.com/org/alpha-auth",
            "version": "1.0.1",
        },
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "APPLICATION_DECOMMISSIONED"
    assert "Application is decommissioned. Mark it Active first." in r.json()["error"]["message"]

    # 12. Verify GitHub webhook push skips quietly and logs
    webhook_body = json.dumps(
        {
            "ref": "refs/heads/main",
            "after": "1234567890abcdef",
            "repository": {
                "full_name": "org/AppAlpha",
                "default_branch": "main",
            },
        }
    ).encode("utf-8")
    sig = "sha256=" + hmac.new(b"test-secret", webhook_body, hashlib.sha256).hexdigest()
    r = client.post(
        "/api/v1/github/webhooks",
        headers={
            "X-Organization-Id": "default",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": str(uuid.uuid4()),
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
        content=webhook_body,
    )
    assert r.status_code == 200
    res = r.json()["data"]
    assert res["status"] == "skipped"

    # 13. Mark Active restores everything
    r = client.patch(
        f"/api/v1/applications/{alpha.application_id}/lifecycle-status",
        headers=headers,
        json={"lifecycle_status": "Active"},
    )
    assert r.status_code == 200
    assert r.json()["data"]["lifecycle_status"] == "Active"

    # Verify /api/v1/projects includes AppAlpha again without include_decommissioned
    r = client.get("/api/v1/projects", headers=headers)
    assert r.status_code == 200
    assert len(r.json()["data"]["projects"]) == 2
    assert r.json()["data"]["summary"]["project_count"] == 2

    # Verify rescan now succeeds
    r = client.post(f"/api/v1/scans/{scan_a1}/rescan", headers=headers)
    assert r.status_code == 202
    assert r.json()["data"]["status"] == "QUEUED"


def test_bulk_scan_blocks_decommissioned_app():
    app = _fresh()
    db = app.state.db
    catalog = CatalogRepo(db)
    client = TestClient(app)
    headers = {"X-Organization-Id": "default"}

    alpha = catalog.ensure_named("default", "DecomCorp", "core-api")
    client.patch(
        f"/api/v1/applications/{alpha.application_id}/lifecycle-status",
        headers=headers,
        json={"lifecycle_status": "Decommissioned"},
    )

    # Calling bulk endpoint with decommissioned application_name returns 409
    csv_content = b"row,repository_url,application_name,module_name,version,branch\n1,https://github.com/org/core,DecomCorp,core-api,1.0.0,main\n"
    r = client.post(
        "/api/v1/scans/bulk",
        headers=headers,
        data={"application_name": "DecomCorp"},
        files={"file": ("bulk.csv", csv_content, "text/csv")},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "APPLICATION_DECOMMISSIONED"
    assert "Application is decommissioned. Mark it Active first." in r.json()["error"]["message"]

