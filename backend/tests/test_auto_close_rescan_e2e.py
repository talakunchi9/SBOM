"""End-to-end & DB-level verification tests for SBOM Vulnerability Auto-Close on Rescan.

Submits scans through the real POST /api/v1/scans/local form endpoint (just like the UI),
executes the orchestrator pipeline against PostgreSQL (sbom_test) + OSV, and verifies
scans, sboms, sbom_components, vulnerabilities, findings, vulnerability_triage, and
inventory_change_log directly in the database as well as via GET /api/v1/vulnerabilities.
"""

from __future__ import annotations

import base64
import io
import json
import os
import zipfile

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
from app.repositories.store import ScanRepo  # noqa: E402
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


def _make_package_json_bytes(deps: dict[str, str], name: str = "core-api") -> bytes:
    return json.dumps({"name": name, "version": "1.0.0", "dependencies": deps}).encode("utf-8")


def _submit_and_run_local_scan(
    app,
    client: TestClient,
    *,
    org: str,
    project_id: str,
    application_id: str,
    project_name: str,
    application_name: str,
    version: str,
    deps: dict[str, str],
    filename: str,
) -> dict:
    orch = app.state.orch
    resp = client.post(
        "/api/v1/scans/local",
        headers={"X-Organization-Id": org},
        data={
            "project_id": project_id,
            "application_id": application_id,
            "project_name": project_name,
            "application_name": application_name,
            "application_version": version,
            "version_strategy": "VERSION_MANUAL",
            "bom_type": "SBOM",
        },
        files={"file": (filename, io.BytesIO(_make_package_json_bytes(deps, application_name)), "application/json")},
    )
    assert resp.status_code in (200, 201, 202), f"POST /scans/local failed: {resp.status_code} {resp.text}"
    resp_data = resp.json()["data"]
    scan_id = resp_data.get("id") or resp_data["scan_id"]

    existing = ScanRepo(app.state.db).get_scan(scan_id)
    if existing and existing.get("status") != "COMPLETED":
        job = orch.queue.claim(60)
        assert job is not None and job["scan_id"] == scan_id
        try:
            orch.execute(job)
            app.state.db.execute("UPDATE scans SET job_status = 'DONE' WHERE id = ?", (scan_id,))
        except Exception:
            app.state.db.execute("UPDATE scans SET job_status = 'FAILED' WHERE id = ?", (scan_id,))
            raise
    return ScanRepo(app.state.db).get_scan(scan_id)


def test_auto_close_3_scan_sequence_and_edge_cases():
    app = _fresh()
    client = TestClient(app)
    db = app.state.db
    orch = app.state.orch
    catalog = CatalogRepo(db)

    bound_main = catalog.ensure_named("default", "AutoCloseApp", "core-api")
    bound_other_mod = catalog.ensure_named("default", "AutoCloseApp", "billing-worker")
    bound_other_app = catalog.ensure_named("default", "SeparateApp", "core-api")

    # Scan 1: 10 old components (package-1-10-old-components.json)
    deps_scan1 = {
        "lodash": "4.17.15",
        "axios": "0.21.1",
        "minimist": "1.2.5",
        "express": "4.17.1",
        "jsonwebtoken": "8.5.1",
        "moment": "2.29.1",
        "qs": "6.5.2",
        "semver": "5.7.1",
        "tar": "6.1.0",
        "ws": "7.4.4",
    }
    # Scan 2: 5 upgraded, 5 old (package-2-5-old-components.json)
    deps_scan2 = {
        "lodash": "4.17.21",
        "axios": "1.7.7",
        "minimist": "1.2.8",
        "express": "4.21.1",
        "jsonwebtoken": "9.0.2",
        "moment": "2.29.1",
        "qs": "6.5.2",
        "semver": "5.7.1",
        "tar": "6.1.0",
        "ws": "7.4.4",
    }
    # Scan 3: 9 upgraded, 1 old (package-3-1-old-component.json)
    deps_scan3 = {
        "lodash": "4.17.21",
        "axios": "1.7.7",
        "minimist": "1.2.8",
        "express": "4.21.1",
        "jsonwebtoken": "9.0.2",
        "moment": "2.30.1",
        "qs": "6.13.0",
        "semver": "7.6.3",
        "tar": "7.4.3",
        "ws": "7.4.4",
    }

    # Pre-seed separate module & separate app to verify isolation
    other_mod_scan = _submit_and_run_local_scan(
        app, client, org="default",
        project_id=bound_other_mod.application_id, application_id=bound_other_mod.module_id,
        project_name="AutoCloseApp", application_name="billing-worker",
        version="1.0.0", deps={"minimist": "1.2.5"}, filename="package.json",
    )
    other_app_scan = _submit_and_run_local_scan(
        app, client, org="default",
        project_id=bound_other_app.application_id, application_id=bound_other_app.module_id,
        project_name="SeparateApp", application_name="core-api",
        version="1.0.0", deps={"minimist": "1.2.5"}, filename="package.json",
    )

    # --- SCAN 1: 10 old components ---
    s1 = _submit_and_run_local_scan(
        app, client, org="default",
        project_id=bound_main.application_id, application_id=bound_main.module_id,
        project_name="AutoCloseApp", application_name="core-api",
        version="1.0.0", deps=deps_scan1, filename="package-1-10-old-components.json",
    )
    assert s1["status"] == "COMPLETED"
    s1_comps = db.execute("SELECT COUNT(*) FROM sbom_components WHERE sbom_id = ?", (s1["snapshot_id"],)).fetchone()[0]
    assert s1_comps >= 10

    s1_cves = {
        r[0]
        for r in db.execute(
            "SELECT DISTINCT UPPER(v.vulnerability_key) FROM findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id WHERE f.sbom_id = ?",
            (s1["snapshot_id"],),
        ).fetchall()
    }
    assert len(s1_cves) > 0

    # --- SCAN 2: 5 fixed, 5 old ---
    s2 = _submit_and_run_local_scan(
        app, client, org="default",
        project_id=bound_main.application_id, application_id=bound_main.module_id,
        project_name="AutoCloseApp", application_name="core-api",
        version="1.0.1", deps=deps_scan2, filename="package-2-5-old-components.json",
    )
    assert s2["status"] == "COMPLETED"
    s2_comps = db.execute("SELECT COUNT(*) FROM sbom_components WHERE sbom_id = ?", (s2["snapshot_id"],)).fetchone()[0]
    assert s2_comps >= 10

    s2_cves = {
        r[0]
        for r in db.execute(
            "SELECT DISTINCT UPPER(v.vulnerability_key) FROM findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id WHERE f.sbom_id = ?",
            (s2["snapshot_id"],),
        ).fetchall()
    }
    disappeared_after_s2 = s1_cves - s2_cves
    remaining_after_s2 = s1_cves & s2_cves
    assert len(disappeared_after_s2) > 0
    assert len(remaining_after_s2) > 0

    for cve in disappeared_after_s2:
        f_status = db.execute(
            """SELECT f.status, f.vex_status FROM findings f
               JOIN vulnerabilities v ON v.id = f.vulnerability_id
               WHERE f.sbom_id = ? AND UPPER(v.vulnerability_key) = ?""",
            (s1["snapshot_id"], cve),
        ).fetchone()
        assert f_status["status"] == "Fixed"
        assert f_status["vex_status"] == "fixed"

        t_row = db.execute(
            """SELECT status, vex_status, owner FROM vulnerability_triage
               WHERE organization_id = 'default' AND UPPER(vulnerability_key) = ?
                 AND application_name = 'AutoCloseApp' AND module_name = 'core-api'""",
            (cve,),
        ).fetchone()
        assert t_row is not None
        assert t_row["status"] == "Fixed"
        assert t_row["owner"] == "SYSTEM"

    for cve in remaining_after_s2:
        f2 = db.execute(
            """SELECT f.status FROM findings f
               JOIN vulnerabilities v ON v.id = f.vulnerability_id
               WHERE f.sbom_id = ? AND UPPER(v.vulnerability_key) = ?""",
            (s2["snapshot_id"], cve),
        ).fetchone()
        assert f2["status"] == "Open"

    logs_after_s2 = db.execute(
        "SELECT action, component_name, changed_by, reason FROM inventory_change_log WHERE application_id = 'AutoCloseApp' AND module_id = 'core-api' AND action = 'AUTO_SCAN_CLOSE'"
    ).fetchall()
    assert len(logs_after_s2) >= len(disappeared_after_s2)

    # Cross-module & cross-app isolation
    assert db.execute("SELECT status FROM findings WHERE sbom_id = ?", (other_mod_scan["snapshot_id"],)).fetchone()["status"] == "Open"
    assert db.execute("SELECT status FROM findings WHERE sbom_id = ?", (other_app_scan["snapshot_id"],)).fetchone()["status"] == "Open"

    # Manual Closed status before Scan 3 must NOT be overwritten
    s2_not_ws = [
        r[0]
        for r in db.execute(
            """SELECT DISTINCT UPPER(v.vulnerability_key) FROM findings f
               JOIN vulnerabilities v ON v.id = f.vulnerability_id
               JOIN sbom_components sc ON sc.id = f.sbom_component_id
               WHERE f.sbom_id = ? AND LOWER(sc.name) <> 'ws'""",
            (s2["snapshot_id"],),
        ).fetchall()
    ]
    manual_cve = sorted(s2_not_ws)[0]
    resp_patch = client.patch(
        f"/api/v1/vulnerabilities/{manual_cve}/status",
        headers={"X-Organization-Id": "default"},
        json={
            "status": "Closed",
            "vexStatus": "not_affected",
            "project": "AutoCloseApp",
            "application": "core-api",
            "justification": "Manual security sign-off",
        },
    )
    assert resp_patch.status_code == 200

    # --- SCAN 3: 9 fixed, 1 old (ws@7.4.4) ---
    s3 = _submit_and_run_local_scan(
        app, client, org="default",
        project_id=bound_main.application_id, application_id=bound_main.module_id,
        project_name="AutoCloseApp", application_name="core-api",
        version="1.0.2", deps=deps_scan3, filename="package-3-1-old-component.json",
    )
    assert s3["status"] == "COMPLETED"
    s3_cves = {
        r[0]
        for r in db.execute(
            "SELECT DISTINCT UPPER(v.vulnerability_key) FROM findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id WHERE f.sbom_id = ?",
            (s3["snapshot_id"],),
        ).fetchall()
    }
    disappeared_after_s3 = s2_cves - s3_cves
    assert len(disappeared_after_s3) > 0
    assert len(s3_cves) > 0

    t_manual = db.execute(
        """SELECT status, justification FROM vulnerability_triage
           WHERE organization_id = 'default' AND UPPER(vulnerability_key) = ?
             AND application_name = 'AutoCloseApp'""",
        (manual_cve,),
    ).fetchone()
    assert t_manual["status"] == "Fixed"
    assert t_manual["justification"] == "Manual security sign-off"

    for cve in s3_cves:
        f3 = db.execute(
            """SELECT f.status FROM findings f
               JOIN vulnerabilities v ON v.id = f.vulnerability_id
               WHERE f.sbom_id = ? AND UPPER(v.vulnerability_key) = ?""",
            (s3["snapshot_id"], cve),
        ).fetchone()
        assert f3["status"] == ("Fixed" if cve == manual_cve else "Open")

    # Repeated rescan must NOT create duplicate AUTO_SCAN_CLOSE logs
    log_count_before_repeat = db.execute(
        "SELECT COUNT(*) FROM inventory_change_log WHERE application_id = 'AutoCloseApp' AND module_id = 'core-api' AND action = 'AUTO_SCAN_CLOSE'"
    ).fetchone()[0]
    s3_repeat = _submit_and_run_local_scan(
        app, client, org="default",
        project_id=bound_main.application_id, application_id=bound_main.module_id,
        project_name="AutoCloseApp", application_name="core-api",
        version="1.0.3", deps=deps_scan3, filename="package-3-1-old-component.json",
    )
    assert s3_repeat["status"] == "COMPLETED"
    log_count_after_repeat = db.execute(
        "SELECT COUNT(*) FROM inventory_change_log WHERE application_id = 'AutoCloseApp' AND module_id = 'core-api' AND action = 'AUTO_SCAN_CLOSE'"
    ).fetchone()[0]
    assert log_count_after_repeat == log_count_before_repeat

    # Failed vulnerability lookup must NOT auto-close remaining CVEs
    orig_correlate = orch.vulns.correlate
    try:
        def _fail_lookup(_snap):
            raise VulnerabilityLookupError("Simulated OSV outage")
        orch.vulns.correlate = _fail_lookup
        with pytest.raises(TerminalError):
            _submit_and_run_local_scan(
                app, client, org="default",
                project_id=bound_main.application_id, application_id=bound_main.module_id,
                project_name="AutoCloseApp", application_name="core-api",
                version="1.0.4", deps={k: v for k, v in deps_scan3.items() if k != "ws"},
                filename="package-all-fixed.json",
            )
    finally:
        orch.vulns.correlate = orig_correlate

    for cve in s3_cves:
        f3_rep = db.execute(
            """SELECT f.status FROM findings f
               JOIN vulnerabilities v ON v.id = f.vulnerability_id
               WHERE f.sbom_id = ? AND UPPER(v.vulnerability_key) = ?""",
            (s3_repeat["snapshot_id"], cve),
        ).fetchone()
        assert f3_rep["status"] == ("Fixed" if cve == manual_cve else "Open")

    # Verify API readback (GET /api/v1/vulnerabilities?scope=latest)
    vuln_resp = client.get("/api/v1/vulnerabilities?scope=latest", headers={"X-Organization-Id": "default"})
    assert vuln_resp.status_code == 200
    api_items = vuln_resp.json()["data"]["items"]
    core_api_items = [it for it in api_items if it["project"] == "AutoCloseApp" and it["application"] == "core-api"]
    assert {it["vulnerability_id"].upper() for it in core_api_items} == s3_cves

    print(
        json.dumps(
            {
                "catalog": {
                    "AutoCloseApp_core_api": [bound_main.application_id, bound_main.module_id],
                    "AutoCloseApp_billing_worker": [bound_other_mod.application_id, bound_other_mod.module_id],
                    "SeparateApp_core_api": [bound_other_app.application_id, bound_other_app.module_id],
                },
                "scan1": {"id": s1["id"], "sbom_id": s1["snapshot_id"], "cves": len(s1_cves), "sample": sorted(s1_cves)[:5]},
                "scan2": {"id": s2["id"], "sbom_id": s2["snapshot_id"], "cves": len(s2_cves), "auto_closed": len(disappeared_after_s2)},
                "scan3": {"id": s3["id"], "sbom_id": s3["snapshot_id"], "cves": len(s3_cves), "auto_closed": len(disappeared_after_s3)},
                "manual_cve_preserved": manual_cve,
                "scan3_repeat": {"id": s3_repeat["id"], "logs_before": log_count_before_repeat, "logs_after": log_count_after_repeat},
                "sample_audit_log": dict(logs_after_s2[0]) if logs_after_s2 else None,
            },
            indent=2,
            default=str,
        )
    )


def test_zero_vuln_rescan_surfaces_fixed_in_vm_and_preserves_history():
    """When a rescan has 0 vulnerabilities, prior CVEs are marked Fixed and surfaced in VM include_fixed/status=Fixed + history."""
    app = _fresh()
    client = TestClient(app)
    db = app.state.db
    catalog = CatalogRepo(db)
    bound = catalog.ensure_named("default", "ZeroVulnApp", "web")

    # Scan 1: vulnerable lodash@4.17.20
    s1 = _submit_and_run_local_scan(
        app, client, org="default",
        project_id=bound.application_id, application_id=bound.module_id,
        project_name="ZeroVulnApp", application_name="web",
        version="1.0.0", deps={"lodash": "4.17.20"}, filename="package.json",
    )
    assert s1["status"] == "COMPLETED"
    s1_cves = {
        r[0]
        for r in db.execute(
            "SELECT DISTINCT UPPER(v.vulnerability_key) FROM findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id WHERE f.sbom_id = ?",
            (s1["snapshot_id"],),
        ).fetchall()
    }
    assert len(s1_cves) > 0

    # Scan 2: clean (0 vulnerabilities — vulnerable lodash removed/replaced)
    s2 = _submit_and_run_local_scan(
        app, client, org="default",
        project_id=bound.application_id, application_id=bound.module_id,
        project_name="ZeroVulnApp", application_name="web",
        version="1.0.1", deps={"express": "4.21.2"}, filename="package.json",
    )
    assert s2["status"] == "COMPLETED"

    # Open filter returns 0
    r_open = client.get("/api/v1/vulnerabilities?scope=latest&status=Open", headers={"X-Organization-Id": "default"})
    assert r_open.status_code == 200
    assert r_open.json()["data"]["total"] == 0

    # Fixed filter and include_fixed=true both surface all remediated CVEs as Fixed
    r_fixed = client.get("/api/v1/vulnerabilities?scope=latest&status=Fixed", headers={"X-Organization-Id": "default"})
    assert r_fixed.status_code == 200
    fixed_items = r_fixed.json()["data"]["items"]
    assert {it["vulnerability_id"].upper() for it in fixed_items} == s1_cves
    assert all(it["status"] == "Fixed" for it in fixed_items)

    r_inc = client.get("/api/v1/vulnerabilities?scope=latest&include_fixed=true", headers={"X-Organization-Id": "default"})
    assert r_inc.status_code == 200
    assert {it["vulnerability_id"].upper() for it in r_inc.json()["data"]["items"]} == s1_cves

    # Scan-wise history for each fixed CVE shows Open (Scan 1) -> Fixed (Scan 2)
    sample_cve = sorted(s1_cves)[0]
    r_hist = client.get(
        f"/api/v1/vulnerabilities/{sample_cve}/history?application=ZeroVulnApp&module=web",
        headers={"X-Organization-Id": "default"},
    )
    assert r_hist.status_code == 200
    events = r_hist.json()["data"]["items"]
    event_types = {e["event_type"] for e in events}
    assert "VULN_DETECTED" in event_types
    assert "VULN_AUTO_CLOSED" in event_types
