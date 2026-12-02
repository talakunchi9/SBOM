"""Comprehensive tests for Centralized Audit Logs, Individual CVE History, and 3-Status Rules."""

from __future__ import annotations

import base64
import io
import json
import os
import uuid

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


def _submit_and_run_scan(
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
        files={"file": ("package.json", io.BytesIO(_make_package_json_bytes(deps, application_name)), "application/json")},
    )
    assert resp.status_code in (200, 201, 202), resp.text
    d = resp.json()["data"]
    scan_id = d.get("id") or d["scan_id"]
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


def _mock_osv_correlate(snap: dict) -> None:
    """Deterministic vulnerability lookup simulating real advisories for lodash/minimist/ws."""
    matches = []
    for comp in snap.get("components") or []:
        name = (comp.get("name") or "").lower()
        ver = comp.get("version") or ""
        if name == "lodash" and ver == "4.17.15":
            matches.append(
                {
                    "component_id": comp["id"],
                    "vulnerability_id": "CVE-2021-23337",
                    "source": "osv",
                    "severity": "HIGH",
                    "cvss_score": 7.2,
                    "status": "Open",
                    "vex_status": "affected",
                }
            )
        if name == "minimist" and ver == "1.2.5":
            matches.append(
                {
                    "component_id": comp["id"],
                    "vulnerability_id": "CVE-2021-44906",
                    "source": "osv",
                    "severity": "CRITICAL",
                    "cvss_score": 9.8,
                    "status": "Open",
                    "vex_status": "affected",
                }
            )
        if name == "ws" and ver == "7.4.4":
            matches.append(
                {
                    "component_id": comp["id"],
                    "vulnerability_id": "CVE-2021-32640",
                    "source": "osv",
                    "severity": "HIGH",
                    "cvss_score": 7.5,
                    "status": "Open",
                    "vex_status": "affected",
                }
            )
    snap.setdefault("raw_metadata", {})["vuln_lookup_completed"] = True
    snap["raw_metadata"]["vulnerability_matches"] = matches


def test_centralized_audit_logs_and_cve_history_end_to_end():
    app = _fresh()
    client = TestClient(app)
    db = app.state.db
    orch = app.state.orch
    orch.vulns.correlate = _mock_osv_correlate
    catalog = CatalogRepo(db)

    # Application & Module creation via API (records APP_CREATED, MODULE_CREATED)
    r_app = client.post(
        "/api/v1/catalog/projects",
        headers={"X-Organization-Id": "default", "X-User-Id": "admin"},
        json={"name": "AuditApp", "applications": ["api-svc", "worker-svc"]},
    )
    assert r_app.status_code == 201
    bound_api = catalog.ensure_named("default", "AuditApp", "api-svc")
    bound_worker = catalog.ensure_named("default", "AuditApp", "worker-svc")
    bound_other = catalog.ensure_named("default", "OtherApp", "api-svc")

    # Save credential and confirm secret token never appears in audit_logs
    secret_token = "ghp_super_secret_token_do_not_log_12345"
    r_cred = client.post(
        "/api/v1/credentials/github",
        headers={"X-Organization-Id": "default"},
        json={"type": "GITHUB_FINE_GRAINED_PAT", "name": "audit-pat", "token": secret_token, "repository_scope": ["*"]},
    )
    assert r_cred.status_code in (200, 201)

    # Test A: Initial detection scan on AuditApp / api-svc (3 CVEs) & isolation targets
    s_worker = _submit_and_run_scan(
        app, client, org="default",
        project_id=bound_worker.project_id, application_id=bound_worker.application_id,
        project_name="AuditApp", application_name="worker-svc",
        version="1.0.0", deps={"minimist": "1.2.5"},
    )
    s_other = _submit_and_run_scan(
        app, client, org="default",
        project_id=bound_other.project_id, application_id=bound_other.application_id,
        project_name="OtherApp", application_name="api-svc",
        version="1.0.0", deps={"minimist": "1.2.5"},
    )
    s1 = _submit_and_run_scan(
        app, client, org="default",
        project_id=bound_api.project_id, application_id=bound_api.application_id,
        project_name="AuditApp", application_name="api-svc",
        version="1.0.0", deps={"lodash": "4.17.15", "minimist": "1.2.5", "ws": "7.4.4"},
    )
    assert s1["status"] == "COMPLETED"

    # Verify VULN_DETECTED in audit_logs and CVE history endpoint
    hist_lodash = client.get(
        "/api/v1/vulnerabilities/CVE-2021-23337/history?project=AuditApp&application=api-svc",
        headers={"X-Organization-Id": "default"},
    )
    assert hist_lodash.status_code == 200
    items_lodash = hist_lodash.json()["data"]["items"]
    assert len(items_lodash) == 1
    assert items_lodash[0]["event_type"] == "VULN_DETECTED"
    assert items_lodash[0]["new_status"] == "Open"
    assert items_lodash[0]["actor"] == "SYSTEM"

    # Test B: Manual Open -> Fixed requires justification
    bad_fix = client.patch(
        "/api/v1/vulnerabilities/CVE-2021-23337/status",
        headers={"X-Organization-Id": "default"},
        json={"status": "Fixed", "project": "AuditApp", "application": "api-svc", "justification": ""},
    )
    assert bad_fix.status_code == 400

    ok_fix = client.patch(
        "/api/v1/vulnerabilities/CVE-2021-23337/status",
        headers={"X-Organization-Id": "default", "X-User-Id": "admin"},
        json={"status": "Fixed", "project": "AuditApp", "application": "api-svc", "justification": "Patched via internal backport"},
    )
    assert ok_fix.status_code == 200
    assert ok_fix.json()["data"]["status"] == "Fixed"

    # Test C: Manual Open -> Accepted requires justification
    bad_acc = client.patch(
        "/api/v1/vulnerabilities/CVE-2021-32640/status",
        headers={"X-Organization-Id": "default"},
        json={"status": "Accepted", "project": "AuditApp", "application": "api-svc", "justification": ""},
    )
    assert bad_acc.status_code == 400

    ok_acc = client.patch(
        "/api/v1/vulnerabilities/CVE-2021-32640/status",
        headers={"X-Organization-Id": "default", "X-User-Id": "admin"},
        json={"status": "Accepted", "project": "AuditApp", "application": "api-svc", "justification": "WebSocket endpoint is internal only"},
    )
    assert ok_acc.status_code == 200
    assert ok_acc.json()["data"]["status"] == "Accepted"

    # Verify single audit event per manual change & CVE history newest-first
    hist_acc = client.get(
        "/api/v1/vulnerabilities/CVE-2021-32640/history?project=AuditApp&application=api-svc",
        headers={"X-Organization-Id": "default"},
    ).json()["data"]["items"]
    assert [x["event_type"] for x in hist_acc] == ["VULN_STATUS_CHANGED", "VULN_DETECTED"]
    assert hist_acc[0]["previous_status"] == "Open"
    assert hist_acc[0]["new_status"] == "Accepted"
    assert hist_acc[0]["actor"] == "admin"
    assert hist_acc[0]["reason"] == "WebSocket endpoint is internal only"

    # Test D: Rescan fixes minimist (Open -> Fixed automatically), while ws (Accepted) & lodash (Fixed) are preserved
    s2 = _submit_and_run_scan(
        app, client, org="default",
        project_id=bound_api.project_id, application_id=bound_api.application_id,
        project_name="AuditApp", application_name="api-svc",
        version="1.0.1", deps={"lodash": "4.17.21", "minimist": "1.2.8", "ws": "8.18.0"},
    )
    assert s2["status"] == "COMPLETED"

    # minimist (CVE-2021-44906) should be auto-closed to Fixed by SYSTEM
    t_min = db.execute(
        "SELECT status, owner FROM vulnerability_triage WHERE vulnerability_key='CVE-2021-44906' AND project_name='AuditApp' AND application_name='api-svc'"
    ).fetchone()
    assert t_min["status"] == "Fixed"
    assert t_min["owner"] == "SYSTEM"

    hist_min = client.get(
        "/api/v1/vulnerabilities/CVE-2021-44906/history?project=AuditApp&application=api-svc",
        headers={"X-Organization-Id": "default"},
    ).json()["data"]["items"]
    assert hist_min[0]["event_type"] == "VULN_AUTO_CLOSED"
    assert hist_min[0]["previous_status"] == "Open"
    assert hist_min[0]["new_status"] == "Fixed"
    assert hist_min[0]["actor"] == "SYSTEM"
    assert hist_min[0]["source"] == "Rescan"
    assert hist_min[0]["scan_id"] == s2["id"]

    # Accepted ws (CVE-2021-32640) must NOT be overwritten to Fixed by auto-close
    t_ws = db.execute(
        "SELECT status FROM vulnerability_triage WHERE vulnerability_key='CVE-2021-32640' AND project_name='AuditApp' AND application_name='api-svc'"
    ).fetchone()
    assert t_ws["status"] == "Accepted"

    # Test F: Module & App isolation (minimist in worker-svc and OtherApp must remain Open)
    assert db.execute("SELECT status FROM findings WHERE sbom_id = ?", (s_worker["snapshot_id"],)).fetchone()["status"] == "Open"
    assert db.execute("SELECT status FROM findings WHERE sbom_id = ?", (s_other["snapshot_id"],)).fetchone()["status"] == "Open"

    # Test E: Failed lookup does not create VULN_AUTO_CLOSED
    auto_close_before_fail = db.execute(
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'VULN_AUTO_CLOSED'"
    ).fetchone()[0]
    def _fail_lookup(_snap):
        raise VulnerabilityLookupError("OSV outage")
    orch.vulns.correlate = _fail_lookup
    with pytest.raises(TerminalError):
        _submit_and_run_scan(
            app, client, org="default",
            project_id=bound_worker.project_id, application_id=bound_worker.application_id,
            project_name="AuditApp", application_name="worker-svc",
            version="1.0.1", deps={"minimist": "1.2.8"},
        )
    auto_close_after_fail = db.execute(
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'VULN_AUTO_CLOSED'"
    ).fetchone()[0]
    assert auto_close_after_fail == auto_close_before_fail
    assert db.execute("SELECT status FROM findings WHERE sbom_id = ?", (s_worker["snapshot_id"],)).fetchone()["status"] == "Open"

    # Test G: Duplicate status update / repeated scan does not emit duplicate audit rows
    orch.vulns.correlate = _mock_osv_correlate
    dup_fix = client.patch(
        "/api/v1/vulnerabilities/CVE-2021-23337/status",
        headers={"X-Organization-Id": "default"},
        json={"status": "Fixed", "project": "AuditApp", "application": "api-svc", "justification": "Same status"},
    )
    assert dup_fix.status_code == 200
    fix_events = db.execute(
        "SELECT COUNT(*) FROM audit_logs WHERE entity_id = 'CVE-2021-23337' AND event_type = 'VULN_STATUS_CHANGED'"
    ).fetchone()[0]
    assert fix_events == 1

    # Audit Log API: filters, search, pagination, CSV export, org isolation, no secrets
    r_all = client.get("/api/v1/audit-log?limit=50", headers={"X-Organization-Id": "default"})
    assert r_all.status_code == 200
    all_items = r_all.json()["data"]["items"]
    assert len(all_items) > 0
    assert secret_token not in json.dumps(all_items)

    r_evt = client.get("/api/v1/audit-log?event_type=VULN_AUTO_CLOSED", headers={"X-Organization-Id": "default"})
    assert all(x["event_type"] == "VULN_AUTO_CLOSED" for x in r_evt.json()["data"]["items"])

    r_csv = client.get("/api/v1/audit-log?format=csv", headers={"X-Organization-Id": "default"})
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers["content-type"]
    assert "Date & Time,Event,Entity Type" in r_csv.text

    r_other_org = client.get("/api/v1/audit-log", headers={"X-Organization-Id": "other-org"})
    assert r_other_org.status_code == 200
    assert r_other_org.json()["data"]["total"] == 0
