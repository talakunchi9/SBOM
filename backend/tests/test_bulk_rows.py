"""Bulk scan hierarchy (Application -> Module), naming, and optional repository_url tests."""

import io

from fastapi.testclient import TestClient
from openpyxl import Workbook

from app.main import create_app
from app.sources.workspace import parse_bulk

HEADER = "application_name,module_name,version,repository_url,branch,authentication_reference,scan_type\n"


def _parse(body: str):
    return parse_bulk("Bulk Scan 35.csv", (HEADER + body).encode(), 1024 * 1024)


def test_first_module_is_kept_and_duplicate_is_reported():
    rows, errors = _parse(
        "WorkforceEdge,Backend,1.0.0,https://github.com/expressjs/express,master,,GITHUB\n"
        "WorkforceEdge,Backend,2.0.0,https://github.com/ExpressJS/express.git,master,,GITHUB\n"
        "WorkforceEdge,Frontend,1.0.0,https://github.com/vitejs/vite,main,,GITHUB\n"
    )
    assert [row["application_name"] for row in rows] == ["WorkforceEdge", "WorkforceEdge", "WorkforceEdge"]
    assert [row["module_name"] for row in rows] == ["Backend", "Backend", "Frontend"]
    assert rows[0]["repository_url"] == "https://github.com/expressjs/express"
    assert [err["code"] for err in errors] == ["DUPLICATE_PROJECT"]
    assert errors[0]["row"] == 3
    assert "row 2" in errors[0]["message"]


def test_same_module_with_different_branch_is_not_a_duplicate():
    _rows, errors = _parse(
        "WorkforceEdge,Backend,1.0.0,https://github.com/acme/api,main,,GITHUB\n"
        "WorkforceEdge,Backend,1.0.0,https://github.com/acme/api,release,,GITHUB\n"
    )
    assert errors == []


def test_invalid_row_does_not_reject_the_file():
    rows, errors = _parse(
        ",,,not-a-url,, ,LOCAL\n"
        "\n"
        "Omniviah,Backend API,1.0.0,https://github.com/acme/api,main,,GITHUB\n"
    )
    assert len(rows) == 2
    assert {err["code"] for err in errors} == {
        "MISSING_APPLICATION_NAME",
        "MISSING_MODULE_NAME",
        "MISSING_VERSION",
        "INVALID_GITHUB_URL",
        "UNSUPPORTED_SCAN_TYPE",
    }
    assert all(err["row"] == 2 for err in errors)
    assert any("Row 2:" in err["message"] for err in errors if err["code"] == "INVALID_GITHUB_URL")
    assert rows[1]["application_name"] == "Omniviah"
    assert rows[1]["module_name"] == "Backend API"


def test_missing_required_column_rejects_and_no_project_name_required():
    try:
        parse_bulk("bulk.csv", b"application_name,repository_url\nApp,https://github.com/acme/api\n", 1024)
    except ValueError as exc:
        assert "module_name" in str(exc)
    else:
        raise AssertionError("expected missing column")


def test_optional_repository_url_missing_column_or_empty_is_accepted():
    # Without repository_url column
    csv_no_col = "application_name,module_name,version\nWorkforceEdge,Backend,1.0.0\nWorkforceEdge,Frontend,1.0.0\n"
    rows, errors = parse_bulk("apps.csv", csv_no_col.encode(), 1024 * 1024)
    assert errors == []
    assert len(rows) == 2
    assert rows[0]["repository_url"] == ""
    assert rows[1]["module_name"] == "Frontend"

    # Mixed empty and valid repository_url
    rows2, errors2 = _parse(
        "WorkforceEdge,Backend,1.0.0,https://github.com/expressjs/express,main,,GITHUB\n"
        "WorkforceEdge,Admin Panel,1.0.0,,,,\n"
    )
    assert errors2 == []
    assert rows2[0]["repository_url"] == "https://github.com/expressjs/express"
    assert rows2[1]["repository_url"] == ""


def test_empty_bulk_file_rejects():
    try:
        parse_bulk("projects.csv", b"", 1024)
    except ValueError as exc:
        assert "empty file" in str(exc).lower()
    else:
        raise AssertionError("expected empty file error")


def test_empty_spreadsheet_no_data_rows_rejects():
    try:
        parse_bulk("projects.csv", HEADER.encode(), 1024)
    except ValueError as exc:
        assert "empty file" in str(exc).lower()
    else:
        raise AssertionError("expected empty file error")


def test_xlsx_bulk_file_parses_and_api_groups_application_modules():
    import uuid
    tag = uuid.uuid4().hex[:8]
    wb = Workbook()
    ws = wb.active
    ws.append(["application_name", "module_name", "version", "repository_url", "branch"])
    ws.append(["WorkforceEdge", "Backend", "1.0.0", f"https://github.com/example/wf-backend-{tag}", "master"])
    ws.append(["WorkforceEdge", "Frontend", "1.0.0", f"https://github.com/example/wf-frontend-{tag}", "main"])
    ws.append(["WorkforceEdge", "Admin Panel", "1.0.0", "", ""])
    ws.append(["Omniviah", "Backend API", "1.0.0", f"https://github.com/example/omni-api-{tag}", "main"])
    ws.append(["Omniviah", "Web Frontend", "1.0.0", "", ""])
    buf = io.BytesIO()
    wb.save(buf)

    app = create_app()
    client = TestClient(app)
    resp = client.post(
        "/api/v1/scans/bulk",
        files={
            "file": (
                "Bulk Scan 35.xlsx",
                buf.getvalue(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert resp.status_code == 202
    data = resp.json()["data"]
    assert data["bulk_name"] == "Bulk Scan 35"
    assert data["project_id"] == "Bulk Scan 35"
    assert data["filename"] == "Bulk Scan 35.xlsx"
    assert data["total_rows"] == 5
    assert data["queued_rows"] == 3
    assert data["registered_rows"] == 2
    assert data["invalid_rows"] == 0
    assert data["validation_errors"] is None

    db = app.state.db
    apps = db.execute("SELECT id, name FROM applications WHERE name IN ('WorkforceEdge', 'Omniviah')").fetchall()
    assert {r["name"] for r in apps} == {"WorkforceEdge", "Omniviah"}
    assert len(apps) == 2

    mods = db.execute(
        "SELECT COALESCE(NULLIF(application_name, ''), application_id) AS app_name, "
        "COALESCE(NULLIF(module_name, ''), module_id) AS mod_name, scan_status "
        "FROM scans WHERE bulk_scan_id = ?",
        (data["id"],),
    ).fetchall()
    pairs = {(r["app_name"], r["mod_name"]) for r in mods}
    assert pairs == {
        ("WorkforceEdge", "Backend"),
        ("WorkforceEdge", "Frontend"),
        ("WorkforceEdge", "Admin Panel"),
        ("Omniviah", "Backend API"),
        ("Omniviah", "Web Frontend"),
    }
    statuses = {(r["app_name"], r["mod_name"]): r["scan_status"] for r in mods}
    assert statuses[("WorkforceEdge", "Backend")] in ("PENDING", "QUEUED")
    assert statuses[("WorkforceEdge", "Admin Panel")] == "REGISTERED"
    assert statuses[("Omniviah", "Web Frontend")] == "REGISTERED"

    # Verify get_bulk keeps Bulk Scan 35 group name & application/module fields
    agg = client.get(f"/api/v1/bulk-scans/{data['id']}").json()["data"]
    assert agg["bulk_name"] == "Bulk Scan 35"
    assert agg["project_id"] == "Bulk Scan 35"
    assert agg["lifecycle_status"] == "Active"
    assert len(agg["items"]) == 5

    # Verify decommission & reactivate via bulk lifecycle endpoint
    decom = client.patch(
        f"/api/v1/bulk-scans/{data['id']}/lifecycle-status",
        json={"lifecycle_status": "Decommissioned"},
    )
    assert decom.status_code == 200
    assert decom.json()["data"]["lifecycle_status"] == "Decommissioned"
    agg_decom = client.get(f"/api/v1/bulk-scans/{data['id']}").json()["data"]
    assert agg_decom["lifecycle_status"] == "Decommissioned"

    reactivate = client.patch(
        f"/api/v1/bulk-scans/{data['id']}/lifecycle-status",
        json={"lifecycle_status": "Active"},
    )
    assert reactivate.status_code == 200
    assert client.get(f"/api/v1/bulk-scans/{data['id']}").json()["data"]["lifecycle_status"] == "Active"


def test_xls_bulk_file_parses():
    content = HEADER + "WorkforceEdge,Backend,1.0.0,https://github.com/expressjs/express,master,,GITHUB\n"
    rows, errors = parse_bulk("Bulk Scan 35.xls", content.encode(), 1024 * 1024)
    assert len(rows) == 1
    assert errors == []
    assert rows[0]["application_name"] == "WorkforceEdge"
    assert rows[0]["module_name"] == "Backend"
