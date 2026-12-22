"""Bulk scan upload and management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, File, Form, Request, UploadFile

from app.api.common import envelope, error_response, org_from_request, rid_from_request
from app.audit.service import get_current_actor, record_audit
from app.core.db import finish
from app.repositories.store import utcnow
from app.sources.workspace import parse_bulk

router = APIRouter(tags=["bulk-scans"])


@router.post("/api/v1/scans/bulk")
async def bulk_upload(
    request: Request,
    file: UploadFile | None = File(default=None),
    application_name: str = Form(default=""),
    project_name: str = Form(default=""),
):
    rid = rid_from_request(request)
    cfg = request.app.state.cfg
    if file is None or not file.filename:
        return error_response("INVALID_INPUT", "file field is required", rid, 400)
    lower = file.filename.lower()
    if not (lower.endswith(".csv") or lower.endswith(".xlsx") or lower.endswith(".xls")):
        return error_response("UNSUPPORTED_FILE", "expected .csv, .xlsx, or .xls", rid, 400)
    blob = await file.read()
    if len(blob) == 0:
        return error_response(
            "EMPTY_FILE",
            f"The spreadsheet file '{file.filename}' is empty (0 bytes). Empty files cannot be scanned.",
            rid,
            400,
        )
    if len(blob) > cfg.max_bulk_file_bytes:
        return error_response("INVALID_INPUT", "multipart parse failed", rid, 400)
    try:
        rows, errors = parse_bulk(file.filename, blob, cfg.max_bulk_file_bytes)
    except Exception as exc:
        msg = str(exc)
        code = "EMPTY_FILE" if "empty file" in msg.lower() else "INVALID_BULK_FILE"
        error_message = (
            f"The spreadsheet file '{file.filename}' contains no data rows or is empty. Empty files cannot be scanned."
            if "empty file" in msg.lower()
            else msg
        )
        return error_response(code, error_message, rid, 400)
    if len(rows) > cfg.max_bulk_rows:
        return error_response("TOO_MANY_ROWS", "file exceeds MAX_BULK_ROWS", rid, 400)

    bulk_service = request.app.state.bulk_service
    org = org_from_request(request)
    target_app = application_name or project_name
    if target_app:
        with request.app.state.db.lock:
            p_row = request.app.state.db.execute(
                """SELECT lifecycle_status FROM applications
                   WHERE organization_id = ? AND (id = ? OR LOWER(name) = LOWER(?))
                   LIMIT 1""",
                (org, target_app, target_app),
            ).fetchone()
            if p_row and str(p_row[0] or "").lower() == "decommissioned":
                return error_response(
                    "APPLICATION_DECOMMISSIONED",
                    "Application is decommissioned. Mark it Active first.",
                    rid,
                    409,
                )
    try:
        aggregate = bulk_service.submit_bulk(org, target_app, file.filename, rows, errors)
    except Exception as exc:
        return error_response("SUBMIT_FAILED", str(exc), rid, 500)
    return envelope(aggregate, rid, 202)


@router.get("/api/v1/scans/bulk/{bulk_id}")
@router.get("/api/v1/bulk-scans/{bulk_id}")
def get_bulk(bulk_id: str, request: Request):
    rid = rid_from_request(request)
    bulk_service = request.app.state.bulk_service
    agg = bulk_service.get_bulk(bulk_id, org_from_request(request))
    if agg is None:
        return error_response("BULK_NOT_FOUND", "not found", rid, 404)
    return envelope(agg, rid)


@router.get("/api/v1/bulk-scans/{bulk_id}/results")
def bulk_results(bulk_id: str, request: Request):
    rid = rid_from_request(request)
    bulk_service = request.app.state.bulk_service
    agg = bulk_service.get_bulk(bulk_id, org_from_request(request))
    if agg is None:
        return error_response("BULK_NOT_FOUND", "not found", rid, 404)
    return envelope(agg["items"], rid)


@router.patch("/api/v1/bulk-scans/{bulk_id}/lifecycle-status")
async def update_bulk_lifecycle_status(bulk_id: str, request: Request):
    org = org_from_request(request)
    rid = rid_from_request(request)
    try:
        body = await request.json()
    except Exception:
        body = {}
    status = str(body.get("lifecycle_status") or body.get("status") or "").strip()
    if not status:
        return error_response("INVALID_INPUT", "lifecycle_status is required", rid, 400)
    s_lower = status.lower()
    if s_lower in ("decommission", "decommissioned", "inactive", "disabled"):
        norm_status = "Decommissioned"
    elif s_lower in ("active", "enabled"):
        norm_status = "Active"
    else:
        norm_status = "Decommissioned" if "decommission" in s_lower else "Active"

    db = request.app.state.db
    rows = db.execute(
        """SELECT DISTINCT COALESCE(NULLIF(application_name, ''), application_id) AS application_ref,
                           catalog_application_id, bulk_file_name
           FROM scans
           WHERE bulk_scan_id = ? AND organization_id = ?""",
        (bulk_id, org),
    ).fetchall()
    if not rows:
        return error_response("BULK_NOT_FOUND", "not found", rid, 404)

    now = utcnow()
    app_targets = list({str(r["application_ref"]) for r in rows if r["application_ref"]})
    cat_ids = list({str(r["catalog_application_id"]) for r in rows if r["catalog_application_id"]})
    with db.lock:
        for t in app_targets:
            db.execute(
                """UPDATE applications
                   SET lifecycle_status = ?, updated_at = ?
                   WHERE organization_id = ? AND (id = ? OR LOWER(name) = LOWER(?))""",
                (norm_status, now, org, t, t),
            )
        for cid in cat_ids:
            db.execute(
                """UPDATE applications
                   SET lifecycle_status = ?, updated_at = ?
                   WHERE organization_id = ? AND id = ?""",
                (norm_status, now, org, cid),
            )
        if norm_status == "Decommissioned":
            db.execute(
                """UPDATE scans
                   SET scan_status = 'CANCELLED',
                       scan_stage = 'CANCELLED',
                       error_message = 'Cancelled when bulk scan was decommissioned',
                       completed_at = ?
                   WHERE bulk_scan_id = ? AND organization_id = ? AND scan_status IN ('PENDING', 'QUEUED')""",
                (now, bulk_id, org),
            )
        finish(db)

    bulk_label = rows[0]["bulk_file_name"] or bulk_id
    record_audit(
        db,
        org_id=org,
        event_type="APP_DECOMMISSIONED" if norm_status == "Decommissioned" else "APP_REACTIVATED",
        entity_type="BulkScan",
        entity_id=bulk_id,
        application_name=", ".join(app_targets[:5]),
        actor=get_current_actor(request=request),
        new_status=norm_status,
        summary=f"Bulk scan '{bulk_label}' applications marked as {norm_status}",
        source="Manual",
    )
    return envelope(
        {
            "bulk_id": bulk_id,
            "applications": app_targets,
            "lifecycle_status": norm_status,
        },
        rid,
    )
