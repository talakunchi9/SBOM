"""Centralized Audit Logs API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app.api.common import envelope, org_from_request, rid_from_request
from app.audit.service import export_audit_logs_csv, list_audit_logs

router = APIRouter(tags=["audit"])


@router.get("/api/v1/audit-log")
def get_audit_logs(
    request: Request,
    event_type: str = "",
    application: str = "",
    module: str = "",
    actor: str = "",
    date_from: str = "",
    date_to: str = "",
    q: str = "",
    page: int = 1,
    limit: int = 50,
    format: str = "json",
):
    db = request.app.state.db
    org = org_from_request(request)
    rid = rid_from_request(request)

    if (format or "").strip().lower() == "csv":
        data = list_audit_logs(
            db,
            org,
            event_type=event_type,
            application=application,
            module=module,
            actor=actor,
            date_from=date_from,
            date_to=date_to,
            q=q,
            page=1,
            limit=200,
        )
        csv_bytes = export_audit_logs_csv(data["items"])
        return Response(
            csv_bytes,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="sbom_audit_logs.csv"'},
        )

    data = list_audit_logs(
        db,
        org,
        event_type=event_type,
        application=application,
        module=module,
        actor=actor,
        date_from=date_from,
        date_to=date_to,
        q=q,
        page=page,
        limit=limit,
    )
    return envelope(data, rid)
