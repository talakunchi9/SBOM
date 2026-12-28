"""Vulnerability triage and scan vulnerability management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.api.common import envelope, error_response, org_from_request, owned_scan, rid_from_request, snap_for_scan
from app.audit.service import get_current_actor, list_cve_history

router = APIRouter(tags=["vulnerabilities"])


@router.get("/api/v1/vulnerabilities")
def list_vulnerabilities(
    request: Request,
    scope: str = "latest",
    scan_id: str = "",
    severity: str = "",
    status: str = "",
    vex_status: str = "",
    application: str = "",
    module: str = "",
    q: str = "",
    sort_by: str = "severity",
    sort_dir: str = "desc",
    limit: int | None = None,
    offset: int = 0,
):
    org = org_from_request(request)
    rid = rid_from_request(request)
    scans = request.app.state.scans
    boms = request.app.state.boms
    vuln_service = request.app.state.vuln_service
    norm_scope = (scope or "latest").strip().lower()
    if norm_scope not in {"latest", "all"}:
        return error_response("INVALID_INPUT", "scope must be 'latest' or 'all'", rid, 400)
    if limit is not None and (limit < 1 or limit > 1000):
        return error_response("INVALID_INPUT", "limit must be between 1 and 1000", rid, 400)
    if offset < 0:
        return error_response("INVALID_INPUT", "offset must be >= 0", rid, 400)
    inc_decom = request.query_params.get("include_decommissioned", "").lower() in ("true", "1")
    inc_fixed = request.query_params.get("include_fixed", "").lower() in ("true", "1")
    data = vuln_service.list_scoped_vulnerabilities(
        scans,
        boms,
        org,
        scope=norm_scope,
        scan_id=(scan_id or "").strip(),
        include_decommissioned=inc_decom,
        include_fixed=inc_fixed,
        severity=(severity or "").strip(),
        status=(status or "").strip(),
        vex_status=(vex_status or "").strip(),
        application=(application or "").strip(),
        module=(module or "").strip(),
        q=(q or "").strip(),
        sort_by=(sort_by or "severity").strip(),
        sort_dir=(sort_dir or "desc").strip(),
        limit=limit,
        offset=offset,
    )
    return envelope(data, rid)


@router.get("/api/v1/scans/{scan_id}/vulnerabilities")
def scan_vulns(scan_id: str, request: Request):
    org = org_from_request(request)
    rid = rid_from_request(request)
    scans = request.app.state.scans
    boms = request.app.state.boms
    vuln_service = request.app.state.vuln_service
    inc_decom = request.query_params.get("include_decommissioned", "").lower() in ("true", "1")
    scan = owned_scan(scans, scan_id, org)
    if scan is None:
        return error_response("SCAN_NOT_FOUND", "not found", rid, 404)
    if not inc_decom and (scan.get("lifecycle_status") or "").lower() == "decommissioned":
        return error_response("APPLICATION_DECOMMISSIONED", "Application is decommissioned. Mark it Active first.", rid, 404)
    snap, err = snap_for_scan(scans, boms, scan_id, org, rid)
    if err:
        return err
    enriched = vuln_service.enrich_scan_vulnerabilities(org, snap)
    return envelope(enriched, rid)


@router.get("/api/v1/vulnerabilities/triage")
def list_vuln_triage(request: Request):
    triage_repo = request.app.state.triage_repo
    inc_decom = request.query_params.get("include_decommissioned", "").lower() in ("true", "1")
    data = triage_repo.list_triage(org_from_request(request), include_decommissioned=inc_decom)
    return envelope(data, rid_from_request(request))


@router.patch("/api/v1/vulnerabilities/{cve_id}/status")
async def update_vuln_status(cve_id: str, request: Request):
    org = org_from_request(request)
    rid = rid_from_request(request)
    vuln_service = request.app.state.vuln_service
    try:
        body = await request.json()
    except Exception:
        body = {}
    status = str(body.get("status") or "").strip()
    if not status:
        return error_response("INVALID_INPUT", "status is required", rid, 400)
    vex_status = str(body.get("vex_status") or body.get("vexStatus") or "").strip()
    has_module = bool(body.get("module") or body.get("module_name"))
    if has_module:
        app_name = str(body.get("application") or body.get("application_name") or "").strip()
        mod_name = str(body.get("module") or body.get("module_name") or "").strip()
    else:
        app_name = str(body.get("project") or body.get("project_name") or "").strip()
        mod_name = str(body.get("application") or body.get("application_name") or "").strip()
    ticket_id = str(body.get("ticket_id") or body.get("ticketId") or "").strip()
    owner = str(body.get("owner") or "").strip()
    justification = str(body.get("justification") or "").strip()

    result, err = vuln_service.update_vulnerability_status(
        org=org,
        cve_id=cve_id,
        status=status,
        vex_status=vex_status,
        application_name=app_name,
        module_name=mod_name,
        ticket_id=ticket_id,
        owner=owner,
        justification=justification,
        actor=get_current_actor(request=request),
    )
    if err:
        err_code, err_msg, status_code = err
        return error_response(err_code, err_msg, rid, status_code)
    return envelope(result, rid)


@router.get("/api/v1/vulnerabilities/{cve_id}/history")
def get_vulnerability_history(
    cve_id: str,
    request: Request,
    project: str = "",
    application: str = "",
    module: str = "",
):
    org = org_from_request(request)
    rid = rid_from_request(request)
    db = request.app.state.db
    if module:
        app_name = application
        mod_name = module
    else:
        app_name = project
        mod_name = application
    items = list_cve_history(db, org, cve_id, project=app_name, application=mod_name)
    return envelope({"cve": cve_id.strip().upper(), "items": items, "total": len(items)}, rid)
