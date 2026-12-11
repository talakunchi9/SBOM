"""Catalog endpoints for applications and their modules."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.api.common import catalog_error_response, envelope, error_response, org_from_request, rid_from_request
from app.audit.service import get_current_actor, record_audit
from app.catalog import CatalogError

router = APIRouter(tags=["catalog"])


@router.get("/api/v1/catalog/applications")
@router.get("/api/v1/catalog/projects")
def catalog_applications(request: Request, q: str = "", limit: int = 50, cursor: str = ""):
    """Searchable application names for dependent dropdowns. IDs are catalog UUIDs."""
    catalog = request.app.state.catalog
    rid = rid_from_request(request)
    try:
        page = catalog.list_applications(org_from_request(request), q=q, limit=limit, cursor=cursor or None)
    except CatalogError as exc:
        return catalog_error_response(exc, rid)
    return envelope(page, rid)


@router.post("/api/v1/catalog/applications")
@router.post("/api/v1/catalog/projects")
async def create_catalog_application(request: Request):
    rid = rid_from_request(request)
    try:
        body = await request.json()
    except Exception:
        return error_response("INVALID_INPUT", "malformed JSON body", rid, 400)
    if not isinstance(body, dict):
        return error_response("INVALID_INPUT", "application name is required", rid, 400)
    names = body.get("modules") or body.get("module_names") or body.get("applications") or body.get("application_names") or []
    if isinstance(names, str):
        names = [names]
    mod_names = []
    for item in names:
        if isinstance(item, dict):
            mod_names.append(str(item.get("name") or ""))
        else:
            mod_names.append(str(item or ""))
    catalog = request.app.state.catalog
    try:
        org = org_from_request(request)
        created = catalog.create_application(org, str(body.get("name") or ""), mod_names)
        record_audit(
            request.app.state.db,
            org_id=org,
            event_type="APP_CREATED",
            entity_type="Application",
            entity_id=str(created.get("id") or ""),
            application_id=str(created.get("id") or ""),
            application_name=str(created.get("name") or ""),
            actor=get_current_actor(request=request),
            summary=f"Application '{created.get('name') or ''}' created",
            source="Manual",
        )
    except CatalogError as exc:
        return catalog_error_response(exc, rid)
    return envelope(created, rid, 201)


@router.get("/api/v1/catalog/applications/{application_id}/modules")
@router.get("/api/v1/catalog/projects/{application_id}/applications-services")
def catalog_modules(application_id: str, request: Request, q: str = "", limit: int = 50, cursor: str = ""):
    """Modules that belong to the selected application."""
    catalog = request.app.state.catalog
    rid = rid_from_request(request)
    try:
        page = catalog.list_modules(org_from_request(request), application_id, q=q, limit=limit, cursor=cursor or None)
    except CatalogError as exc:
        return catalog_error_response(exc, rid)
    return envelope(page, rid)


@router.post("/api/v1/catalog/applications/{application_id}/modules")
@router.post("/api/v1/catalog/projects/{application_id}/applications-services")
async def create_catalog_module(application_id: str, request: Request):
    rid = rid_from_request(request)
    try:
        body = await request.json()
    except Exception:
        return error_response("INVALID_INPUT", "malformed JSON body", rid, 400)
    if not isinstance(body, dict):
        return error_response("INVALID_INPUT", "module name is required", rid, 400)
    catalog = request.app.state.catalog
    try:
        org = org_from_request(request)
        created = catalog.ensure_module(org, application_id, str(body.get("name") or ""))
        record_audit(
            request.app.state.db,
            org_id=org,
            event_type="MODULE_CREATED",
            entity_type="Module",
            entity_id=str(created.get("id") or ""),
            application_id=application_id,
            module_id=str(created.get("id") or ""),
            module_name=str(created.get("name") or ""),
            actor=get_current_actor(request=request),
            summary=f"Module '{created.get('name') or ''}' created",
            source="Manual",
        )
    except CatalogError as exc:
        return catalog_error_response(exc, rid)
    return envelope(created, rid, 201)
