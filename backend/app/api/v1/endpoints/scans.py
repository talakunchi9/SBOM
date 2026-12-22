"""Security scans lifecycle and execution endpoints."""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
import tempfile
from typing import Any
import uuid
import zipfile
from fastapi import APIRouter, File, Form, Request, UploadFile

from app.api.common import catalog_error_response, envelope, error_response, org_from_request, owned_scan, rid_from_request, with_sources
from app.catalog import CatalogError
from app.repositories.store import public_scan
from app.scans.orchestrator import ApplicationDecommissionedError, CancelError, RescanError
from app.services.scan_service import safe_upload_name
from app.sources.workspace import is_supported_manifest, pack_folder, path_skipped, safe_upload_rel, validate_repo_url

_UPLOAD_CHUNK_BYTES = 4 * 1024 * 1024


def _format_limit_label(limit_bytes: int) -> str:
    gb = 1024 * 1024 * 1024
    mb = 1024 * 1024
    if limit_bytes >= gb and limit_bytes % gb == 0:
        return f"{limit_bytes // gb} GB"
    if limit_bytes >= mb:
        return f"{round(limit_bytes / mb)} MB"
    return f"{limit_bytes} bytes"


class _UploadTooLargeError(Exception):
    pass

log = logging.getLogger("bom")
router = APIRouter(tags=["scans"])


def is_app_decommissioned(db: Any, org: str, app_id_or_name: str) -> bool:
    target = str(app_id_or_name or "").strip()
    if not target or not org:
        return False
    with db.lock:
        row = db.execute(
            """SELECT lifecycle_status FROM applications
               WHERE organization_id = ? AND (id = ? OR LOWER(name) = LOWER(?))
               LIMIT 1""",
            (org, target, target),
        ).fetchone()
        if row:
            return str(row[0] or "").strip().lower() == "decommissioned"
    return False


@router.post("/api/v1/scans/preflight-check")
async def preflight_check(
    request: Request,
    application_name: str = Form(default=""),
    module_name: str = Form(default=""),
    project_name: str = Form(default=""),
    version: str = Form(default=""),
    file: UploadFile | None = File(default=None),
    files: list[UploadFile] | None = File(default=None),
    paths: list[str] | None = Form(default=None),
    repository_url: str = Form(default=""),
    branch: str = Form(default=""),
):
    org = org_from_request(request)
    rid = rid_from_request(request)
    scan_service = request.app.state.scan_service

    # Check if called with JSON
    content_type = request.headers.get("content-type") or ""
    if "application/json" in content_type:
        try:
            body = await request.json()
            application_name = body.get("application_name") or body.get("project_name") or application_name
            module_name = body.get("module_name") or body.get("application_name") or module_name
            version = body.get("version") or version
            repository_url = body.get("repository_url") or repository_url
            branch = body.get("branch") or branch
        except Exception:
            pass

    app_name = (application_name or project_name or "").strip()
    mod_name = (module_name or "").strip()
    ver = (version or "").strip()

    file_hash = ""
    try:
        if files:
            pairs = []
            for index, upload in enumerate(files):
                content = await upload.read()
                pairs.append((upload.filename or str(index), content))
            if pairs and not all(len(c) == 0 for _, c in pairs):
                packed, _ = pack_folder(pairs)
                file_hash = hashlib.sha256(packed).hexdigest()
        elif file:
            hasher = hashlib.sha256()
            has_bytes = False
            while True:
                chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                has_bytes = True
                hasher.update(chunk)
            if has_bytes:
                file_hash = hasher.hexdigest()
    except Exception:
        pass

    res = scan_service.check_preflight_duplicate(
        org=org,
        app_name=app_name,
        mod_name=mod_name,
        ver=ver,
        file_hash=file_hash,
        repository_url=repository_url,
        branch=branch,
    )
    return envelope(res, rid)


@router.post("/api/v1/scans/local")
async def local_scan(
    request: Request,
    file: UploadFile | None = File(default=None),
    files: list[UploadFile] | None = File(default=None),
    paths: list[str] | None = Form(default=None),
    module_name: str = Form(default=""),
    project_name: str = Form(default=""),
    application_name: str = Form(default=""),
    module_id: str = Form(default=""),
    project_id: str = Form(default=""),
    application_id: str = Form(default=""),
    version: str = Form(default=""),
    description: str = Form(default=""),
    business_owner: str = Form(default=""),
    technical_owner: str = Form(default=""),
    development_type: str = Form(default="In-house"),
    vendor_name: str = Form(default=""),
    module_type: str = Form(default="Microservice"),
    generation_context: str = Form(default="Source"),
):
    rid = rid_from_request(request)
    cfg = request.app.state.cfg
    store = request.app.state.store
    orch = request.app.state.orch
    scan_service = request.app.state.scan_service

    length = request.headers.get("content-length")
    if length and int(length) > cfg.max_upload_bytes:
        return error_response(
            "UPLOAD_TOO_LARGE",
            f"Upload exceeds the maximum allowed size ({_format_limit_label(cfg.max_upload_bytes)}).",
            rid,
            413,
        )

    temp_upload_path: Path | None = None
    upload_hash = ""
    try:
        try:
            if files:
                path_list = paths or []
                if path_list and len(path_list) != len(files):
                    return error_response("INVALID_INPUT", "folder path is not allowed", rid, 400)
                fd, tmp_name = tempfile.mkstemp(prefix="sbom_folder_", suffix=".zip")
                import os as _os
                _os.close(fd)
                temp_upload_path = Path(tmp_name)

                seen: set[str] = set()
                packed: list[str] = []
                total_folder_bytes = 0
                any_non_empty = False
                with zipfile.ZipFile(temp_upload_path, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
                    for index, upload in enumerate(files):
                        name = path_list[index] if path_list else (upload.filename or "")
                        rel = safe_upload_rel(name)
                        if path_skipped(rel) or rel in seen:
                            continue
                        file_bytes = 0
                        with zf.open(rel, "w", force_zip64=True) as entry_out:
                            while True:
                                chunk = await upload.read(_UPLOAD_CHUNK_BYTES)
                                if not chunk:
                                    break
                                file_bytes += len(chunk)
                                total_folder_bytes += len(chunk)
                                if total_folder_bytes > cfg.max_upload_bytes:
                                    raise _UploadTooLargeError()
                                if file_bytes > 64 * 1024 * 1024:
                                    break
                                entry_out.write(chunk)
                        if file_bytes > 0:
                            any_non_empty = True
                        seen.add(rel)
                        packed.append(rel)
                if not any_non_empty:
                    return error_response(
                        "EMPTY_FILE",
                        "The selected folder contains only empty files (0 bytes). Empty folders cannot be scanned.",
                        rid,
                        400,
                    )
                if not packed:
                    return error_response(
                        "UNSUPPORTED_FILE",
                        "folder must contain a supported manifest (npm, PyPI, Maven, Go, Cargo, NuGet, Composer, RubyGems, Pub, Hex, Swift, Conan, opam, CRAN, or Hackage)",
                        rid,
                        400,
                    )
                root = packed[0].split("/")[0]
                if "/" not in packed[0] or any(p.split("/")[0] != root for p in packed[1:]):
                    upload_name = "folder.zip"
                else:
                    upload_name = Path(root).name + ".zip"
                hasher = hashlib.sha256()
                with temp_upload_path.open("rb") as h_src:
                    while True:
                        block = h_src.read(_UPLOAD_CHUNK_BYTES)
                        if not block:
                            break
                        hasher.update(block)
                upload_hash = hasher.hexdigest()
            elif file is not None and file.filename:
                filename = file.filename
                lower = filename.lower()
                archive = lower.endswith(".zip") or lower.endswith(".tgz") or lower.endswith(".tar.gz")
                if not archive and not is_supported_manifest(filename):
                    return error_response(
                        "UNSUPPORTED_FILE",
                        "file must be a .zip/.tar.gz archive, a supported manifest, or a project folder",
                        rid,
                        400,
                    )
                fd, tmp_name = tempfile.mkstemp(prefix="sbom_upload_", suffix=Path(filename).suffix or ".bin")
                import os as _os
                _os.close(fd)
                temp_upload_path = Path(tmp_name)
                hasher = hashlib.sha256()
                total_bytes = 0
                with temp_upload_path.open("wb") as out:
                    while True:
                        chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > cfg.max_upload_bytes:
                            raise _UploadTooLargeError()
                        hasher.update(chunk)
                        out.write(chunk)
                if total_bytes == 0:
                    return error_response(
                        "EMPTY_FILE",
                        f"The file '{filename}' is empty (0 bytes). Empty files cannot be scanned.",
                        rid,
                        400,
                    )
                upload_hash = hasher.hexdigest()
                if not archive:
                    blob_head = temp_upload_path.read_bytes()
                    if lower.endswith(".json"):
                        try:
                            import json as _json
                            _json.loads(blob_head)
                        except Exception:
                            return error_response(
                                "INVALID_SBOM",
                                f"The file '{filename}' is not valid JSON.",
                                rid,
                                400,
                            )
                    elif lower.endswith(".xml"):
                        try:
                            import xml.etree.ElementTree as _ET
                            _ET.fromstring(blob_head)
                        except Exception:
                            return error_response(
                                "INVALID_SBOM",
                                f"The file '{filename}' is not valid XML.",
                                rid,
                                400,
                            )
                    elif lower.endswith(".spdx"):
                        text_head = blob_head.decode("utf-8", errors="replace")
                        if "SPDXVersion:" not in text_head and "PackageName:" not in text_head:
                            return error_response(
                                "INVALID_SBOM",
                                f"The file '{filename}' is not a valid SPDX Tag-Value document.",
                                rid,
                                400,
                            )
                upload_name = filename
            else:
                return error_response("INVALID_INPUT", "file field is required", rid, 400)
        except _UploadTooLargeError:
            return error_response(
                "UPLOAD_TOO_LARGE",
                f"Upload exceeds the maximum allowed size ({_format_limit_label(cfg.max_upload_bytes)}).",
                rid,
                413,
            )
        except ValueError:
            return error_response("INVALID_INPUT", "folder path is not allowed", rid, 400)
        except Exception:
            log.exception("local upload failed")
            return error_response("INVALID_INPUT", "multipart parse failed", rid, 400)

        if not application_name and not application_id:
            return error_response("INVALID_INPUT", "application_name is required", rid, 400)

        org = org_from_request(request)
        try:
            bound = scan_service.bind_scan_target(
                org=org,
                application_id=application_id if (module_id or module_name) else project_id,
                module_id=module_id or (application_id if not (module_id or module_name) and (project_id or project_name) else ""),
                application_name=application_name if (module_name or module_id) else project_name,
                module_name=module_name or (application_name if not (module_name or module_id) and (project_id or project_name) else ""),
                business_owner=business_owner,
                technical_owner=technical_owner,
                development_type=development_type,
                vendor_name=vendor_name,
                module_type=module_type,
            )
        except CatalogError as exc:
            return catalog_error_response(exc, rid)
        if bound is not None:
            resolved_app_name, resolved_mod_name = bound.application_name, bound.module_name
            resolved_app_id, resolved_mod_id = bound.application_id, bound.module_id
        else:
            resolved_app_name = (application_name if (module_name or module_id) else project_name) or ""
            resolved_mod_name = module_name or (application_name if not (module_name or module_id) and (project_id or project_name) else "")
            resolved_app_id = (application_id if (module_id or module_name) else project_id) or resolved_app_name
            resolved_mod_id = module_id or (application_id if not (module_id or module_name) and (project_id or project_name) else "") or resolved_mod_name

        target_app = resolved_app_id or resolved_app_name
        if is_app_decommissioned(request.app.state.db, org, target_app):
            return error_response("APPLICATION_DECOMMISSIONED", "Application is decommissioned. Mark it Active first.", rid, 409)

        key = f"uploads/{org}/{uuid.uuid4()}-{safe_upload_name(upload_name)}"
        with temp_upload_path.open("rb") as src_stream:
            store.put("uploads", key, src_stream)

        strategy = "VERSION_MANUAL"
        app_version = (version or "").strip()
        if not app_version:
            strategy = "VERSION_MANUAL"
            app_version = "v1.0.0"
        try:
            scan = orch.create_scan(
                {
                    "organization_id": org,
                    "application_id": resolved_app_name or resolved_app_id,
                    "application_name": resolved_app_name,
                    "module_id": resolved_mod_name or resolved_mod_id,
                    "module_name": resolved_mod_name,
                    "application_version": app_version,
                    "description": description,
                    "version_strategy": strategy,
                    "bom_type": "SBOM",
                    "source_type": "LOCAL",
                    "trigger": "Manual",
                    "generation_context": generation_context or "Source",
                    "source_payload": {
                        "object_key": key,
                        "file_name": upload_name,
                        "upload_hash": upload_hash,
                    },
                }
            )
        except ApplicationDecommissionedError as exc:
            return error_response("APPLICATION_DECOMMISSIONED", str(exc), rid, 409)
        except Exception as exc:
            return error_response("CREATE_SCAN_FAILED", str(exc), rid, 400)
        return envelope({"scan_id": scan["id"], "status": scan["status"], "stage": scan["stage"]}, rid, 202)
    finally:
        if temp_upload_path is not None:
            try:
                temp_upload_path.unlink(missing_ok=True)
            except Exception:
                pass


@router.post("/api/v1/scans/github")
async def github_scan(request: Request):
    rid = rid_from_request(request)
    orch = request.app.state.orch
    scan_service = request.app.state.scan_service

    try:
        body = await request.json()
    except Exception:
        return error_response("INVALID_INPUT", "malformed JSON body", rid, 400)
    try:
        validate_repo_url(body.get("repository_url") or "")
    except ValueError as exc:
        return error_response("INVALID_REPOSITORY", str(exc), rid, 400)
    if not body.get("module_name") and not body.get("module_id") and not body.get("application_name") and not body.get("application_id"):
        return error_response("INVALID_INPUT", "module_name or application_name is required", rid, 400)
    org = org_from_request(request)
    has_module_fields = bool(body.get("module_name") or body.get("module_id"))
    raw_app_id = (body.get("application_id") or "") if has_module_fields else (body.get("project_id") or "")
    raw_mod_id = (body.get("module_id") or "") if has_module_fields else (body.get("application_id") or "")
    raw_app_name = (body.get("application_name") or "") if has_module_fields else (body.get("project_name") or "")
    raw_mod_name = (body.get("module_name") or "") if has_module_fields else (body.get("application_name") or "")
    try:
        bound = scan_service.bind_scan_target(
            org=org,
            application_id=raw_app_id,
            module_id=raw_mod_id,
            application_name=raw_app_name,
            module_name=raw_mod_name,
        )
    except CatalogError as exc:
        return catalog_error_response(exc, rid)
    resolved_app_name = bound.application_name if bound else raw_app_name
    resolved_mod_name = bound.module_name if bound else raw_mod_name
    target_app = raw_app_id or resolved_app_name
    if is_app_decommissioned(request.app.state.db, org, target_app):
        return error_response("APPLICATION_DECOMMISSIONED", "Application is decommissioned. Mark it Active first.", rid, 409)
    version = (body.get("version") or "").strip()
    strategy = "VERSION_MANUAL"
    if not version:
        version = "v1.0.0"
    auth = body.get("authentication") or {}
    try:
        scan = orch.create_scan(
            {
                "organization_id": org,
                "application_id": resolved_app_name,
                "application_name": resolved_app_name,
                "module_id": resolved_mod_name,
                "module_name": resolved_mod_name,
                "application_version": version,
                "description": body.get("description") or "",
                "version_strategy": strategy,
                "bom_type": "SBOM",
                "source_type": "GITHUB",
                "source_payload": {
                    "repository_url": body.get("repository_url"),
                    "branch": body.get("branch") or "",
                    "commit_sha": body.get("commit_sha") or "",
                    "credential_id": auth.get("credential_id") or "",
                    "organization_id": org,
                },
            }
        )
    except ApplicationDecommissionedError as exc:
        return error_response("APPLICATION_DECOMMISSIONED", str(exc), rid, 409)
    except Exception as exc:
        return error_response("CREATE_SCAN_FAILED", str(exc), rid, 400)
    return envelope({"scan_id": scan["id"], "status": scan["status"], "stage": scan.get("stage") or "QUEUED"}, rid, 202)


@router.get("/api/v1/scans")
def list_scans(request: Request):
    scans = request.app.state.scans
    queue = request.app.state.queue
    rid = rid_from_request(request)
    inc_decom = request.query_params.get("include_decommissioned", "").lower() in ("true", "1")
    rows = with_sources(queue, scans.list_scans(org_from_request(request), 100, include_decommissioned=inc_decom))
    return envelope([public_scan(row) for row in rows], rid)


@router.get("/api/v1/scans/{scan_id}")
def get_scan(scan_id: str, request: Request):
    scans = request.app.state.scans
    queue = request.app.state.queue
    rid = rid_from_request(request)
    scan = owned_scan(scans, scan_id, org_from_request(request))
    if scan is None:
        return error_response("SCAN_NOT_FOUND", "the requested scan does not exist", rid, 404)
    return envelope(public_scan(with_sources(queue, [scan])[0]), rid)


@router.get("/api/v1/scans/{scan_id}/status")
def scan_status(scan_id: str, request: Request):
    scans = request.app.state.scans
    queue = request.app.state.queue
    rid = rid_from_request(request)
    scan = owned_scan(scans, scan_id, org_from_request(request))
    if scan is None:
        return error_response("SCAN_NOT_FOUND", "not found", rid, 404)
    labels = queue.source_labels([scan["id"]]).get(scan["id"]) or {}
    data = {"scan_id": scan["id"], "status": scan["status"], "stage": scan["stage"]}
    if scan.get("error_code"):
        data["error_code"] = scan["error_code"]
    if scan.get("error_message"):
        data["error_message"] = scan["error_message"]
    if scan.get("started_at"):
        data["started_at"] = scan["started_at"]
    if scan.get("completed_at"):
        data["completed_at"] = scan["completed_at"]
    if scan.get("source_type"):
        data["source_type"] = scan["source_type"]
    for key in ("file_name", "repository_url", "branch"):
        if labels.get(key):
            data[key] = labels[key]
    return envelope(data, rid)


@router.post("/api/v1/scans/{scan_id}/rescan")
def rescan(scan_id: str, request: Request):
    scans = request.app.state.scans
    orch = request.app.state.orch
    rid = rid_from_request(request)
    scan = owned_scan(scans, scan_id, org_from_request(request))
    if scan is None:
        return error_response("SCAN_NOT_FOUND", "the requested scan does not exist", rid, 404)
    try:
        updated = orch.rescan(scan)
    except RescanError as exc:
        status = 409 if exc.code in ("SCAN_NOT_RESCANNABLE", "APPLICATION_DECOMMISSIONED") else 400
        return error_response(exc.code, str(exc), rid, status)
    return envelope(
        {"scan_id": updated["id"], "status": updated["status"], "stage": updated["stage"]},
        rid,
        202,
    )


@router.post("/api/v1/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str, request: Request):
    scans = request.app.state.scans
    orch = request.app.state.orch
    rid = rid_from_request(request)
    scan = owned_scan(scans, scan_id, org_from_request(request))
    if scan is None:
        return error_response("SCAN_NOT_FOUND", "the requested scan does not exist", rid, 404)
    try:
        updated = orch.cancel(scan)
    except CancelError as exc:
        return error_response(exc.code, str(exc), rid, 409)
    return envelope(
        {"scan_id": updated["id"], "status": updated["status"], "stage": updated["stage"]},
        rid,
        202,
    )


@router.get("/api/v1/scans/{scan_id}/events")
def scan_events(scan_id: str, request: Request):
    scans = request.app.state.scans
    return envelope(scans.list_events(scan_id), rid_from_request(request))
