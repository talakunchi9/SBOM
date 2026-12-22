"""Bulk scan queuing, row persistence, and status aggregation."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from app.catalog.store import CatalogRepo, ensure_organization
from app.core.db import Database
from app.core.metrics import METRICS
from app.repositories.store import iso, utcnow
from app.scans.orchestrator import Orchestrator


def bulk_group_name(filename: str) -> str:
    """Return display group name from uploaded bulk filename (without extension)."""
    raw = (filename or "").strip()
    if not raw:
        return "Bulk Scan"
    stem = Path(raw).stem.strip()
    return stem or raw


def row_problems(errors: list) -> dict[int, list]:
    grouped: dict[int, list] = {}
    for err in errors:
        grouped.setdefault(err["row"], []).append(err)
    return grouped


class BulkScanService:
    def __init__(self, db: Database, orch: Orchestrator | None = None) -> None:
        self.db = db
        self.orch = orch

    def insert_bulk_row(
        self,
        org: str,
        bulk_id: str,
        filename: str,
        total: int,
        row: dict,
        status: str,
        error_code: str,
        error_message: str,
        created: str,
    ) -> str:
        item_id = str(uuid.uuid4())
        parent_app = row.get("application_name") or row.get("project_name") or ""
        module_name = row.get("module_name") or row.get("application_name") or ""
        self.db.execute(
            """INSERT INTO scans (
               id, organization_id, application_id, application_name, module_id, module_name, application_version,
               version_strategy, bom_type, source_type, scan_status, scan_stage, error_code, error_message,
               idempotency_key, created_at, started_at, completed_at, bulk_scan_id, bulk_row_number, bulk_file_name, bulk_total_rows,
               repository_url, branch)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                item_id, org, parent_app, parent_app, module_name, module_name,
                (row.get("version") or "").strip() or "v1.0.0", "VERSION_MANUAL", "SBOM", "GITHUB", status, status,
                error_code or "", error_message or "", "bulk-item:" + item_id, created,
                created, created, bulk_id,
                row["row_number"], filename, total, row.get("repository_url") or "", row.get("branch") or "",
            ),
        )
        return item_id

    def submit_bulk(
        self,
        org: str,
        project: str,
        filename: str,
        rows: list,
        errors: list,
    ) -> dict[str, Any]:
        if self.orch is None:
            raise RuntimeError("Orchestrator required for submit_bulk")
        bulk_id = str(uuid.uuid4())
        group_name = bulk_group_name(filename)
        created = iso(utcnow())
        problems = row_problems(errors)
        catalog = CatalogRepo(self.db)
        ensure_organization(self.db, org)
        METRICS.add("bulk_scans_total")
        items = []
        queued = 0
        registered = 0
        invalid_count = 0
        seen_scans: set[str] = set()
        for row in rows:
            scan_id = ""
            error_code = ""
            error_message = ""
            parent_app = row.get("application_name") or row.get("project_name") or project
            module_name = row.get("module_name") or row.get("application_name") or ""
            repo_url = (row.get("repository_url") or "").strip()
            row_probs = problems.get(row["row_number"]) or []
            if row_probs:
                status = "SKIPPED"
                error_code = row_probs[0]["code"]
                error_message = "; ".join(problem["message"] for problem in row_probs)
                invalid_count += 1
                scan_id = self.insert_bulk_row(
                    org, bulk_id, filename, len(rows), row, status, error_code, error_message, created,
                )
            else:
                try:
                    with self.db.lock:
                        p_row = self.db.execute(
                            """SELECT lifecycle_status FROM applications
                               WHERE organization_id = ? AND (id = ? OR LOWER(name) = LOWER(?))
                               LIMIT 1""",
                            (org, parent_app, parent_app),
                        ).fetchone()
                    if p_row and str(p_row[0] or "").lower() == "decommissioned":
                        status = "FAILED"
                        error_code = "APPLICATION_DECOMMISSIONED"
                        error_message = "Application is decommissioned. Mark it Active first."
                        invalid_count += 1
                        errors.append({"row": row["row_number"], "field": "application_name", "code": error_code, "message": error_message})
                        scan_id = self.insert_bulk_row(
                            org, bulk_id, filename, len(rows), row, status, error_code, error_message, created,
                        )
                    else:
                        if parent_app and module_name:
                            catalog.ensure_named(org, parent_app, module_name)
                        if not repo_url:
                            status = "REGISTERED"
                            registered += 1
                            scan_id = self.insert_bulk_row(
                                org, bulk_id, filename, len(rows), row, status, "", "", created,
                            )
                        else:
                            scan = self.orch.create_scan(
                                {
                                    "organization_id": org,
                                    "application_id": parent_app,
                                    "application_name": parent_app,
                                    "module_id": module_name,
                                    "module_name": module_name,
                                    "application_version": (row.get("version") or "").strip() or "v1.0.0",
                                    "version_strategy": "VERSION_MANUAL",
                                    "bom_type": "SBOM",
                                    "source_type": "GITHUB",
                                    "source_payload": {
                                        "repository_url": repo_url,
                                        "branch": row.get("branch") or "",
                                        "credential_id": row.get("authentication_reference") or "",
                                        "organization_id": org,
                                    },
                                    "bulk_scan_id": bulk_id,
                                    "bulk_row": row["row_number"],
                                    "repository_url": repo_url,
                                    "branch": row.get("branch") or "",
                                }
                            )
                            outcome = scan.get("outcome")
                            if outcome == "existing" or scan["id"] in seen_scans:
                                status = "SKIPPED"
                                error_code = "DUPLICATE_PROJECT"
                                branch = row.get("branch") or "the default branch"
                                error_message = (
                                    f"Duplicate module scan. Scan {scan['id']} already covers {repo_url} ({branch}) "
                                    f"for {parent_app} / {module_name}. That scan was kept and this row was not queued."
                                )
                                invalid_count += 1
                                errors.append(
                                    {
                                        "row": row["row_number"],
                                        "field": "repository_url",
                                        "code": "DUPLICATE_PROJECT",
                                        "message": error_message,
                                    }
                                )
                                scan_id = self.insert_bulk_row(
                                    org, bulk_id, filename, len(rows), row, status, error_code, error_message, created,
                                )
                            else:
                                status = "QUEUED"
                                scan_id = scan["id"]
                                seen_scans.add(scan["id"])
                                queued += 1
                except Exception as exc:
                    status = "FAILED"
                    error_code = getattr(exc, "code", "SCAN_CREATE_FAILED")
                    error_message = str(exc)
                    invalid_count += 1
                    errors.append({"row": row["row_number"], "field": "repository_url", "code": error_code, "message": error_message})
                    scan_id = self.insert_bulk_row(
                        org, bulk_id, filename, len(rows), row, status, error_code, error_message, created,
                    )
            payload = {
                "id": scan_id,
                "bulk_scan_id": bulk_id,
                "row_number": row["row_number"],
                "application_name": parent_app,
                "module_name": module_name,
                "project_name": parent_app,
                "version": row["version"],
                "repository_url": repo_url,
                "status": status,
                "created_at": created,
            }
            if status == "QUEUED":
                payload["scan_id"] = scan_id
            if error_code:
                payload["error_code"] = error_code
            if error_message:
                payload["error_message"] = error_message
            if status in ("SKIPPED", "FAILED", "REGISTERED"):
                payload["started_at"] = created
                payload["completed_at"] = created
            items.append(payload)

        if queued:
            status = "PROCESSING"
        elif registered and not invalid_count:
            status = "COMPLETED"
        elif registered and invalid_count:
            status = "COMPLETED_WITH_ERRORS"
        else:
            status = "FAILED"
        self.db.execute(
            """UPDATE scans
               SET bulk_file_name=?, bulk_status=?, bulk_total_rows=?, bulk_invalid_rows=?, bulk_errors=?
               WHERE bulk_scan_id=?""",
            (filename, status, len(rows), invalid_count, json.dumps(errors), bulk_id),
        )
        return {
            "id": bulk_id,
            "organization_id": org,
            "application_id": group_name,
            "project_id": group_name,
            "bulk_name": group_name,
            "status": status,
            "filename": filename,
            "total_rows": len(rows),
            "queued_rows": queued,
            "registered_rows": registered,
            "invalid_rows": invalid_count,
            "created_at": created,
            "started_at": created,
            "completed_at": created if status in ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED") else None,
            "validation_errors": errors or None,
            "items": items,
        }

    def get_bulk(self, bulk_id: str, org: str) -> dict | None:
        item_rows = self.db.execute(
            """SELECT s.id, s.bulk_scan_id, s.bulk_row_number,
                      COALESCE(NULLIF(s.application_name, ''), s.application_id) AS application_name,
                      COALESCE(NULLIF(s.module_name, ''), s.module_id) AS module_name,
                      s.application_version,
                      s.repository_url, s.scan_status, s.error_code, s.error_message, s.started_at, s.completed_at,
                      s.bulk_file_name, s.bulk_total_rows, s.bulk_invalid_rows, s.bulk_errors, s.created_at, s.organization_id,
                      COALESCE(a.lifecycle_status, 'Active') as lifecycle_status
               FROM scans s
               LEFT JOIN applications a ON (s.catalog_application_id = a.id OR s.application_id = a.id OR LOWER(s.application_name) = LOWER(a.name) OR LOWER(s.application_id) = LOWER(a.name))
                 AND a.organization_id = s.organization_id
               WHERE s.bulk_scan_id = ? AND s.organization_id = ?
               ORDER BY s.bulk_row_number, s.created_at""",
            (bulk_id, org),
        ).fetchall()
        if not item_rows:
            return None
        head = item_rows[0]
        errors = json.loads(head["bulk_errors"]) if head["bulk_errors"] else []
        items = []
        for item in item_rows:
            payload = {
                "id": item["id"],
                "bulk_scan_id": item["bulk_scan_id"],
                "row_number": item["bulk_row_number"],
                "application_name": item["application_name"],
                "module_name": item["module_name"],
                "project_name": item["application_name"],
                "version": item["application_version"],
                "repository_url": item["repository_url"],
                "status": item["scan_status"],
                "created_at": iso(item["created_at"]),
            }
            if item["scan_status"] not in ("SKIPPED", "FAILED", "IGNORED", "REGISTERED"):
                payload["scan_id"] = item["id"]
            if item["error_code"]:
                payload["error_code"] = item["error_code"]
            if item["error_message"]:
                payload["error_message"] = item["error_message"]
            if item["started_at"]:
                payload["started_at"] = iso(item["started_at"])
            if item["completed_at"]:
                payload["completed_at"] = iso(item["completed_at"])
            items.append(payload)
        failed = sum(1 for item in items if item["status"] in ("FAILED", "SKIPPED", "DEAD_LETTER"))
        completed = sum(1 for item in items if item["status"] == "COMPLETED")
        registered = sum(1 for item in items if item["status"] == "REGISTERED")
        running = sum(1 for item in items if item["status"] in ("RUNNING", "QUEUED", "PENDING"))
        done = completed + registered
        if running:
            status = "PROCESSING"
        elif failed and done:
            status = "COMPLETED_WITH_ERRORS"
        elif failed and not done:
            status = "FAILED"
        elif head["bulk_invalid_rows"] and not done:
            status = "FAILED"
        elif not done:
            status = "PROCESSING"
        else:
            status = "COMPLETED"

        started_times = [item["started_at"] for item in items if item.get("started_at")]
        agg_started = min(started_times) if started_times else (iso(head["created_at"]) or iso(utcnow()))

        agg_completed = None
        if status in ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "CANCELLED"):
            completed_times = [item["completed_at"] for item in items if item.get("completed_at")]
            agg_completed = max(completed_times) if completed_times else (iso(head["completed_at"]) or iso(utcnow()))

        group_name = bulk_group_name(head["bulk_file_name"])
        lifecycle_values = [str(r["lifecycle_status"] or "Active") for r in item_rows]
        agg_lifecycle = (
            "Decommissioned"
            if lifecycle_values and all(v.lower() == "decommissioned" for v in lifecycle_values)
            else "Active"
        )
        agg = {
            "id": bulk_id,
            "organization_id": head["organization_id"],
            "application_id": group_name,
            "project_id": group_name,
            "bulk_name": group_name,
            "lifecycle_status": agg_lifecycle,
            "status": status,
            "summary": {
                "total": len(items),
                "completed": completed,
                "failed": failed,
                "running": running,
                "registered": registered,
            },
            "filename": head["bulk_file_name"],
            "total_rows": head["bulk_total_rows"],
            "invalid_rows": head["bulk_invalid_rows"],
            "created_at": iso(head["created_at"]),
            "started_at": agg_started,
            "completed_at": agg_completed,
            "items": items,
        }
        if errors:
            agg["validation_errors"] = errors
        return agg
