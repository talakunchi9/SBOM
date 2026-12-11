"""Tenant-scoped catalog of applications and their modules."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from app.core.db import finish

_MAX_NAME = 200
_DEFAULT_LIMIT = 50
_MAX_LIMIT = 200


class CatalogError(Exception):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass(frozen=True)
class BoundTarget:
    application_id: str
    application_name: str
    module_id: str
    module_name: str


def ensure_organization(db, organization_id: str) -> str:
    """Create the organization row and return its id."""
    organization_id = (organization_id or "").strip()
    if not organization_id:
        raise CatalogError("INVALID_INPUT", "organization is required", 400)
    db.execute(
        "INSERT INTO organizations (id, name) VALUES (?, ?) ON CONFLICT (id) DO NOTHING",
        (organization_id, organization_id),
    )
    finish(db)
    return organization_id


def ensure_security_scans(db, organization_id: str) -> str:
    """Ensure the organization exists. Scans belong to the organization directly."""
    return ensure_organization(db, organization_id)


def ensure_software_inventory(db, organization_id: str) -> str:
    """Ensure the organization exists. Inventory components belong to an application/module."""
    return ensure_organization(db, organization_id)


class CatalogRepo:
    def __init__(self, db) -> None:
        self.db = db

    def list_applications(
        self,
        organization_id: str,
        *,
        q: str = "",
        limit: int = _DEFAULT_LIMIT,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List registered applications for an organization."""
        page_size = _page_limit(limit)
        query = (q or "").strip()[:_MAX_NAME]
        params: list[Any] = [organization_id]
        filters = "organization_id = ?"
        if query:
            filters += " AND name ILIKE ? ESCAPE '#'"
            params.append(_ilike_contains(query))
        if cursor:
            name, record_id = _decode_cursor(cursor)
            filters += " AND (name, id) > (?, ?)"
            params.extend([name, record_id])
        params.append(page_size + 1)
        rows = self.db.execute(
            f"""SELECT id, name, readable_id, business_owner, technical_owner,
                       development_type, vendor_name, lifecycle_status
               FROM applications
               WHERE {filters}
               ORDER BY name ASC, id ASC
               LIMIT ?""",
            params,
        ).fetchall()
        return _page(
            rows,
            page_size,
            lambda row: {
                "id": row["id"],
                "name": row["name"],
                "readable_id": row["readable_id"] if "readable_id" in row.keys() else "",
                "business_owner": row["business_owner"] if "business_owner" in row.keys() else "",
                "technical_owner": row["technical_owner"] if "technical_owner" in row.keys() else "",
                "development_type": row["development_type"] if "development_type" in row.keys() else "In-house",
                "vendor_name": row["vendor_name"] if "vendor_name" in row.keys() else "",
                "lifecycle_status": row["lifecycle_status"] if "lifecycle_status" in row.keys() else "Active",
            },
        )

    def list_modules(
        self,
        organization_id: str,
        application_id: str,
        *,
        q: str = "",
        limit: int = _DEFAULT_LIMIT,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List modules belonging to an application."""
        app_row = self.get_application(organization_id, application_id)
        if app_row is None:
            raise CatalogError("APPLICATION_NOT_FOUND", "the requested application does not exist", 404)
        page_size = _page_limit(limit)
        query = (q or "").strip()[:_MAX_NAME]
        params: list[Any] = [organization_id, app_row["id"]]
        filters = "organization_id = ? AND application_id = ?"
        if query:
            filters += " AND name ILIKE ? ESCAPE '#'"
            params.append(_ilike_contains(query))
        if cursor:
            name, record_id = _decode_cursor(cursor)
            filters += " AND (name, id) > (?, ?)"
            params.extend([name, record_id])
        params.append(page_size + 1)
        rows = self.db.execute(
            f"""SELECT id, name, application_id, path, module_type, programming_language, package_manager
               FROM modules
               WHERE {filters}
               ORDER BY name ASC, id ASC
               LIMIT ?""",
            params,
        ).fetchall()
        return _page(
            rows,
            page_size,
            lambda row: {
                "id": row["id"],
                "name": row["name"],
                "application_id": row["application_id"],
                "path": row["path"] if "path" in row.keys() else "/",
                "module_type": row["module_type"] if "module_type" in row.keys() else "Microservice",
                "programming_language": row["programming_language"] if "programming_language" in row.keys() else "",
                "package_manager": row["package_manager"] if "package_manager" in row.keys() else "",
            },
        )

    def get_application(self, organization_id: str, application_id: str) -> dict[str, Any] | None:
        record_id = (application_id or "").strip()
        if not record_id:
            return None
        row = self.db.execute(
            """SELECT id, name, readable_id, business_owner, technical_owner,
                      development_type, vendor_name, lifecycle_status
               FROM applications
               WHERE organization_id = ? AND id = ?""",
            (organization_id, record_id),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "readable_id": row["readable_id"] if "readable_id" in row.keys() else "",
            "business_owner": row["business_owner"] if "business_owner" in row.keys() else "",
            "technical_owner": row["technical_owner"] if "technical_owner" in row.keys() else "",
            "development_type": row["development_type"] if "development_type" in row.keys() else "In-house",
            "vendor_name": row["vendor_name"] if "vendor_name" in row.keys() else "",
            "lifecycle_status": row["lifecycle_status"] if "lifecycle_status" in row.keys() else "Active",
        }

    def get_module(self, organization_id: str, module_id: str) -> dict[str, Any] | None:
        record_id = (module_id or "").strip()
        if not record_id:
            return None
        row = self.db.execute(
            """SELECT id, name, application_id, path, module_type, programming_language, package_manager
               FROM modules
               WHERE organization_id = ? AND id = ?""",
            (organization_id, record_id),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "application_id": row["application_id"],
            "path": row["path"] if "path" in row.keys() else "/",
            "module_type": row["module_type"] if "module_type" in row.keys() else "Microservice",
            "programming_language": row["programming_language"] if "programming_language" in row.keys() else "",
            "package_manager": row["package_manager"] if "package_manager" in row.keys() else "",
        }

    def find_application_by_name(self, organization_id: str, name: str) -> dict[str, Any] | None:
        label = (name or "").strip()
        if not label:
            return None
        row = self.db.execute(
            """SELECT id, name, readable_id, business_owner, technical_owner,
                      development_type, vendor_name, lifecycle_status
               FROM applications
               WHERE organization_id = ? AND name = ?""",
            (organization_id, label),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "readable_id": row["readable_id"] if "readable_id" in row.keys() else "",
            "business_owner": row["business_owner"] if "business_owner" in row.keys() else "",
            "technical_owner": row["technical_owner"] if "technical_owner" in row.keys() else "",
            "development_type": row["development_type"] if "development_type" in row.keys() else "In-house",
            "vendor_name": row["vendor_name"] if "vendor_name" in row.keys() else "",
            "lifecycle_status": row["lifecycle_status"] if "lifecycle_status" in row.keys() else "Active",
        }

    def find_module(self, organization_id: str, application_id: str, name: str) -> dict[str, Any] | None:
        label = (name or "").strip()
        if not application_id or not label:
            return None
        row = self.db.execute(
            """SELECT id, name, application_id, path, module_type, programming_language, package_manager
               FROM modules
               WHERE organization_id = ? AND application_id = ? AND name = ?""",
            (organization_id, application_id, label),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "application_id": row["application_id"],
            "path": row["path"] if "path" in row.keys() else "/",
            "module_type": row["module_type"] if "module_type" in row.keys() else "Microservice",
            "programming_language": row["programming_language"] if "programming_language" in row.keys() else "",
            "package_manager": row["package_manager"] if "package_manager" in row.keys() else "",
        }

    def ensure_application(
        self,
        organization_id: str,
        name: str,
        business_owner: str = "",
        technical_owner: str = "",
        development_type: str = "In-house",
        vendor_name: str = "",
        lifecycle_status: str = "Active",
    ) -> dict[str, Any]:
        label = _require_name(name, "application name")
        existing = self.find_application_by_name(organization_id, label)
        if existing is not None:
            return existing
        ensure_organization(self.db, organization_id)
        record_id = str(uuid.uuid4())
        self.db.execute(
            """INSERT INTO applications (
                 id, organization_id, name,
                 business_owner, technical_owner,
                 development_type, vendor_name, lifecycle_status
               )
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT (organization_id, name) DO NOTHING""",
            (
                record_id,
                organization_id,
                label,
                business_owner,
                technical_owner,
                development_type,
                vendor_name,
                lifecycle_status,
            ),
        )
        finish(self.db)
        found = self.find_application_by_name(organization_id, label)
        if found is None:
            raise CatalogError("CREATE_FAILED", "application could not be saved", 500)
        return found

    def ensure_module(
        self,
        organization_id: str,
        application_id: str,
        name: str,
        *,
        path: str = "/",
        module_type: str = "Microservice",
        programming_language: str = "",
        package_manager: str = "",
    ) -> dict[str, Any]:
        label = _require_name(name, "module name")
        app_row = self.get_application(organization_id, application_id)
        if app_row is None:
            raise CatalogError("APPLICATION_NOT_FOUND", "the requested application does not exist", 404)
        existing = self.find_module(organization_id, app_row["id"], label)
        if existing is not None:
            return existing
        record_id = str(uuid.uuid4())
        self.db.execute(
            """INSERT INTO modules (
                 id, organization_id, application_id, name,
                 path, module_type, programming_language, package_manager
               )
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT (organization_id, application_id, name) DO NOTHING""",
            (
                record_id,
                organization_id,
                app_row["id"],
                label,
                path,
                module_type,
                programming_language,
                package_manager,
            ),
        )
        finish(self.db)
        found = self.find_module(organization_id, app_row["id"], label)
        if found is None:
            raise CatalogError("CREATE_FAILED", "module could not be saved", 500)
        return found

    def create_application(self, organization_id: str, name: str, modules: list[str] | None = None) -> dict[str, Any]:
        app_row = self.ensure_application(organization_id, name)
        mod_names = []
        seen = set()
        for raw in modules or []:
            if isinstance(raw, dict):
                label = (raw.get("name") or "").strip()[:_MAX_NAME]
            else:
                label = (str(raw) or "").strip()[:_MAX_NAME]
            if not label or label.lower() in seen:
                continue
            seen.add(label.lower())
            mod_names.append(label)
        items = [self.ensure_module(organization_id, app_row["id"], label) for label in mod_names]
        return {
            "id": app_row["id"],
            "name": app_row["name"],
            "readable_id": app_row.get("readable_id", ""),
            "modules": items,
            "applications": items,
        }

    def ensure_named(
        self,
        organization_id: str,
        application_name: str,
        module_name: str,
        business_owner: str = "",
        technical_owner: str = "",
        development_type: str = "In-house",
        vendor_name: str = "",
        module_type: str = "Microservice",
    ) -> BoundTarget:
        app_row = self.ensure_application(
            organization_id,
            application_name,
            business_owner=business_owner,
            technical_owner=technical_owner,
            development_type=development_type,
            vendor_name=vendor_name,
        )
        mod_row = self.ensure_module(
            organization_id,
            app_row["id"],
            module_name,
            module_type=module_type,
        )
        return BoundTarget(app_row["id"], app_row["name"], mod_row["id"], mod_row["name"])

    def bind(
        self,
        organization_id: str,
        *,
        application_id: str = "",
        module_id: str = "",
        application_name: str = "",
        module_name: str = "",
        project_id: str = "",
        project_name: str = "",
        persist_missing: bool = False,
        module_type: str = "Microservice",
    ) -> BoundTarget:
        """Resolve an Application + Module pair using IDs first, then names."""
        app_id = (application_id or project_id or "").strip()
        mod_id = (module_id or "").strip()
        app_name = (application_name or project_name or "").strip()[:_MAX_NAME]
        mod_name = (module_name or "").strip()[:_MAX_NAME]
        if not app_id and not mod_id and persist_missing and app_name and mod_name:
            return self.ensure_named(organization_id, app_name, mod_name, module_type=module_type)
        if app_id and mod_id:
            persist_missing = False

        app_row = self.get_application(organization_id, app_id) if app_id else None
        if app_id and app_row is None:
            raise CatalogError("APPLICATION_NOT_FOUND", "the requested application does not exist", 404)
        if app_row is None and app_name:
            app_row = self.find_application_by_name(organization_id, app_name)

        mod_row = self.get_module(organization_id, mod_id) if mod_id else None
        if mod_id and mod_row is None:
            raise CatalogError("MODULE_NOT_FOUND", "the requested module does not exist", 404)
        if mod_row and app_row and mod_row["application_id"] != app_row["id"]:
            raise CatalogError(
                "MODULE_APPLICATION_MISMATCH",
                "module does not belong to the selected application",
                400,
            )
        if mod_row and app_row is None:
            app_row = self.get_application(organization_id, mod_row["application_id"])
        if mod_row is None and mod_name and app_row:
            mod_row = self.find_module(organization_id, app_row["id"], mod_name)
            if mod_row is None and not persist_missing:
                raise CatalogError(
                    "MODULE_NOT_FOUND",
                    "no module with that name belongs to the selected application",
                    404,
                )

        if persist_missing:
            if app_row is None and app_name:
                app_row = self.ensure_application(organization_id, app_name)
            if mod_row is None and app_row is not None and mod_name:
                mod_row = self.ensure_module(
                    organization_id, app_row["id"], mod_name, module_type=module_type
                )

        if app_row is None:
            raise CatalogError("INVALID_INPUT", "application is required", 400)
        if mod_row is None:
            raise CatalogError("INVALID_INPUT", "module_name is required", 400)
        if mod_row["application_id"] != app_row["id"]:
            raise CatalogError(
                "MODULE_APPLICATION_MISMATCH",
                "module does not belong to the selected application",
                400,
            )
        return BoundTarget(app_row["id"], app_row["name"], mod_row["id"], mod_row["name"])


def _require_name(value: str, label: str) -> str:
    name = (value or "").strip()[:_MAX_NAME]
    if not name:
        raise CatalogError("INVALID_INPUT", f"{label} is required", 400)
    return name


def _page_limit(limit: int) -> int:
    try:
        value = int(limit)
    except (TypeError, ValueError):
        value = _DEFAULT_LIMIT
    return min(max(value, 1), _MAX_LIMIT)


def _ilike_contains(query: str) -> str:
    escaped = query.replace("#", "##").replace("%", "#%").replace("_", "#_")
    return f"%{escaped}%"


def _decode_cursor(cursor: str) -> tuple[str, str]:
    name, separator, record_id = str(cursor or "").rpartition("|")
    if not separator or not name or not record_id:
        raise CatalogError("INVALID_INPUT", "cursor is invalid", 400)
    return name, record_id


def _encode_cursor(name: str, record_id: str) -> str:
    return f"{name}|{record_id}"


def _page(rows: list, page_size: int, mapper) -> dict[str, Any]:
    page = rows[:page_size]
    next_cursor = None
    if len(rows) > page_size and page:
        last = page[-1]
        next_cursor = _encode_cursor(last["name"], last["id"])
    return {"items": [mapper(row) for row in page], "next_cursor": next_cursor}
