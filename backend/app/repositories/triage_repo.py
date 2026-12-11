"""Repository for vulnerability triage overrides and inventory/vulnerability audit logs."""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any

from app.core.db import Database
from app.repositories.store import iso, utcnow

log = logging.getLogger("bom")

_STATUS_NORM = {
    "open": "Open",
    "fixed": "Fixed",
    "closed": "Fixed",
    "close": "Fixed",
    "resolved": "Fixed",
    "accepted": "Accepted",
    "risk accepted": "Accepted",
}


def normalize_vuln_status(status: str | None) -> str:
    raw = (status or "").strip().lower()
    return _STATUS_NORM.get(raw, "Open")


class TriageRepo:
    def __init__(self, db: Database) -> None:
        self.db = db

    def get_existing_triage(
        self, org: str, cve: str, application_name: str = "", module_name: str = ""
    ) -> dict | None:
        with self.db.lock:
            row = self.db.execute(
                """SELECT status, vex_status, ticket_id, owner, justification, updated_at
                   FROM vulnerability_triage
                   WHERE organization_id = ? AND UPPER(vulnerability_key) = UPPER(?)
                     AND (? = '' OR LOWER(application_name) = LOWER(?))
                     AND (? = '' OR LOWER(module_name) = LOWER(?) OR module_name = '')
                   ORDER BY CASE WHEN LOWER(module_name) = LOWER(?) THEN 0 ELSE 1 END,
                            updated_at DESC
                   LIMIT 1""",
                (org, cve, application_name, application_name, module_name, module_name, module_name),
            ).fetchone()
            return dict(row) if row else None

    def list_triage(self, org: str, include_decommissioned: bool = False) -> list[dict]:
        decom_filter = "" if include_decommissioned else "AND (COALESCE(a.lifecycle_status, 'Active') <> 'Decommissioned')"
        with self.db.lock:
            rows = self.db.execute(
                f"""SELECT t.vulnerability_key, t.application_name, t.module_name, t.status, t.vex_status,
                          t.ticket_id, t.owner, t.justification, t.updated_at
                   FROM vulnerability_triage t
                   LEFT JOIN applications a ON (t.application_name = a.id OR LOWER(t.application_name) = LOWER(a.name))
                   WHERE t.organization_id = ?
                   {decom_filter}
                   ORDER BY t.updated_at DESC""",
                (org,),
            ).fetchall()
        return [
            {
                "cve": row["vulnerability_key"],
                "application_name": row["application_name"],
                "module_name": row["module_name"],
                "project": row["application_name"],
                "application": row["module_name"],
                "status": normalize_vuln_status(row["status"]),
                "vex_status": row["vex_status"],
                "ticket_id": row["ticket_id"],
                "owner": row["owner"],
                "justification": row["justification"],
                "updated_at": iso(row["updated_at"]) if row["updated_at"] else "",
            }
            for row in rows
        ]

    def upsert_triage(
        self,
        org: str,
        clean_cve: str,
        application_name: str,
        module_name: str,
        status: str,
        vex_status: str,
        ticket_id: str,
        owner: str,
        justification: str,
        updated_at: Any = None,
    ) -> None:
        now = updated_at or utcnow()
        with self.db.lock:
            self.db.execute(
                """INSERT INTO vulnerability_triage (
                     id, organization_id, vulnerability_key, application_name, module_name,
                     status, vex_status, ticket_id, owner, justification, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT (organization_id, vulnerability_key, application_name, module_name)
                   DO UPDATE SET
                     status = EXCLUDED.status,
                     vex_status = CASE WHEN EXCLUDED.vex_status <> '' THEN EXCLUDED.vex_status ELSE vulnerability_triage.vex_status END,
                     ticket_id = CASE WHEN EXCLUDED.ticket_id <> '' THEN EXCLUDED.ticket_id ELSE vulnerability_triage.ticket_id END,
                     owner = CASE WHEN EXCLUDED.owner <> '' THEN EXCLUDED.owner ELSE vulnerability_triage.owner END,
                     justification = CASE WHEN EXCLUDED.justification <> '' THEN EXCLUDED.justification ELSE vulnerability_triage.justification END,
                     updated_at = EXCLUDED.updated_at""",
                (
                    str(uuid.uuid4()), org, clean_cve, application_name, module_name,
                    status, vex_status or "affected", ticket_id, owner, justification, now,
                ),
            )

    def update_findings_for_triage(
        self,
        org: str,
        clean_cve: str,
        status: str,
        vex_status: str = "",
        application_name: str = "",
        module_name: str = "",
        updated_at: Any = None,
    ) -> None:
        now = updated_at or utcnow()
        params = [status]
        vex_clause = ""
        if vex_status:
            vex_clause = ", vex_status = ?"
            params.append(vex_status)
        params.extend([now, clean_cve, org])

        app_clause = ""
        if application_name:
            app_clause = " AND (s.application_id = ? OR LOWER(s.application_id) = LOWER(?) OR LOWER(s.application_name) = LOWER(?) OR CAST(s.catalog_application_id AS text) = ?)"
            params.extend([application_name, application_name, application_name, application_name])

        mod_clause = ""
        if module_name:
            mod_clause = " AND (LOWER(s.module_id) = LOWER(?) OR LOWER(s.module_name) = LOWER(?) OR CAST(s.catalog_module_id AS text) = ?)"
            params.extend([module_name, module_name, module_name])

        query = f"""UPDATE findings
                    SET status = ? {vex_clause}, updated_at = ?
                    WHERE vulnerability_id IN (SELECT id FROM vulnerabilities WHERE UPPER(vulnerability_key) = ?)
                      AND sbom_id IN (SELECT s.id FROM sboms s WHERE s.organization_id = ? {app_clause} {mod_clause})"""

        with self.db.lock:
            self.db.execute(query, tuple(params))

    def get_findings_and_triage_maps(
        self,
        org: str,
        sbom_id: str,
        application_name: str,
        module_name: str = "",
    ) -> tuple[dict[tuple[str, str], dict], dict[str, dict]]:
        findings_map: dict[tuple[str, str], dict] = {}
        triage_map: dict[str, dict] = {}

        with self.db.lock:
            if sbom_id:
                try:
                    f_rows = self.db.execute(
                        """SELECT sc.id AS comp_id, UPPER(v.vulnerability_key) AS vuln_key,
                                  f.status, f.vex_status, f.owner
                           FROM findings f
                           JOIN vulnerabilities v ON v.id = f.vulnerability_id
                           JOIN sbom_components sc ON sc.id = f.sbom_component_id
                           WHERE f.sbom_id = ?""",
                        (sbom_id,),
                    ).fetchall()
                    for r in f_rows:
                        findings_map[(str(r["comp_id"]), str(r["vuln_key"]))] = dict(r)
                except Exception:
                    pass

            try:
                t_rows = self.db.execute(
                    """SELECT UPPER(vulnerability_key) AS vuln_key, application_name, module_name,
                              status, vex_status, owner, justification
                       FROM vulnerability_triage
                       WHERE organization_id = ?
                         AND (LOWER(application_name) = LOWER(?) OR application_name = '')
                         AND (? = '' OR LOWER(module_name) = LOWER(?) OR module_name = '')
                       ORDER BY
                         CASE WHEN LOWER(application_name) = LOWER(?) AND application_name <> '' THEN 0 ELSE 1 END,
                         CASE WHEN LOWER(module_name) = LOWER(?) AND module_name <> '' THEN 0 ELSE 1 END,
                         updated_at DESC""",
                    (org, application_name, module_name, module_name, application_name, module_name),
                ).fetchall()
                for r in t_rows:
                    vk = str(r["vuln_key"])
                    if vk not in triage_map:
                        triage_map[vk] = dict(r)
            except Exception:
                pass

        return findings_map, triage_map

    def record_audit_log(
        self,
        org: str,
        application_id: str,
        module_id: str,
        component_name: str,
        component_version: str,
        action: str,
        old_value: dict | None = None,
        new_value: dict | None = None,
        reason: str = "",
        changed_by: str = "admin",
    ) -> None:
        try:
            resolved_app_id = application_id or ""
            resolved_mod_id = module_id or ""
            with self.db.lock:
                if resolved_app_id:
                    try:
                        row_app = self.db.execute(
                            "SELECT id FROM applications WHERE organization_id = ? AND (CAST(id AS text) = ? OR LOWER(name) = LOWER(?)) LIMIT 1",
                            (org, resolved_app_id, resolved_app_id),
                        ).fetchone()
                        if row_app:
                            resolved_app_id = str(row_app["id"])
                    except Exception:
                        pass
                if resolved_mod_id:
                    try:
                        row_mod = self.db.execute(
                            "SELECT id FROM modules WHERE organization_id = ? AND (CAST(id AS text) = ? OR LOWER(name) = LOWER(?)) LIMIT 1",
                            (org, resolved_mod_id, resolved_mod_id),
                        ).fetchone()
                        if row_mod:
                            resolved_mod_id = str(row_mod["id"])
                    except Exception:
                        pass

                self.db.execute(
                    """INSERT INTO inventory_change_log (
                         id, organization_id, application_id, module_id, component_name, component_version,
                         action, old_value, new_value, reason, changed_by, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                    (
                        str(uuid.uuid4()), org, resolved_app_id, resolved_mod_id,
                        component_name or "", component_version or "", action,
                        json.dumps(old_value) if old_value is not None else None,
                        json.dumps(new_value) if new_value is not None else None,
                        reason, changed_by,
                    ),
                )
        except Exception as e:
            log.warning("Failed to record audit log: %s", e)

    def list_audit_log(self, org: str, component_name: str = "", limit: int = 50) -> list[dict]:
        comp_name = component_name.strip()
        with self.db.lock:
            if comp_name:
                rows = self.db.execute(
                    """SELECT l.id, l.organization_id, l.application_id, l.module_id, l.component_name, l.component_version,
                              l.action, l.reason, l.changed_by, l.created_at,
                              app.name AS application_name,
                              m.name AS module_name
                       FROM inventory_change_log l
                       LEFT JOIN applications app ON (CAST(app.id AS text) = l.application_id OR LOWER(app.name) = LOWER(l.application_id))
                       LEFT JOIN modules m ON (CAST(m.id AS text) = l.module_id OR LOWER(m.name) = LOWER(l.module_id))
                       WHERE l.organization_id = ? AND LOWER(l.component_name) = LOWER(?)
                       ORDER BY l.created_at DESC
                       LIMIT ?""",
                    (org, comp_name, limit),
                ).fetchall()
            else:
                rows = self.db.execute(
                    """SELECT l.id, l.organization_id, l.application_id, l.module_id, l.component_name, l.component_version,
                              l.action, l.reason, l.changed_by, l.created_at,
                              app.name AS application_name,
                              m.name AS module_name
                       FROM inventory_change_log l
                       LEFT JOIN applications app ON (CAST(app.id AS text) = l.application_id OR LOWER(app.name) = LOWER(l.application_id))
                       LEFT JOIN modules m ON (CAST(m.id AS text) = l.module_id OR LOWER(m.name) = LOWER(l.module_id))
                       WHERE l.organization_id = ?
                       ORDER BY l.created_at DESC
                       LIMIT ?""",
                    (org, limit),
                ).fetchall()

        return [
            {
                "id": str(r["id"]),
                "organization_id": r["organization_id"],
                "application_id": r["application_id"],
                "application_name": r.get("application_name") or r["application_id"],
                "module_id": r["module_id"],
                "module_name": r.get("module_name") or r["module_id"],
                "component_name": r["component_name"],
                "component_version": r["component_version"],
                "action": r["action"],
                "reason": r["reason"],
                "changed_by": r["changed_by"],
                "created_at": iso(r["created_at"]) if hasattr(r["created_at"], "isoformat") else str(r["created_at"]),
            }
            for r in rows
        ]

