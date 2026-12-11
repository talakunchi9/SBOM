"""Centralized append-only audit logging, querying, CSV export, and per-CVE history."""

from __future__ import annotations

import csv
import io
import json
import logging
import uuid
from datetime import datetime
from typing import Any

from fastapi import Request

from app.core.db import finish
from app.repositories.store import iso

log = logging.getLogger("bom.audit")

_SENSITIVE_KEYS = {
    "token",
    "secret",
    "password",
    "passwd",
    "pem",
    "private_key",
    "ciphertext",
    "secret_ciphertext",
    "nonce",
    "secret_nonce",
    "authorization",
    "api_key",
    "pat",
}


def get_current_actor(is_system: bool = False, request: Request | None = None) -> str:
    """Return 'SYSTEM' for automated events or the current user actor (default 'admin')."""
    if is_system:
        return "SYSTEM"
    if request is not None:
        header_user = (request.headers.get("x-user-id") or "").strip()
        if header_user:
            return header_user
    return "admin"


def sanitize_metadata(data: dict[str, Any] | None) -> dict[str, Any]:
    """Strip any secret/token/credential fields recursively before writing audit metadata."""
    if not isinstance(data, dict):
        return {}
    clean: dict[str, Any] = {}
    for k, v in data.items():
        kl = str(k).lower()
        if kl in _SENSITIVE_KEYS or any(tok in kl for tok in ("token", "secret", "password", "pem", "ciphertext")):
            continue
        if isinstance(v, dict):
            clean[k] = sanitize_metadata(v)
        elif isinstance(v, list):
            clean[k] = [sanitize_metadata(item) if isinstance(item, dict) else item for item in v]
        else:
            clean[k] = v
    return clean


def _resolve_app_module_ids(
    db, org_id: str, application_id: str, application_name: str, module_id: str, module_name: str
) -> tuple[str, str, str, str]:
    app_id = (application_id or "").strip()
    app_nm = (application_name or "").strip()
    mod_id = (module_id or "").strip()
    mod_nm = (module_name or "").strip()

    lookup_app = app_id or app_nm
    if lookup_app:
        try:
            row = db.execute(
                """SELECT id, name FROM applications
                   WHERE organization_id = ? AND (CAST(id AS text) = ? OR LOWER(name) = LOWER(?))
                   LIMIT 1""",
                (org_id, lookup_app, lookup_app),
            ).fetchone()
            if row:
                app_id = str(row["id"])
                app_nm = str(row["name"])
        except Exception:
            pass

    lookup_mod = mod_id or mod_nm
    if lookup_mod:
        try:
            if app_id:
                row = db.execute(
                    """SELECT id, name FROM modules
                       WHERE organization_id = ? AND application_id = ?
                         AND (CAST(id AS text) = ? OR LOWER(name) = LOWER(?))
                       LIMIT 1""",
                    (org_id, app_id, lookup_mod, lookup_mod),
                ).fetchone()
            else:
                row = db.execute(
                    """SELECT id, name FROM modules
                       WHERE organization_id = ? AND (CAST(id AS text) = ? OR LOWER(name) = LOWER(?))
                       LIMIT 1""",
                    (org_id, lookup_mod, lookup_mod),
                ).fetchone()
            if row:
                mod_id = str(row["id"])
                mod_nm = str(row["name"])
        except Exception:
            pass

    return app_id, app_nm or app_id, mod_id, mod_nm or mod_id


def record_audit(
    db,
    *,
    org_id: str,
    event_type: str,
    actor: str,
    summary: str,
    entity_type: str = "",
    entity_id: str = "",
    application_id: str = "",
    module_id: str = "",
    application_name: str = "",
    module_name: str = "",
    scan_id: str = "",
    previous_status: str = "",
    new_status: str = "",
    reason: str = "",
    source: str = "System",
    metadata: dict[str, Any] | None = None,
    commit: bool = True,
) -> str:
    """Append an immutable audit log record to audit_logs."""
    if db is None:
        return ""
    audit_id = str(uuid.uuid4())
    safe_meta = sanitize_metadata(metadata)
    org = (org_id or "default").strip() or "default"
    try:
        with db.lock:
            app_id, app_nm, mod_id, mod_nm = _resolve_app_module_ids(
                db, org, application_id, application_name, module_id, module_name
            )
            db.execute(
                """INSERT INTO audit_logs (
                     id, organization_id, event_type, entity_type, entity_id,
                     application_id, module_id, application_name, module_name,
                     scan_id, actor, previous_status, new_status, summary,
                     reason, source, metadata, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, CURRENT_TIMESTAMP)""",
                (
                    audit_id,
                    org,
                    event_type.strip(),
                    entity_type.strip(),
                    entity_id.strip(),
                    app_id,
                    mod_id,
                    app_nm,
                    mod_nm,
                    (scan_id or "").strip(),
                    (actor or "SYSTEM").strip(),
                    (previous_status or "").strip(),
                    (new_status or "").strip(),
                    summary.strip(),
                    (reason or "").strip(),
                    (source or "System").strip(),
                    json.dumps(safe_meta),
                ),
            )
            if commit:
                finish(db)
    except Exception as exc:
        log.warning("Failed to persist audit_logs entry (%s): %s", event_type, exc)
        return ""
    return audit_id


def _parse_date(val: str) -> str | None:
    raw = (val or "").strip()
    if not raw:
        return None
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            dt = datetime.strptime(raw[:19], fmt[:len(raw[:19])])
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    try:
        datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return raw
    except ValueError:
        return None


def _row_to_audit_dict(r) -> dict[str, Any]:
    raw_meta = r.get("metadata") if hasattr(r, "get") else r["metadata"]
    if isinstance(raw_meta, str):
        try:
            meta = json.loads(raw_meta)
        except Exception:
            meta = {}
    elif isinstance(raw_meta, dict):
        meta = raw_meta
    else:
        meta = {}
    return {
        "id": str(r["id"]),
        "organization_id": r["organization_id"],
        "event_type": r["event_type"],
        "entity_type": r["entity_type"],
        "entity_id": r["entity_id"],
        "application_id": r["application_id"],
        "module_id": r["module_id"],
        "application_name": r["application_name"],
        "module_name": r["module_name"],
        "scan_id": r["scan_id"],
        "actor": r["actor"],
        "previous_status": r["previous_status"],
        "new_status": r["new_status"],
        "summary": r["summary"],
        "reason": r["reason"],
        "source": r["source"],
        "metadata": meta,
        "created_at": iso(r["created_at"]) if r["created_at"] else "",
    }


def list_audit_logs(
    db,
    org_id: str,
    *,
    event_type: str = "",
    application: str = "",
    module: str = "",
    actor: str = "",
    date_from: str = "",
    date_to: str = "",
    q: str = "",
    page: int = 1,
    limit: int = 50,
) -> dict[str, Any]:
    """Query centralized audit_logs with filtering, search, and pagination."""
    page_num = max(1, int(page or 1))
    page_size = min(max(int(limit or 50), 1), 200)
    offset = (page_num - 1) * page_size

    clauses = ["organization_id = ?"]
    params: list[Any] = [org_id]

    if event_type and event_type.lower() != "all":
        clauses.append("UPPER(event_type) = UPPER(?)")
        params.append(event_type.strip())
    if application and application.lower() != "all":
        clauses.append("(LOWER(application_name) = LOWER(?) OR application_id = ?)")
        params.extend([application.strip(), application.strip()])
    if module and module.lower() != "all":
        clauses.append("(LOWER(module_name) = LOWER(?) OR module_id = ?)")
        params.extend([module.strip(), module.strip()])
    if actor and actor.lower() != "all":
        clauses.append("LOWER(actor) = LOWER(?)")
        params.append(actor.strip())

    parsed_from = _parse_date(date_from)
    if parsed_from:
        clauses.append("created_at >= ?::timestamptz")
        params.append(parsed_from)

    parsed_to = _parse_date(date_to)
    if parsed_to:
        if len(date_to.strip()) == 10:
            parsed_to = date_to.strip() + "T23:59:59Z"
        clauses.append("created_at <= ?::timestamptz")
        params.append(parsed_to)

    search = (q or "").strip()
    if search:
        like = f"%{search}%"
        clauses.append(
            "(entity_id ILIKE ? OR summary ILIKE ? OR reason ILIKE ? OR application_name ILIKE ? OR module_name ILIKE ?)"
        )
        params.extend([like, like, like, like, like])

    where_sql = " AND ".join(clauses)

    with db.lock:
        total = int(
            db.execute(f"SELECT COUNT(*) FROM audit_logs WHERE {where_sql}", tuple(params)).fetchone()[0]
        )
        rows = db.execute(
            f"""SELECT id, organization_id, event_type, entity_type, entity_id,
                       application_id, module_id, application_name, module_name,
                       scan_id, actor, previous_status, new_status, summary,
                       reason, source, metadata, created_at
                FROM audit_logs
                WHERE {where_sql}
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?""",
            (*params, page_size, offset),
        ).fetchall()

    return {
        "items": [_row_to_audit_dict(r) for r in rows],
        "total": total,
        "page": page_num,
        "page_size": page_size,
    }


def export_audit_logs_csv(items: list[dict[str, Any]]) -> bytes:
    """Serialize audit log records as CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Date & Time",
            "Event",
            "Entity Type",
            "Entity ID",
            "Application",
            "Module",
            "Actor",
            "Previous Status",
            "New Status",
            "Summary",
            "Reason",
            "Source",
            "Scan ID",
        ]
    )
    for it in items:
        writer.writerow(
            [
                it.get("created_at") or "",
                it.get("event_type") or "",
                it.get("entity_type") or "",
                it.get("entity_id") or "",
                it.get("application_name") or "",
                it.get("module_name") or "",
                it.get("actor") or "",
                it.get("previous_status") or "",
                it.get("new_status") or "",
                it.get("summary") or "",
                it.get("reason") or "",
                it.get("source") or "",
                it.get("scan_id") or "",
            ]
        )
    return buf.getvalue().encode("utf-8")


def list_cve_history(
    db,
    org_id: str,
    cve_id: str,
    *,
    project: str = "",
    application: str = "",
) -> list[dict[str, Any]]:
    """Return chronological (newest-first) audit history strictly for one CVE (+ optional app/module scope)."""
    clean_cve = cve_id.strip().upper()
    if not clean_cve:
        return []

    clauses = [
        "organization_id = ?",
        "UPPER(entity_type) = 'CVE'",
        "UPPER(entity_id) = ?",
    ]
    params: list[Any] = [org_id, clean_cve]

    proj = (project or "").strip()
    if proj:
        clauses.append("(LOWER(application_name) = LOWER(?) OR application_id = ?)")
        params.extend([proj, proj])

    mod = (application or "").strip()
    if mod and mod.lower() != proj.lower():
        clauses.append("(LOWER(module_name) = LOWER(?) OR module_id = ? OR module_name = '')")
        params.extend([mod, mod])

    where_sql = " AND ".join(clauses)
    with db.lock:
        rows = db.execute(
            f"""SELECT id, organization_id, event_type, entity_type, entity_id,
                       application_id, module_id, application_name, module_name,
                       scan_id, actor, previous_status, new_status, summary,
                       reason, source, metadata, created_at
                FROM audit_logs
                WHERE {where_sql}
                ORDER BY created_at DESC, id DESC""",
            tuple(params),
        ).fetchall()

        items = [_row_to_audit_dict(r) for r in rows]
        seen_scan_detections = {
            it["scan_id"] for it in items if it["event_type"] == "VULN_DETECTED" and it.get("scan_id")
        }
        seen_transitions = {
            (it["event_type"], (it["created_at"] or "")[:16], (it["new_status"] or "").lower())
            for it in items
        }

        # Include legacy inventory_change_log status/auto-close entries not yet in audit_logs
        icl_clauses = [
            "organization_id = ?",
            "UPPER(component_name) = ?",
            "action IN ('VULN_STATUS_CHANGE', 'AUTO_SCAN_CLOSE')",
        ]
        icl_params: list[Any] = [org_id, clean_cve]
        if proj:
            icl_clauses.append("(LOWER(application_id) = LOWER(?) OR application_id = '')")
            icl_params.append(proj)
        if mod and mod.lower() != proj.lower():
            icl_clauses.append("(LOWER(module_id) = LOWER(?) OR module_id = '')")
            icl_params.append(mod)
        icl_rows = db.execute(
            f"""SELECT id, organization_id, application_id, module_id, component_version,
                       action, old_value, new_value, reason, changed_by, created_at
                FROM inventory_change_log
                WHERE {' AND '.join(icl_clauses)}
                ORDER BY created_at DESC""",
            tuple(icl_params),
        ).fetchall()

        for r in icl_rows:
            ts = iso(r["created_at"]) if r["created_at"] else ""
            ev_type = "VULN_AUTO_CLOSED" if r["action"] == "AUTO_SCAN_CLOSE" else "VULN_STATUS_CHANGED"
            old_v = r["old_value"] if isinstance(r["old_value"], dict) else {}
            new_v = r["new_value"] if isinstance(r["new_value"], dict) else {}
            prev_st = str(old_v.get("status") or ("Open" if ev_type == "VULN_AUTO_CLOSED" else ""))
            new_st = str(new_v.get("status") or r["component_version"] or ("Fixed" if ev_type == "VULN_AUTO_CLOSED" else ""))
            key = (ev_type, ts[:16], new_st.lower())
            if key in seen_transitions:
                continue
            seen_transitions.add(key)
            actor = "SYSTEM" if r["changed_by"] in ("SYSTEM", "SYSTEM_AUTO_CLOSURE") else (r["changed_by"] or "admin")
            items.append(
                {
                    "id": f"icl-{r['id']}",
                    "organization_id": r["organization_id"],
                    "event_type": ev_type,
                    "entity_type": "CVE",
                    "entity_id": clean_cve,
                    "application_id": r["application_id"] or "",
                    "module_id": r["module_id"] or "",
                    "application_name": r["application_id"] or "",
                    "module_name": r["module_id"] or "",
                    "scan_id": "",
                    "actor": actor,
                    "previous_status": prev_st,
                    "new_status": new_st,
                    "summary": f"{clean_cve} {ev_type.replace('_', ' ').lower()}",
                    "reason": r["reason"] or "",
                    "source": "Rescan" if ev_type == "VULN_AUTO_CLOSED" else "Manual",
                    "metadata": {},
                    "created_at": ts,
                }
            )

        # Include vulnerability_triage status (e.g. pre-migration auto-closed/manual CVEs) if not already in items
        has_status_event = any(
            it["event_type"] in ("VULN_AUTO_CLOSED", "VULN_STATUS_CHANGED") for it in items
        )
        if not has_status_event:
            t_clauses = ["organization_id = ?", "UPPER(vulnerability_key) = ?"]
            t_params: list[Any] = [org_id, clean_cve]
            if proj:
                t_clauses.append("LOWER(application_name) = LOWER(?)")
                t_params.append(proj)
            if mod and mod.lower() != proj.lower():
                t_clauses.append("(LOWER(module_name) = LOWER(?) OR module_name = '')")
                t_params.append(mod)
            t_rows = db.execute(
                f"""SELECT id, application_name, module_name, status, owner, justification, updated_at
                    FROM vulnerability_triage
                    WHERE {' AND '.join(t_clauses)}
                    ORDER BY updated_at DESC""",
                tuple(t_params),
            ).fetchall()
            for tr in t_rows:
                raw_st = (tr["status"] or "Open").strip()
                st_l = raw_st.lower()
                if st_l == "open":
                    continue
                norm_st = "Fixed" if st_l in ("fixed", "resolved", "closed", "close") else (
                    "Accepted" if st_l in ("accepted", "risk accepted") else raw_st
                )
                just = str(tr["justification"] or "")
                own = str(tr["owner"] or "")
                is_auto = own in ("SYSTEM", "SYSTEM_AUTO_CLOSURE") or "auto-closed" in just.lower()
                ev_type = "VULN_AUTO_CLOSED" if is_auto else "VULN_STATUS_CHANGED"
                ts = iso(tr["updated_at"]) if tr["updated_at"] else ""
                items.append(
                    {
                        "id": f"triage-{tr['id']}",
                        "organization_id": org_id,
                        "event_type": ev_type,
                        "entity_type": "CVE",
                        "entity_id": clean_cve,
                        "application_id": "",
                        "module_id": "",
                        "application_name": tr["application_name"] or proj,
                        "module_name": tr["module_name"] or mod,
                        "scan_id": "",
                        "actor": "SYSTEM" if is_auto else (own or "admin"),
                        "previous_status": "Open",
                        "new_status": norm_st,
                        "summary": f"{clean_cve} automatically marked {norm_st}" if is_auto else f"{clean_cve} status changed to {norm_st}",
                        "reason": just,
                        "source": "Rescan" if is_auto else "Manual",
                        "metadata": {},
                        "created_at": ts,
                    }
                )

        # Include scan detections from findings + sboms + scans for scans predating audit_logs
        f_clauses = ["sb.organization_id = ?", "UPPER(v.vulnerability_key) = ?"]
        f_params: list[Any] = [org_id, clean_cve]
        if proj:
            f_clauses.append("(LOWER(sb.application_name) = LOWER(?) OR LOWER(sb.application_id) = LOWER(?))")
            f_params.extend([proj, proj])
        if mod and mod.lower() != proj.lower():
            f_clauses.append("(LOWER(sb.module_name) = LOWER(?) OR LOWER(sb.module_id) = LOWER(?))")
            f_params.extend([mod, mod])
        det_rows = db.execute(
            f"""SELECT DISTINCT sb.scan_id,
                                COALESCE(NULLIF(sb.application_name, ''), sb.application_id) AS application_name,
                                COALESCE(NULLIF(sb.module_name, ''), sb.module_id) AS module_name,
                                sb.application_version, sb.generated_at,
                                sc.name AS comp_name, sc.version AS comp_version
                FROM findings f
                JOIN vulnerabilities v ON v.id = f.vulnerability_id
                JOIN sboms sb ON sb.id = f.sbom_id
                JOIN sbom_components sc ON sc.id = f.sbom_component_id
                WHERE {' AND '.join(f_clauses)}
                ORDER BY sb.generated_at DESC""",
            tuple(f_params),
        ).fetchall()
        for r in det_rows:
            sid = str(r["scan_id"] or "")
            if sid and sid in seen_scan_detections:
                continue
            if sid:
                seen_scan_detections.add(sid)
            ts = iso(r["generated_at"]) if r["generated_at"] else ""
            ver = r["application_version"] or sid[:8]
            comp_label = f"{r['comp_name']}@{r['comp_version']}".strip("@")
            items.append(
                {
                    "id": f"det-{sid}-{comp_label}",
                    "organization_id": org_id,
                    "event_type": "VULN_DETECTED",
                    "entity_type": "CVE",
                    "entity_id": clean_cve,
                    "application_id": "",
                    "module_id": "",
                    "application_name": r["application_name"] or "",
                    "module_name": r["module_name"] or "",
                    "scan_id": sid,
                    "actor": "SYSTEM",
                    "previous_status": "",
                    "new_status": "Open",
                    "summary": f"{clean_cve} detected in {comp_label or r['application_name']}",
                    "reason": f"Detected during scan {ver}",
                    "source": "Scan",
                    "metadata": {"scan_version": ver},
                    "created_at": ts,
                }
            )

    items.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return items
