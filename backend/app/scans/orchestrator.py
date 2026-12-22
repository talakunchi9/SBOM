"""Create a scan row, then run the pipeline when a worker claims the job."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import uuid
from datetime import timedelta
from typing import Any

from app.scanner import pipeline as scanner
from app.audit.service import record_audit
from app.core.config import Config
from app.core.db import finish
from app.credentials.service import Audit, Credentials
from app.core.metrics import METRICS
from app.repositories.store import BomRepo, JobQueue, ScanRepo, iso, utcnow
from app.security.archives import ExtractLimits
from app.sources.workspace import prepare_github, prepare_local
from app.storage.object_store import LocalStore
from app.vulnerabilities.provider import VulnProvider


class RetryableError(Exception):
    pass


class TerminalError(Exception):
    pass


class RescanError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CancelError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class ScanCancelled(Exception):
    pass


class ApplicationDecommissionedError(Exception):
    def __init__(self, message: str = "Application is decommissioned. Mark it Active first.") -> None:
        super().__init__(message)
        self.code = "APPLICATION_DECOMMISSIONED"


class Orchestrator:
    def __init__(self, cfg: Config, scans: ScanRepo, boms: BomRepo, queue: JobQueue, store: LocalStore, creds: Credentials, audit: Audit, vulns: VulnProvider) -> None:
        self.cfg = cfg
        self.scans = scans
        self.boms = boms
        self.queue = queue
        self.store = store
        self.creds = creds
        self.audit = audit
        self.vulns = vulns
        self.limits = ExtractLimits(
            cfg.max_archive_uncompressed,
            cfg.max_archive_entry_bytes,
            cfg.max_files_per_archive,
            cfg.archive_max_compression_ratio,
        )

    def _is_app_decommissioned(self, org: str, target: str) -> bool:
        target = str(target or "").strip()
        if not target or not org:
            return False
        if hasattr(self.scans, "db"):
            with self.scans.db.lock:
                row = self.scans.db.execute(
                    """SELECT lifecycle_status FROM applications
                       WHERE organization_id = ? AND (id = ? OR LOWER(name) = LOWER(?))
                       LIMIT 1""",
                    (org, target, target),
                ).fetchone()
                if row:
                    return str(row[0] or "").strip().lower() == "decommissioned"
        return False

    def create_scan(self, data: dict) -> dict:
        org = data.get("organization_id") or ""
        target_app = data.get("catalog_application_id") or data.get("application_id") or data.get("application_name") or data.get("catalog_project_id") or data.get("project_id") or ""
        if self._is_app_decommissioned(org, target_app):
            raise ApplicationDecommissionedError("Application is decommissioned. Mark it Active first.")
        bom_type = data.get("bom_type") or "SBOM"
        source_type = data["source_type"]
        if bom_type != "SBOM":
            raise RuntimeError(f"unsupported bom_type: {bom_type}")
        if source_type not in ("LOCAL", "GITHUB"):
            raise RuntimeError(f"unsupported source_type: {source_type}")
        key = data.get("idempotency_key") or idempotency_key(data, self.cfg.scanner_name, self.cfg.scanner_version)
        existing = self.scans.find_by_key(key)
        if existing:
            if existing["status"] in ("FAILED", "DEAD_LETTER", "CANCELLED"):
                self.scans.reopen(existing["id"])
                self.queue.requeue_failed(key)
                note = "retrying cancelled scan" if existing["status"] == "CANCELLED" else "retrying failed scan"
                self.scans.record_event(existing["id"], "QUEUED", note)
                existing["status"] = "QUEUED"
                existing["stage"] = "QUEUED"
                existing["error_code"] = ""
                existing["error_message"] = ""
                existing["outcome"] = "reopened"
            else:
                existing["outcome"] = "existing"
            return existing
        now = utcnow()
        app_id_val = data.get("application_id") or data.get("application_name") or data.get("project_id") or ""
        app_name_val = data.get("application_name") or app_id_val
        mod_id_val = data.get("module_id") or data.get("module_name") or ""
        mod_name_val = data.get("module_name") or mod_id_val
        scan = {
            "id": str(uuid.uuid4()),
            "organization_id": data["organization_id"],
            "application_id": app_id_val,
            "application_name": app_name_val,
            "module_id": mod_id_val,
            "module_name": mod_name_val,
            "application_version": data.get("application_version") or "UNKNOWN",
            "version_strategy": data.get("version_strategy") or "VERSION_MANUAL",
            "bom_type": bom_type,
            "source_type": source_type,
            "status": "PENDING",
            "stage": "QUEUED",
            "idempotency_key": key,
            "created_at": now,
            "bulk_scan_id": data.get("bulk_scan_id") or "",
            "bulk_row": data.get("bulk_row") or 0,
            "description": data.get("description") or "",
        }
        self.scans.create_scan(scan)
        self.queue.enqueue(
            {
                "id": str(uuid.uuid4()),
                "scan_id": scan["id"],
                "organization_id": scan["organization_id"],
                "bom_type": bom_type,
                "source_type": source_type,
                "payload": data["source_payload"],
                "created_at": now,
                "next_attempt_at": now,
                "idempotency_key": key,
            }
        )
        self.audit.record("SCAN_CREATED", organization_id=scan["organization_id"], scan_id=scan["id"])
        scan["outcome"] = "created"
        return scan

    def rescan(self, scan: dict) -> dict:
        org = scan.get("organization_id") or ""
        target_app = scan.get("catalog_application_id") or scan.get("application_name") or scan.get("application_id") or ""
        if self._is_app_decommissioned(org, target_app):
            raise RescanError("APPLICATION_DECOMMISSIONED", "Application is decommissioned. Mark it Active first.")
        if scan["status"] not in ("COMPLETED", "FAILED", "DEAD_LETTER", "CANCELLED"):
            raise RescanError("SCAN_NOT_RESCANNABLE", "only completed or failed scans can be rescanned")
        job = self.queue.get_for_scan(scan["id"])
        if job is None:
            raise RescanError("SOURCE_UNAVAILABLE", "the original source for this scan is no longer available")
        if job["status"] == "RUNNING":
            raise RescanError("SCAN_NOT_RESCANNABLE", "this scan is still running")
        self.scans.reset_for_rescan(scan["id"])
        self.queue.requeue(job["id"])
        self.scans.record_event(scan["id"], "QUEUED", "rescan requested")
        self.audit.record("SCAN_RESCANNED", organization_id=scan["organization_id"], scan_id=scan["id"])
        updated = dict(scan)
        updated["status"] = "QUEUED"
        updated["stage"] = "QUEUED"
        updated["error_code"] = ""
        updated["error_message"] = ""
        updated["completed_at"] = None
        updated["started_at"] = None
        updated["snapshot_id"] = ""
        return updated

    def cancel(self, scan: dict) -> dict:
        status = (scan.get("status") or "").upper()
        if status in ("COMPLETED", "FAILED", "DEAD_LETTER", "CANCELLED"):
            raise CancelError("SCAN_NOT_CANCELLABLE", "This scan has already finished.")
        # PENDING and QUEUED have not started. RUNNING has. A missing or
        # already-finished job row must not block either case.
        job = self.queue.get_for_scan(scan["id"])
        self.scans.mark_cancelled(scan["id"])
        if job is not None:
            self.queue.mark_cancelled(job["id"])
        current = self.scans.get_scan(scan["id"])
        if current is None or current["status"] != "CANCELLED":
            raise CancelError("SCAN_NOT_CANCELLABLE", "This scan has already finished.")
        self.scans.record_event(scan["id"], "CANCELLED", "cancelled by user")
        self.audit.record("SCAN_CANCELLED", organization_id=scan["organization_id"], scan_id=scan["id"])
        updated = dict(scan)
        updated["status"] = "CANCELLED"
        updated["stage"] = "CANCELLED"
        updated["error_code"] = "CANCELLED"
        updated["error_message"] = "Cancelled by user"
        return updated

    def execute(self, job: dict) -> None:
        scan = self.scans.get_scan(job["scan_id"])
        if scan is None:
            raise TerminalError("scan missing")
        if scan["status"] == "CANCELLED":
            raise ScanCancelled("scan cancelled")
        self.scans.mark_running(scan["id"])
        try:
            self._stage(scan["id"], "VALIDATING", "starting scan")
            self._stage(scan["id"], "EXTRACTING", "preparing workspace")
            if job["source_type"] == "LOCAL":
                workspace = prepare_local(self.store, "uploads", job["payload"], self.limits, None)
            elif job["source_type"] == "GITHUB":
                workspace = prepare_github(
                    job["payload"],
                    self.cfg.github_api_url,
                    self.cfg.github_timeout_seconds,
                    self.limits,
                    self.cfg.max_archive_uncompressed,
                    self.creds,
                    None,
                )
            else:
                raise TerminalError("unsupported source")
            try:
                self._stage(scan["id"], "DETECTING_MANIFESTS", "scanning workspace")
                snap = scanner.scan_tree(str(workspace.root), self.cfg.scanner_version)
                meta = workspace.metadata
                snap.update(
                    {
                        "organization_id": scan["organization_id"],
                        "application_id": scan["application_id"],
                        "application_name": scan.get("application_name") or scan["application_id"],
                        "module_id": scan["module_id"],
                        "module_name": scan.get("module_name") or scan["module_id"],
                        "scan_id": scan["id"],
                        "bom_type": scan["bom_type"],
                        "application_version": scan["application_version"],
                        "version_strategy": scan["version_strategy"],
                        "repository_url": meta.get("repository_url") or "",
                        "repository_branch": meta.get("repository_branch") or "",
                        "commit_sha": meta.get("commit_sha") or "",
                        "commit_author": meta.get("commit_author") or "",
                        "commit_email": meta.get("commit_email") or "",
                        "commit_message": meta.get("commit_message") or "",
                        "scanner_name": self.cfg.scanner_name,
                        "scanner_version": self.cfg.scanner_version,
                    }
                )
                self._stage(scan["id"], "NORMALIZING", "normalising components")
                scanner.normalize(snap)
                self._stage(scan["id"], "VULN_LOOKUP", "correlating vulnerabilities")
                try:
                    self.vulns.correlate(snap)
                except Exception as exc:
                    self._fail(
                        scan,
                        "VULN_LOOKUP_FAILED",
                        f"Vulnerability lookup failed: {exc}",
                        retryable=True,
                        stage="VULN_LOOKUP",
                    )
                    raise TerminalError(f"Vulnerability lookup failed: {exc}") from exc
                if not (snap.get("raw_metadata") or {}).get("vuln_lookup_completed"):
                    msg = "Vulnerability lookup did not complete"
                    self._fail(scan, "VULN_LOOKUP_FAILED", msg, retryable=True, stage="VULN_LOOKUP")
                    raise TerminalError(msg)
                self._stage(scan["id"], "GENERATING_SBOM", "persisting snapshot")
                try:
                    self.boms.save_snapshot(snap)
                except Exception as exc:
                    raise RetryableError(str(exc)) from exc
            finally:
                workspace.cleanup()
        except ScanCancelled:
            raise
        except RetryableError:
            self._fail(scan, "PERSIST_FAILED", "could not persist snapshot", retryable=True)
            raise
        except TerminalError as exc:
            if "Vulnerability lookup" not in str(exc):
                self._fail(scan, "UNSUPPORTED_SOURCE", str(exc), retryable=False)
            raise
        except Exception as exc:
            code = "SOURCE_PREPARE_FAILED" if "workspace" not in locals() else "SCANNER_FAILED"
            self._fail(scan, code, str(exc), retryable=False)
            raise TerminalError(str(exc)) from exc
        self._ensure_active(scan["id"])
        self.scans.mark_completed(scan["id"], snap["id"])
        current_scan = self.scans.get_scan(scan["id"])
        if current_scan is not None and current_scan.get("status") == "CANCELLED":
            raise ScanCancelled("scan cancelled")
        added = len(snap.get("components") or [])
        skipped = int(snap.get("components_skipped") or 0)
        new_only = max(0, added - skipped)
        manifests_detected = int((snap.get("raw_metadata") or {}).get("manifests_detected") or 0)
        auto_closed = 0
        try:
            self._record_detected_vulnerabilities(scan, snap)
            auto_closed = self._auto_close_remediated_vulnerabilities(scan, snap)
        except Exception as exc:
            logging.getLogger("bom.orchestrator").warning(
                "Post-scan vulnerability audit/auto-close failed for scan %s: %s", scan.get("id"), exc
            )
        close_msg = f", {auto_closed} vulnerabilities auto-closed" if auto_closed > 0 else ""
        if added == 0:
            reason = (
                "no supported dependency manifests or lockfiles found"
                if manifests_detected == 0
                else "manifests found, but 0 dependencies declared"
            )
            self._stage(scan["id"], "COMPLETED", f"scan complete, 0 components ({reason})")
        elif skipped:
            self._stage(
                scan["id"],
                "COMPLETED",
                f"scan complete, {added} components ({new_only} new, {skipped} existing versions){close_msg}",
            )
        else:
            self._stage(scan["id"], "COMPLETED", f"scan complete, {added} components{close_msg}")
        self.audit.record(
            "SCAN_COMPLETED",
            organization_id=scan["organization_id"],
            scan_id=scan["id"],
            metadata={
                "application_id": scan.get("application_id") or "",
                "application_name": scan.get("application_name") or scan.get("application_id") or "",
                "module_name": scan.get("module_name") or scan.get("module_id") or "",
                "components": added,
                "manifests_detected": manifests_detected,
                "existing_versions": skipped,
                "auto_closed": auto_closed,
                "summary": f"Scan completed for {scan.get('application_name') or scan.get('application_id') or ''} / {scan.get('module_name') or scan.get('module_id') or ''} ({added} components, {auto_closed} auto-closed)",
            },
        )
        METRICS.add("components_discovered", len(snap.get("components") or []))

    def _record_detected_vulnerabilities(self, scan: dict[str, Any], snap: dict[str, Any]) -> None:
        raw_meta = snap.get("raw_metadata") or {}
        if not raw_meta.get("vuln_lookup_completed"):
            return
        db = self.boms.db
        org_id = scan.get("organization_id") or "default"
        has_mod = bool(scan.get("module_id") or scan.get("module_name"))
        if scan.get("project_id") and not has_mod:
            app_name = scan.get("project_id") or ""
            mod_name = scan.get("application_name") or scan.get("application_id") or ""
        else:
            app_name = scan.get("application_name") or scan.get("application_id") or ""
            mod_name = scan.get("module_name") or scan.get("module_id") or ""
        scan_id = scan.get("id") or ""
        ver = scan.get("application_version") or ""
        comp_by_id = {str(c.get("id") or ""): c for c in (snap.get("components") or [])}

        seen_cves: set[str] = set()
        for m in raw_meta.get("vulnerability_matches") or []:
            if not isinstance(m, dict):
                continue
            cve = str(m.get("vulnerability_id") or "").strip().upper()
            if not cve or cve in seen_cves:
                continue
            seen_cves.add(cve)
            # Avoid duplicate VULN_DETECTED for the same scan_id + cve
            existing_det = db.execute(
                """SELECT 1 FROM audit_logs
                   WHERE organization_id = ? AND event_type = 'VULN_DETECTED'
                     AND entity_type = 'CVE' AND UPPER(entity_id) = ? AND scan_id = ?
                   LIMIT 1""",
                (org_id, cve, scan_id),
            ).fetchone()
            if existing_det:
                continue
            comp = comp_by_id.get(str(m.get("component_id") or ""), {})
            comp_label = f"{comp.get('name') or ''}@{comp.get('version') or ''}".strip("@")
            record_audit(
                db,
                org_id=org_id,
                event_type="VULN_DETECTED",
                entity_type="CVE",
                entity_id=cve,
                application_name=app_name,
                module_name=mod_name,
                scan_id=scan_id,
                actor="SYSTEM",
                previous_status="",
                new_status="Open",
                summary=f"{cve} detected in {comp_label or app_name}",
                reason=f"Detected during scan {ver or scan_id[:8]}",
                source="Scan",
                metadata={
                    "package": comp.get("name") or "",
                    "version": comp.get("version") or "",
                    "severity": m.get("severity") or "MEDIUM",
                    "scan_version": ver,
                },
            )


    def _auto_close_remediated_vulnerabilities(self, scan: dict[str, Any], snap: dict[str, Any]) -> int:
        raw_meta = snap.get("raw_metadata") or {}
        if raw_meta.get("vuln_lookup_completed") is False:
            return 0
        if "vuln_lookup_completed" not in raw_meta and not isinstance(raw_meta.get("vulnerability_matches"), list):
            return 0
        db = self.boms.db
        org_id = scan.get("organization_id") or "default"
        has_mod = bool(scan.get("module_id") or scan.get("module_name"))
        if scan.get("project_id") and not has_mod:
            app_name = scan.get("project_id") or ""
            mod_name = scan.get("application_name") or scan.get("application_id") or ""
        else:
            app_name = scan.get("application_name") or scan.get("application_id") or ""
            mod_name = scan.get("module_name") or scan.get("module_id") or ""
        if not app_name:
            return 0

        scan_meta = db.execute(
            "SELECT catalog_application_id, catalog_module_id FROM scans WHERE id = ?",
            (scan["id"],),
        ).fetchone()
        cat_app_id = str(scan_meta["catalog_application_id"] or "").strip() if scan_meta else ""
        cat_mod_id = str(scan_meta["catalog_module_id"] or "").strip() if scan_meta else ""

        app_clause = (
            "(s.catalog_application_id = ? OR LOWER(s.application_name) = LOWER(?) OR LOWER(s.application_id) = LOWER(?))"
            if cat_app_id
            else "(LOWER(s.application_name) = LOWER(?) OR LOWER(s.application_id) = LOWER(?))"
        )
        app_params: list[Any] = [cat_app_id, app_name, app_name] if cat_app_id else [app_name, app_name]

        if cat_mod_id:
            mod_clause = "(s.catalog_module_id = ? OR LOWER(s.module_name) = LOWER(?) OR LOWER(s.module_id) = LOWER(?))"
            mod_params: list[Any] = [cat_mod_id, mod_name, mod_name]
        elif mod_name:
            mod_clause = "(LOWER(s.module_name) = LOWER(?) OR LOWER(s.module_id) = LOWER(?))"
            mod_params = [mod_name, mod_name]
        else:
            mod_clause = "1=1"
            mod_params = []

        prior_row = db.execute(
            f"""SELECT s.id AS sbom_id, s.scan_id,
                       COALESCE(NULLIF(s.application_name, ''), s.application_id) AS prior_app_name,
                       COALESCE(NULLIF(s.module_name, ''), s.module_id) AS prior_mod_name
                FROM sboms s
                JOIN scans sc ON sc.id = s.scan_id
                WHERE s.organization_id = ?
                  AND {app_clause}
                  AND {mod_clause}
                  AND LOWER(sc.scan_status) = 'completed'
                  AND s.id != ?
                ORDER BY s.generated_at DESC
                LIMIT 1""",
            (org_id, *app_params, *mod_params, snap["id"]),
        ).fetchone()

        if not prior_row:
            return 0

        prior_sbom_id = prior_row["sbom_id"]
        prior_app_name = prior_row["prior_app_name"] or app_name
        prior_mod_name = prior_row["prior_mod_name"] or mod_name

        curr_findings = db.execute(
            """SELECT DISTINCT UPPER(v.vulnerability_key) AS vuln_key
               FROM findings f
               JOIN vulnerabilities v ON v.id = f.vulnerability_id
               WHERE f.sbom_id = ?""",
            (snap["id"],),
        ).fetchall()
        curr_keys = {row["vuln_key"] for row in curr_findings}

        prev_findings = db.execute(
            """SELECT DISTINCT f.id AS finding_id, UPPER(v.vulnerability_key) AS vuln_key,
                               sc.name AS comp_name, sc.version AS comp_version
               FROM findings f
               JOIN vulnerabilities v ON v.id = f.vulnerability_id
               JOIN sbom_components sc ON sc.id = f.sbom_component_id
               LEFT JOIN vulnerability_triage t
                 ON UPPER(t.vulnerability_key) = UPPER(v.vulnerability_key)
                AND t.organization_id = ?
                AND (LOWER(t.application_name) = LOWER(?) OR LOWER(t.application_name) = LOWER(?) OR t.application_name = '')
                AND (LOWER(t.module_name) = LOWER(?) OR LOWER(t.module_name) = LOWER(?) OR t.module_name = '')
               WHERE f.sbom_id = ?
                 AND LOWER(COALESCE(t.status, f.status, 'Open')) = 'open'""",
            (org_id, app_name, prior_app_name, mod_name, prior_mod_name, prior_sbom_id),
        ).fetchall()

        closed_count = 0
        seen_closed_cves: set[str] = set()
        try:
            with db.lock:
                for row in prev_findings:
                    vuln_key = row["vuln_key"]
                    if vuln_key in curr_keys or vuln_key in seen_closed_cves:
                        continue
                    seen_closed_cves.add(vuln_key)

                    closed_count += 1
                    justification = f"Auto-closed: remediated in scan {scan['id']} ({row['comp_name']} resolved)"
                    triage_id = str(uuid.uuid4())

                    db.execute(
                        """INSERT INTO vulnerability_triage (
                             id, organization_id, vulnerability_key, application_name, module_name,
                             status, vex_status, justification, owner, updated_at
                           ) VALUES (?, ?, ?, ?, ?, 'Fixed', 'fixed', ?, 'SYSTEM', CURRENT_TIMESTAMP)
                           ON CONFLICT (organization_id, vulnerability_key, application_name, module_name)
                           DO UPDATE SET
                             status = 'Fixed',
                             vex_status = 'fixed',
                             justification = EXCLUDED.justification,
                             owner = 'SYSTEM',
                             updated_at = CURRENT_TIMESTAMP
                           WHERE LOWER(vulnerability_triage.status) = 'open'""",
                        (triage_id, org_id, vuln_key, app_name, mod_name, justification),
                    )

                    # Update ALL prior open findings for this CVE in the same application+module
                    db.execute(
                        f"""UPDATE findings SET status = 'Fixed', vex_status = 'fixed', updated_at = CURRENT_TIMESTAMP
                           WHERE vulnerability_id IN (SELECT id FROM vulnerabilities WHERE UPPER(vulnerability_key) = ?)
                             AND LOWER(COALESCE(status, 'Open')) = 'open'
                             AND sbom_id IN (
                               SELECT s.id FROM sboms s
                               WHERE s.organization_id = ? AND {app_clause} AND {mod_clause}
                             )""",
                        (vuln_key, org_id, *app_params, *mod_params),
                    )

                    db.execute(
                        """INSERT INTO inventory_change_log (
                             id, organization_id, application_id, module_id, component_name, component_version,
                             action, reason, changed_by, created_at
                           ) VALUES (?, ?, ?, ?, ?, ?, 'AUTO_SCAN_CLOSE', ?, 'SYSTEM', CURRENT_TIMESTAMP)""",
                        (str(uuid.uuid4()), org_id, app_name, mod_name, row["comp_name"], row["comp_version"], justification),
                    )

                    record_audit(
                        db,
                        org_id=org_id,
                        event_type="VULN_AUTO_CLOSED",
                        entity_type="CVE",
                        entity_id=vuln_key,
                        application_name=app_name,
                        module_name=mod_name,
                        scan_id=scan["id"],
                        actor="SYSTEM",
                        previous_status="Open",
                        new_status="Fixed",
                        summary=f"{vuln_key} automatically marked Fixed after rescan",
                        reason=justification,
                        source="Rescan",
                        metadata={
                            "component": row["comp_name"],
                            "version": row["comp_version"],
                            "prior_scan_id": prior_row["scan_id"],
                        },
                        commit=False,
                    )

                finish(db)
        except Exception:
            try:
                db.raw.rollback()
            except Exception:
                pass
            raise
        return closed_count

    def _ensure_active(self, scan_id: str) -> None:
        current = self.scans.get_scan(scan_id)
        if current is None or current["status"] == "CANCELLED":
            raise ScanCancelled("scan cancelled")

    def _stage(self, scan_id: str, stage: str, message: str) -> None:
        self._ensure_active(scan_id)
        self.scans.record_event(scan_id, stage, message)
        self.scans.set_stage(scan_id, stage)

    def _fail(self, scan: dict, code: str, message: str, retryable: bool, stage: str = "FAILED") -> None:
        self._ensure_active(scan["id"])
        self._stage(scan["id"], stage, f"{code}: {message}")
        self.scans.mark_failed(scan["id"], code, message, stage=stage)
        self.audit.record("SCAN_FAILED", organization_id=scan["organization_id"], scan_id=scan["id"], metadata={"code": code, "message": message, "stage": stage})


def idempotency_key(data: dict, scanner_name: str, scanner_version: str) -> str:
    payload = data.get("source_payload") or {}
    parts = [
        data.get("organization_id") or "",
        data.get("application_id") or data.get("application_name") or data.get("project_id") or "",
        data.get("module_id") or data.get("module_name") or "",
        data.get("bom_type") or "SBOM",
        data.get("source_type") or "",
        str(payload.get("repository_url") or ""),
        str(payload.get("branch") or ""),
        str(payload.get("commit_sha") or ""),
        str(payload.get("upload_hash") or ""),
        scanner_name,
        scanner_version,
        "",
    ]
    digest = hashlib.sha256()
    digest.update("|".join(parts).encode())
    # Go writes a pipe between fields and does not add one after the last field.
    # "|".join matches that.
    return digest.hexdigest()


def backoff_seconds(attempts: int) -> int:
    if attempts == 1:
        return 5
    if attempts == 2:
        return 30
    delay = int(math.pow(2, attempts))
    return min(delay, 15 * 60)


def next_attempt(attempts: int):
    return utcnow() + timedelta(seconds=backoff_seconds(attempts))


def stable_config_digest(config: dict | None) -> str:
    if not config:
        return ""
    keys = sorted(config)
    return json.dumps({"keys": keys, "data": config}, separators=(",", ":"))
