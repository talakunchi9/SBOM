-- Migration 011: Centralized Append-Only Audit Logs Table

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL DEFAULT 'default',
    event_type TEXT NOT NULL,
    entity_type TEXT NOT NULL DEFAULT '',
    entity_id TEXT NOT NULL DEFAULT '',
    application_id TEXT NOT NULL DEFAULT '',
    module_id TEXT NOT NULL DEFAULT '',
    application_name TEXT NOT NULL DEFAULT '',
    module_name TEXT NOT NULL DEFAULT '',
    scan_id TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'SYSTEM',
    previous_status TEXT NOT NULL DEFAULT '',
    new_status TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'System',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created
    ON audit_logs (organization_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_event
    ON audit_logs (organization_id, event_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_entity
    ON audit_logs (organization_id, entity_type, entity_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_app_mod
    ON audit_logs (organization_id, application_name, module_name, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_actor
    ON audit_logs (organization_id, actor, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_scan
    ON audit_logs (organization_id, scan_id);
