-- Migration 012: Two-way dependency usage status & version resolution metadata on sbom_components

ALTER TABLE sbom_components
    ADD COLUMN IF NOT EXISTS usage_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    ADD COLUMN IF NOT EXISTS usage_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS declared_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS latest_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS version_source TEXT NOT NULL DEFAULT 'UNKNOWN',
    ADD COLUMN IF NOT EXISTS version_confidence TEXT NOT NULL DEFAULT 'UNKNOWN';

CREATE INDEX IF NOT EXISTS idx_sbom_components_usage_status
    ON sbom_components (sbom_id, usage_status);
