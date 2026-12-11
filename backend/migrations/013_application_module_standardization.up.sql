-- Migration 013: Complete Project->Application & Application->Module Standardization
-- Standardizes scans, sboms, vulnerability_triage, and constraint/index names
-- so application_id/application_name ALWAYS mean parent Application and
-- module_id/module_name ALWAYS mean child Module.

-- ----------------------------------------------------------------------------
-- 1. Standardize scans table (swap application_id->module_id BEFORE project_id->application_id)
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'scans' AND column_name = 'project_id'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'scans' AND column_name = 'module_id'
  ) THEN
    ALTER TABLE scans DROP CONSTRAINT IF EXISTS fk_scans_catalog_project;
    ALTER TABLE scans DROP CONSTRAINT IF EXISTS fk_scans_catalog_application;

    ALTER TABLE scans RENAME COLUMN application_id TO module_id;
    ALTER TABLE scans RENAME COLUMN application_name TO module_name;
    ALTER TABLE scans RENAME COLUMN catalog_application_id TO catalog_module_id;
    ALTER TABLE scans RENAME COLUMN project_id TO application_id;
    ALTER TABLE scans RENAME COLUMN catalog_project_id TO catalog_application_id;
  END IF;
END $$;

ALTER TABLE scans ADD COLUMN IF NOT EXISTS application_name TEXT NOT NULL DEFAULT '';

UPDATE scans s
SET application_name = COALESCE(
  NULLIF((SELECT a.name FROM applications a WHERE a.id = s.catalog_application_id LIMIT 1), ''),
  NULLIF(s.application_id, ''),
  ''
)
WHERE COALESCE(s.application_name, '') = '';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.table_constraints
    WHERE constraint_schema = 'public' AND table_name = 'scans' AND constraint_name = 'fk_scans_catalog_application'
  ) THEN
    ALTER TABLE scans
      ADD CONSTRAINT fk_scans_catalog_application
      FOREIGN KEY (catalog_application_id, organization_id)
      REFERENCES applications(id, organization_id)
      ON DELETE RESTRICT;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM information_schema.table_constraints
    WHERE constraint_schema = 'public' AND table_name = 'scans' AND constraint_name = 'fk_scans_catalog_module'
  ) THEN
    ALTER TABLE scans
      ADD CONSTRAINT fk_scans_catalog_module
      FOREIGN KEY (catalog_module_id, catalog_application_id, organization_id)
      REFERENCES modules(id, application_id, organization_id)
      ON DELETE RESTRICT;
  END IF;
END $$;

-- ----------------------------------------------------------------------------
-- 2. Standardize sboms table (swap application_id->module_id BEFORE project_id->application_id)
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'sboms' AND column_name = 'project_id'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'sboms' AND column_name = 'module_id'
  ) THEN
    ALTER TABLE sboms DROP CONSTRAINT IF EXISTS fk_sboms_catalog_project;
    ALTER TABLE sboms DROP CONSTRAINT IF EXISTS fk_sboms_catalog_application;

    ALTER TABLE sboms RENAME COLUMN application_id TO module_id;
    ALTER TABLE sboms RENAME COLUMN catalog_application_id TO catalog_module_id;
    ALTER TABLE sboms RENAME COLUMN project_id TO application_id;
    ALTER TABLE sboms RENAME COLUMN catalog_project_id TO catalog_application_id;
  END IF;
END $$;

ALTER TABLE sboms ADD COLUMN IF NOT EXISTS application_name TEXT NOT NULL DEFAULT '';
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS module_name TEXT NOT NULL DEFAULT '';

UPDATE sboms b
SET application_name = COALESCE(
      NULLIF((SELECT a.name FROM applications a WHERE a.id = b.catalog_application_id LIMIT 1), ''),
      NULLIF(b.application_id, ''),
      ''
    ),
    module_name = COALESCE(
      NULLIF((SELECT m.name FROM modules m WHERE m.id = b.catalog_module_id LIMIT 1), ''),
      NULLIF(b.module_id, ''),
      ''
    )
WHERE COALESCE(b.application_name, '') = '' OR COALESCE(b.module_name, '') = '';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.table_constraints
    WHERE constraint_schema = 'public' AND table_name = 'sboms' AND constraint_name = 'fk_sboms_catalog_application'
  ) THEN
    ALTER TABLE sboms
      ADD CONSTRAINT fk_sboms_catalog_application
      FOREIGN KEY (catalog_application_id, organization_id)
      REFERENCES applications(id, organization_id)
      ON DELETE RESTRICT;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM information_schema.table_constraints
    WHERE constraint_schema = 'public' AND table_name = 'sboms' AND constraint_name = 'fk_sboms_catalog_module'
  ) THEN
    ALTER TABLE sboms
      ADD CONSTRAINT fk_sboms_catalog_module
      FOREIGN KEY (catalog_module_id, catalog_application_id, organization_id)
      REFERENCES modules(id, application_id, organization_id)
      ON DELETE RESTRICT;
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_sboms_application_module
  ON sboms (application_id, module_id, generated_at DESC);

-- ----------------------------------------------------------------------------
-- 3. Standardize vulnerability_triage (project_name->application_name, application_name->module_name)
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'vulnerability_triage' AND column_name = 'project_name'
  ) THEN
    UPDATE vulnerability_triage
    SET module_name = application_name
    WHERE COALESCE(module_name, '') = '' AND COALESCE(application_name, '') <> '';

    UPDATE vulnerability_triage
    SET application_name = project_name
    WHERE COALESCE(project_name, '') <> '';

    ALTER TABLE vulnerability_triage DROP CONSTRAINT IF EXISTS vulnerability_triage_organization_id_vulnerability_key_proj_key;

    -- Deduplicate if any rows collapsed onto the same (org, vuln, app, mod)
    DELETE FROM vulnerability_triage t
    USING vulnerability_triage t2
    WHERE t.organization_id = t2.organization_id
      AND t.vulnerability_key = t2.vulnerability_key
      AND t.application_name = t2.application_name
      AND t.module_name = t2.module_name
      AND t.ctid < t2.ctid;

    ALTER TABLE vulnerability_triage DROP COLUMN project_name;
  END IF;
END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.table_constraints
    WHERE constraint_schema = 'public' AND table_name = 'vulnerability_triage'
      AND constraint_name = 'vulnerability_triage_org_vuln_app_mod_key'
  ) THEN
    ALTER TABLE vulnerability_triage
      ADD CONSTRAINT vulnerability_triage_org_vuln_app_mod_key
      UNIQUE (organization_id, vulnerability_key, application_name, module_name);
  END IF;
END $$;

-- ----------------------------------------------------------------------------
-- 4. Clean up legacy constraint / index names on applications & modules
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_projects_organization')
     AND NOT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_applications_organization') THEN
    ALTER INDEX idx_projects_organization RENAME TO idx_applications_organization;
  END IF;
END $$;
