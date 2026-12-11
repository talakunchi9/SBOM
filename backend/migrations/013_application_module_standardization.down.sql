-- Rollback Migration 013: Restore project_id / application_id legacy column names on scans, sboms, vulnerability_triage

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'vulnerability_triage' AND column_name = 'module_name'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'vulnerability_triage' AND column_name = 'project_name'
  ) THEN
    ALTER TABLE vulnerability_triage DROP CONSTRAINT IF EXISTS vulnerability_triage_org_vuln_app_mod_key;
    ALTER TABLE vulnerability_triage ADD COLUMN project_name TEXT NOT NULL DEFAULT '';
    UPDATE vulnerability_triage SET project_name = application_name, application_name = module_name;
    ALTER TABLE vulnerability_triage
      ADD CONSTRAINT vulnerability_triage_organization_id_vulnerability_key_proj_key
      UNIQUE (organization_id, vulnerability_key, project_name, application_name);
  END IF;
END $$;

DROP INDEX IF EXISTS idx_sboms_application_module;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'sboms' AND column_name = 'module_id'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'sboms' AND column_name = 'project_id'
  ) THEN
    ALTER TABLE sboms DROP CONSTRAINT IF EXISTS fk_sboms_catalog_application;
    ALTER TABLE sboms DROP CONSTRAINT IF EXISTS fk_sboms_catalog_module;
    ALTER TABLE sboms DROP COLUMN IF EXISTS application_name;
    ALTER TABLE sboms DROP COLUMN IF EXISTS module_name;
    ALTER TABLE sboms RENAME COLUMN application_id TO project_id;
    ALTER TABLE sboms RENAME COLUMN catalog_application_id TO catalog_project_id;
    ALTER TABLE sboms RENAME COLUMN module_id TO application_id;
    ALTER TABLE sboms RENAME COLUMN catalog_module_id TO catalog_application_id;
    ALTER TABLE sboms
      ADD CONSTRAINT fk_sboms_catalog_project
      FOREIGN KEY (catalog_project_id, organization_id)
      REFERENCES applications(id, organization_id) ON DELETE RESTRICT;
    ALTER TABLE sboms
      ADD CONSTRAINT fk_sboms_catalog_application
      FOREIGN KEY (catalog_application_id, catalog_project_id, organization_id)
      REFERENCES modules(id, application_id, organization_id) ON DELETE RESTRICT;
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'scans' AND column_name = 'module_id'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'scans' AND column_name = 'project_id'
  ) THEN
    ALTER TABLE scans DROP CONSTRAINT IF EXISTS fk_scans_catalog_application;
    ALTER TABLE scans DROP CONSTRAINT IF EXISTS fk_scans_catalog_module;
    ALTER TABLE scans DROP COLUMN IF EXISTS application_name;
    ALTER TABLE scans RENAME COLUMN application_id TO project_id;
    ALTER TABLE scans RENAME COLUMN catalog_application_id TO catalog_project_id;
    ALTER TABLE scans RENAME COLUMN module_id TO application_id;
    ALTER TABLE scans RENAME COLUMN module_name TO application_name;
    ALTER TABLE scans RENAME COLUMN catalog_module_id TO catalog_application_id;
    ALTER TABLE scans
      ADD CONSTRAINT fk_scans_catalog_project
      FOREIGN KEY (catalog_project_id, organization_id)
      REFERENCES applications(id, organization_id) ON DELETE RESTRICT;
    ALTER TABLE scans
      ADD CONSTRAINT fk_scans_catalog_application
      FOREIGN KEY (catalog_application_id, catalog_project_id, organization_id)
      REFERENCES modules(id, application_id, organization_id) ON DELETE RESTRICT;
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_applications_organization')
     AND NOT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_projects_organization') THEN
    ALTER INDEX idx_applications_organization RENAME TO idx_projects_organization;
  END IF;
END $$;
