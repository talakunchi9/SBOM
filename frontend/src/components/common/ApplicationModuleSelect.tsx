import React, { useEffect, useRef, useState } from 'react';
import { ApiError, createCatalogApplication, createCatalogModule, type CatalogRecord } from '../../api/client';
import { SearchableSelect } from './SearchableSelect';
import { useCatalogApplications, useCatalogModules } from '../../hooks/useCatalogOptions';

export interface ProjectApplicationValue {
  project: CatalogRecord | null;
  application: CatalogRecord | null;
}

export type ApplicationModuleValue = ProjectApplicationValue;

interface ApplicationModuleSelectProps {
  value: ProjectApplicationValue;
  onChange: (next: ProjectApplicationValue) => void;
  required?: boolean;
  variant?: 'scan' | 'form';
  projectLabel?: React.ReactNode;
  applicationLabel?: React.ReactNode;
  projectHint?: string;
  applicationHint?: string;
  className?: string;
  allowCreate?: boolean;
  freeform?: boolean;
}

export const ApplicationModuleSelect: React.FC<ApplicationModuleSelectProps> = ({
  value,
  onChange,
  required = true,
  variant = 'form',
  projectLabel = 'Application Name',
  applicationLabel = 'Module / Service',
  projectHint,
  applicationHint,
  className,
  allowCreate = false,
  freeform = true,
}) => {
  const applications = useCatalogApplications();
  const modules = useCatalogModules(value.project?.id || null);
  const appKey = value.project ? `${value.project.id || ''}:${value.project.name || ''}` : '';
  const lastApp = useRef(appKey);
  const [creatingApp, setCreatingApp] = useState(false);
  const [creatingMod, setCreatingMod] = useState(false);
  const [appError, setAppError] = useState<string | null>(null);
  const [modError, setModError] = useState<string | null>(null);

  useEffect(() => {
    if (lastApp.current === appKey) return;
    const oldKey = lastApp.current;
    lastApp.current = appKey;
    const oldId = oldKey.split(':')[0];
    const newId = appKey.split(':')[0];
    if (oldId && newId && oldId !== newId && value.application) {
      onChange({ project: value.project, application: null });
    }
  }, [onChange, value.application, value.project, appKey]);

  const moduleDisabled = !value.project || !value.project.name?.trim();
  const modulePlaceholder = moduleDisabled
    ? 'Select an Application First'
    : modules.loading
      ? 'Loading modules…'
      : 'Select or type a module';
  const moduleEmpty = modules.error ? modules.error : 'No matching modules found';

  const addApplication = async (name: string) => {
    setCreatingApp(true);
    setAppError(null);
    try {
      const created = await createCatalogApplication({ name });
      applications.reload();
      onChange({ project: { id: created.id, name: created.name }, application: null });
    } catch (error) {
      setAppError(error instanceof ApiError ? error.message : 'Could not add application.');
      throw error;
    } finally {
      setCreatingApp(false);
    }
  };

  const addModule = async (name: string) => {
    if (!value.project?.id) return;
    setCreatingMod(true);
    setModError(null);
    try {
      const created = await createCatalogModule(value.project.id, name);
      modules.reload();
      onChange({
        project: value.project,
        application: {
          id: created.id,
          name: created.name,
          application_id: created.application_id,
          project_id: created.application_id || created.project_id,
        },
      });
    } catch (error) {
      setModError(error instanceof ApiError ? error.message : 'Could not add module.');
      throw error;
    } finally {
      setCreatingMod(false);
    }
  };

  return (
    <>
      <div className={className}>
        <SearchableSelect
          variant={variant}
          label={projectLabel}
          required={required}
          value={value.project}
          options={applications.items}
          loading={applications.loading}
          creating={creatingApp}
          allowCreate={allowCreate}
          freeform={freeform}
          error={appError || applications.error}
          emptyMessage={applications.error || 'No matching applications found'}
          placeholder="Select or type an application name"
          hint={projectHint}
          hasMore={applications.hasMore}
          onLoadMore={applications.loadMore}
          onQueryChange={applications.setQuery}
          onOpen={applications.reload}
          onCreate={allowCreate ? addApplication : undefined}
          onChange={(project) => {
            setAppError(null);
            const isDifferentApp = project?.id && value.project?.id && project.id !== value.project.id;
            onChange({
              project,
              application: isDifferentApp ? null : value.application,
            });
          }}
        />
      </div>
      <div className={className}>
        <SearchableSelect
          variant={variant}
          label={applicationLabel}
          required={required}
          value={value.application}
          options={modules.items}
          loading={modules.loading}
          creating={creatingMod}
          allowCreate={allowCreate}
          freeform={freeform}
          disabled={moduleDisabled}
          error={modError || modules.error}
          emptyMessage={moduleEmpty}
          placeholder={modulePlaceholder}
          disabledPlaceholder={modulePlaceholder}
          hint={applicationHint}
          hasMore={modules.hasMore}
          onLoadMore={modules.loadMore}
          onQueryChange={modules.setQuery}
          onCreate={allowCreate ? addModule : undefined}
          onChange={(application) => {
            setModError(null);
            onChange({ project: value.project, application });
          }}
        />
      </div>
    </>
  );
};

export const ProjectApplicationSelect = ApplicationModuleSelect;
