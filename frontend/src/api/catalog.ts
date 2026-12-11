/**
 * Catalog API operations for applications and modules.
 */

import { request } from './http';

export interface CatalogRecord {
  id: string;
  name: string;
  application_id?: string;
  project_id?: string;
}

export interface CatalogPage {
  items: CatalogRecord[];
  next_cursor: string | null;
}

export function listCatalogApplications(
  params?: { q?: string; limit?: number; cursor?: string; signal?: AbortSignal },
): Promise<CatalogPage> {
  const query = new URLSearchParams({ limit: String(params?.limit || 50) });
  if (params?.q) query.set('q', params.q);
  if (params?.cursor) query.set('cursor', params.cursor);
  return request(`/api/v1/catalog/applications?${query.toString()}`, { signal: params?.signal });
}

export function listCatalogModules(
  applicationId: string,
  params?: { q?: string; limit?: number; cursor?: string; signal?: AbortSignal },
): Promise<CatalogPage> {
  const query = new URLSearchParams({ limit: String(params?.limit || 50) });
  if (params?.q) query.set('q', params.q);
  if (params?.cursor) query.set('cursor', params.cursor);
  return request(`/api/v1/catalog/applications/${encodeURIComponent(applicationId)}/modules?${query.toString()}`, {
    signal: params?.signal,
  });
}

export function createCatalogApplication(input: {
  name: string;
  modules?: string[] | { name: string }[];
}): Promise<{ id: string; name: string; modules: CatalogRecord[] }> {
  return request('/api/v1/catalog/applications', {
    method: 'POST',
    body: JSON.stringify({
      name: input.name,
      modules: input.modules || [],
    }),
  });
}

export function createCatalogModule(applicationId: string, name: string): Promise<CatalogRecord> {
  return request(`/api/v1/catalog/applications/${encodeURIComponent(applicationId)}/modules`, {
    method: 'POST',
    body: JSON.stringify({ name }),
  });
}

/** @deprecated Use listCatalogApplications */
export const listCatalogProjects = listCatalogApplications;
/** @deprecated Use listCatalogModules */
export const listCatalogApplicationsForProject = listCatalogModules;
