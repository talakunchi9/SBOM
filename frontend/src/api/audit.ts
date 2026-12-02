import { BASE, request } from './http';

export interface ApiAuditLogItem {
  id: string;
  organization_id: string;
  event_type: string;
  entity_type: string;
  entity_id: string;
  application_id: string;
  module_id: string;
  application_name: string;
  module_name: string;
  scan_id: string;
  actor: string;
  previous_status: string;
  new_status: string;
  summary: string;
  reason: string;
  source: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ApiAuditLogResponse {
  items: ApiAuditLogItem[];
  total: number;
  page: number;
  page_size: number;
}

export interface AuditLogQueryParams {
  event_type?: string;
  application?: string;
  module?: string;
  actor?: string;
  date_from?: string;
  date_to?: string;
  q?: string;
  page?: number;
  limit?: number;
}

function buildAuditQuery(params: AuditLogQueryParams = {}): URLSearchParams {
  const qs = new URLSearchParams();
  if (params.event_type && params.event_type !== 'All') qs.set('event_type', params.event_type);
  if (params.application && params.application !== 'All') qs.set('application', params.application);
  if (params.module && params.module !== 'All') qs.set('module', params.module);
  if (params.actor && params.actor !== 'All') qs.set('actor', params.actor);
  if (params.date_from) qs.set('date_from', params.date_from);
  if (params.date_to) qs.set('date_to', params.date_to);
  if (params.q?.trim()) qs.set('q', params.q.trim());
  if (params.page) qs.set('page', String(params.page));
  if (params.limit) qs.set('limit', String(params.limit));
  return qs;
}

export function listAuditLogs(params: AuditLogQueryParams = {}): Promise<ApiAuditLogResponse> {
  const qs = buildAuditQuery(params);
  const query = qs.toString() ? `?${qs.toString()}` : '';
  return request<ApiAuditLogResponse>(`/api/v1/audit-log${query}`);
}

export async function downloadAuditLogsCsv(params: AuditLogQueryParams = {}): Promise<void> {
  const qs = buildAuditQuery(params);
  qs.set('format', 'csv');
  const res = await fetch(`${BASE}/api/v1/audit-log?${qs.toString()}`, {
    headers: { 'X-Organization-Id': 'default' },
  });
  if (!res.ok) {
    throw new Error(`CSV export failed (${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'sbom_audit_logs.csv';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
