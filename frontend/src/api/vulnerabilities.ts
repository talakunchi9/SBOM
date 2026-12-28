/**
 * Vulnerabilities management and package occurrences API.
 */

import type { Ecosystem, Severity, Vulnerability } from '../types';
import { request } from './http';

export interface ApiVulnMatch {
  component_id: string;
  vulnerability_id: string;
  source?: string;
  severity?: string;
  cvss_score?: number;
  cvss_vector?: string;
  description?: string;
  fixed_version?: string;
  status?: string;
  vex_status?: string;
}

export interface VulnerabilityTriageRecord {
  cve: string;
  project: string;
  application: string;
  status: string;
  vex_status: string;
  ticket_id?: string;
  owner?: string;
  justification?: string;
  updated_at?: string;
}

export function titleSeverity(s?: string): Severity {
  switch ((s || '').toUpperCase()) {
    case 'CRITICAL':
      return 'Critical';
    case 'HIGH':
      return 'High';
    case 'MEDIUM':
      return 'Medium';
    case 'LOW':
      return 'Low';
    default:
      return 'Medium';
  }
}

export function extractVulnName(desc?: string, fallbackId = ''): string {
  if (!desc || !desc.trim()) return fallbackId;
  const trimmed = desc.trim();
  const firstLine = trimmed.split(/\r?\n+/)[0].trim();
  const sentenceMatch = trimmed.match(/^(.+?[a-zA-Z0-9\)])\.(?:\s+[A-Z]|\s*$)/s);
  if (sentenceMatch && sentenceMatch[1]) {
    const sentence = sentenceMatch[1].trim();
    if (sentence.length >= 10 && sentence.length <= 220) {
      return sentence;
    }
  }
  return firstLine.length <= 160 ? firstLine : firstLine.slice(0, 157).trim() + '...';
}

const ecosystems: Record<string, Ecosystem> = {
  npm: 'npm',
  pypi: 'PyPI',
  maven: 'Maven',
  go: 'Go',
  cargo: 'Cargo',
  rubygems: 'RubyGems',
  nuget: 'NuGet',
  composer: 'Packagist',
  packagist: 'Packagist',
};

export function mapVulns(
  matches: ApiVulnMatch[] | null,
  components: Array<{ id: string; name: string; version: string; ecosystem?: string; purl?: string; direct?: boolean }>,
  project: string,
  application = '',
  scanId = '',
): Vulnerability[] {
  const byId = new Map(components.map((c) => [c.id, c]));
  const rows = Array.isArray(matches) ? matches : [];
  return rows.map((m, i) => {
    const comp = byId.get(m.component_id);
    const desc = m.description || '';
    const cleanName = extractVulnName(desc, m.vulnerability_id);
    const now = new Date();
    const formattedDate = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
    const hash = Math.abs((m.vulnerability_id + project).split('').reduce((acc, char) => ((acc << 5) - acc + char.charCodeAt(0)) | 0, 0));
    const scopeKey = [
      scanId || 'noscan',
      project || 'noproj',
      application || 'noapp',
      m.component_id || comp?.name || 'nocomp',
      comp?.version || '',
    ].join('::');
    return {
      id: `${m.vulnerability_id}::${scopeKey}::${i}`,
      cve: m.vulnerability_id,
      name: cleanName,
      package: comp?.name || m.component_id,
      version: comp?.version || '',
      project,
      application: application || project,
      scanId: scanId || undefined,
      cvss: m.cvss_score || 0,
      epss: 0,
      severity: titleSeverity(m.severity),
      status: (m.status as any) || 'Open',
      fixVersion: m.fixed_version && m.fixed_version !== '*' ? m.fixed_version : '',
      age: 'Just now',
      description: desc || 'Vulnerability detected during software component composition analysis.',
      cwe: 'CWE-20',
      publishedDate: formattedDate,
      vexStatus: (m.vex_status as any) || 'affected',
      vectorString: m.cvss_vector || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      exploitAvailable: false,
      affectedVersions: comp?.version || '',
      ecosystem: ecosystems[comp?.ecosystem || ''] || 'npm',
      purl: comp?.purl || `pkg:${(comp?.ecosystem || 'generic').toLowerCase()}/${comp?.name || m.component_id}@${comp?.version || '0.0.0'}`,
      direct: comp?.direct ?? true,
      dependencyPath: `${project} > ${comp?.name || m.component_id}`,
      source: m.source || 'NVD',
      ticketId: `SEC-${(hash % 9000) + 1000}`,
      firstDetected: `${formattedDate} 10:00 AM`,
      lastDetected: `${formattedDate} 10:00 AM`,
      sbomVersion: 'sbom-1.4.2',
      scanVersion: scanId ? `scan-${scanId.substring(0, 8)}` : 'scan-3.7.1',
      statusChanges: (m.status as any) || 'Open',
      justification: (m as any).justification || '',
      owner: (m as any).owner || '',
      businessOwner: (m as any).business_owner || (m as any).businessOwner || '',
    };
  });
}

export interface ScopedVulnerabilityItem extends ApiVulnMatch {
  scan_id: string;
  snapshot_id: string;
  project: string;
  application: string;
  application_version: string;
  package: string;
  version: string;
  ecosystem: string;
  purl: string;
  direct: boolean;
  completed_at?: string;
}

export interface ScopedVulnerabilitiesResponse {
  scope: string;
  scan_ids: string[];
  total?: number;
  limit?: number | null;
  offset?: number;
  summary: { total: number; critical: number; high: number; medium: number; low: number };
  items: ScopedVulnerabilityItem[];
}

export async function listScopedVulnerabilities(params?: {
  scope?: 'latest' | 'all';
  scanId?: string;
  severity?: string;
  status?: string;
  vexStatus?: string;
  application?: string;
  module?: string;
  q?: string;
  sortBy?: string;
  sortDir?: 'asc' | 'desc';
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
  include_decommissioned?: boolean;
  include_fixed?: boolean;
}): Promise<{ summary: ScopedVulnerabilitiesResponse['summary']; items: Vulnerability[]; scanIds: string[]; total: number }> {
  const query = new URLSearchParams();
  if (params?.scanId && params.scanId !== 'all') query.set('scan_id', params.scanId);
  else query.set('scope', params?.scope || 'latest');
  if (params?.include_decommissioned) query.set('include_decommissioned', 'true');
  if (params?.include_fixed) query.set('include_fixed', 'true');
  if (params?.severity && params.severity !== 'All') query.set('severity', params.severity);
  if (params?.status && params.status !== 'All') query.set('status', params.status);
  if (params?.vexStatus && params.vexStatus !== 'All') query.set('vex_status', params.vexStatus);
  if (params?.application && params.application !== 'all') query.set('application', params.application);
  if (params?.module && params.module !== 'all') query.set('module', params.module);
  if (params?.q && params.q.trim()) query.set('q', params.q.trim());
  if (params?.sortBy) query.set('sort_by', params.sortBy);
  if (params?.sortDir) query.set('sort_dir', params.sortDir);
  if (params?.limit !== undefined && params.limit > 0) query.set('limit', String(params.limit));
  if (params?.offset !== undefined && params.offset > 0) query.set('offset', String(params.offset));
  const data = await request<ScopedVulnerabilitiesResponse>(`/api/v1/vulnerabilities?${query.toString()}`, {
    signal: params?.signal,
  });
  const mapped: Vulnerability[] = [];
  for (const item of data?.items || []) {
    const fakeComp = {
      id: item.component_id,
      name: item.package || item.component_id,
      version: item.version || '',
      ecosystem: item.ecosystem || 'npm',
      purl: item.purl || '',
      direct: item.direct ?? true,
    };
    const [v] = mapVulns([item], [fakeComp], item.project, item.application, item.scan_id);
    if (v) {
      mapped.push(v);
    }
  }
  return {
    summary: data?.summary || { total: mapped.length, critical: 0, high: 0, medium: 0, low: 0 },
    items: mapped,
    scanIds: data?.scan_ids || [],
    total: data?.total ?? mapped.length,
  };
}

export function listVulnerabilityTriage(params?: { signal?: AbortSignal; include_decommissioned?: boolean }): Promise<VulnerabilityTriageRecord[]> {
  const qs = params?.include_decommissioned ? '?include_decommissioned=true' : '';
  return request<VulnerabilityTriageRecord[]>(`/api/v1/vulnerabilities/triage${qs}`, { signal: params?.signal });
}

export interface ApiVulnerabilityHistoryItem {
  id: string;
  event_type: string;
  previous_status: string;
  new_status: string;
  actor: string;
  summary: string;
  reason: string;
  source: string;
  scan_id: string;
  created_at: string;
  metadata?: Record<string, unknown>;
}

export function getVulnerabilityHistory(
  cveId: string,
  params?: { application?: string; module?: string; project?: string },
): Promise<{ cve: string; items: ApiVulnerabilityHistoryItem[]; total: number }> {
  const qs = new URLSearchParams();
  const appVal = params?.module ? params.application : (params?.project || params?.application);
  const modVal = params?.module || (params?.project ? params?.application : undefined);
  if (appVal) qs.set('application', appVal);
  if (modVal) qs.set('module', modVal);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return request(`/api/v1/vulnerabilities/${encodeURIComponent(cveId)}/history${suffix}`);
}

export function updateVulnerabilityStatus(
  cveId: string,
  params: {
    status: string;
    vexStatus?: string;
    application?: string;
    module?: string;
    project?: string;
    ticketId?: string;
    owner?: string;
    justification?: string;
  },
): Promise<{ cve: string; status: string; vex_status?: string; application?: string; project?: string }> {
  return request(`/api/v1/vulnerabilities/${encodeURIComponent(cveId)}/status`, {
    method: 'PATCH',
    body: JSON.stringify(params),
  });
}

export interface PackageOccurrenceUsage {
  application_id: string;
  application_name: string;
  module_id: string;
  module_name: string;
  repository_url: string;
  branch: string;
  package_location: string;
  direct_dependency: boolean;
  scope: string;
  detection_method: string;
  confidence: number;
  version: string;
  purl?: string;
  first_detected_at: string | null;
  last_detected_at: string | null;
  status: string;
}

export interface PackageOccurrencesResponse {
  package_name: string;
  occurrence_count: number;
  applications_count: number;
  modules_count: number;
  usages: PackageOccurrenceUsage[];
}

export async function getPackageOccurrences(name: string, purl?: string): Promise<PackageOccurrencesResponse> {
  const params = new URLSearchParams();
  if (name) params.set('name', name);
  if (purl) params.set('purl', purl);
  return request<PackageOccurrencesResponse>(`/api/v1/packages/occurrences?${params.toString()}`);
}
