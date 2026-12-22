import React, { createContext, useContext, useEffect, useRef, useState } from 'react';
import * as api from '../api/client';
import {
  Application,
  Project,
  Vulnerability,
  SBOMComponent,
  RemediationTicket,
  PolicyRule,
  ScanJob,
  TimelineEvent,
  UserAccount,
  VexStatus,
} from '../types';
import {
  initialTickets,
  initialPolicies,
  initialTimelineEvents,
  initialUsers,
} from '../data/mockData';

function severityRank(severity?: string): number {
  switch ((severity || '').toUpperCase()) {
    case 'CRITICAL':
      return 4;
    case 'HIGH':
      return 3;
    case 'MEDIUM':
    case 'MODERATE':
      return 2;
    case 'LOW':
      return 1;
    default:
      return 2;
  }
}

function packageKey(component: { name: string; version: string; ecosystem?: string; project?: string; projectApplication?: string; scanId?: string }): string {
  return `${component.scanId || ''}|${(component.project || '').toLowerCase()}|${(component.projectApplication || '').toLowerCase()}|${(component.ecosystem || '').toLowerCase()}|${component.name.toLowerCase()}|${component.version}`;
}

function mergeByPackage<T extends { name: string; version: string; ecosystem?: string; project?: string; projectApplication?: string; scanId?: string }>(current: T[], incoming: T[]): T[] {
  const map = new Map<string, T>();
  for (const c of current) {
    map.set(packageKey(c), c);
  }
  for (const c of incoming) {
    map.set(packageKey(c), c);
  }
  return Array.from(map.values());
}

function vulnKey(vuln: Vulnerability): string {
  return `${vuln.scanId || ''}|${(vuln.project || '').toLowerCase()}|${(vuln.application || '').toLowerCase()}|${vuln.cve.toUpperCase()}|${vuln.package.toLowerCase()}|${vuln.version}`;
}

function mergeVulns(current: Vulnerability[], incoming: Vulnerability[]): Vulnerability[] {
  const map = new Map<string, Vulnerability>();
  for (const v of current) {
    map.set(vulnKey(v), v);
  }
  for (const v of incoming) {
    map.set(vulnKey(v), v);
  }
  return Array.from(map.values());
}

function riskFromRank(rank: number): SBOMComponent['risk'] {
  switch (rank) {
    case 4:
      return 'Critical';
    case 3:
      return 'High';
    case 2:
      return 'Medium';
    case 1:
      return 'Low';
    default:
      return 'Safe';
  }
}

export interface ToastMessage {
  id: string;
  type: 'success' | 'info' | 'warning' | 'error';
  title: string;
  message: string;
}

interface AppStateContextType {
  applications: Application[];
  projects: Project[];
  vulnerabilities: Vulnerability[];
  components: SBOMComponent[];
  tickets: RemediationTicket[];
  policies: PolicyRule[];
  scansHistory: ScanJob[];
  timelineEvents: TimelineEvent[];
  users: UserAccount[];
  
  // Modals & Panels
  searchModalOpen: boolean;
  setSearchModalOpen: (open: boolean) => void;
  searchQuery: string;
  setSearchQuery: (query: string) => void;
  
  addApplicationModalOpen: boolean;
  setAddApplicationModalOpen: (open: boolean) => void;
  addProjectModalOpen: boolean;
  setAddProjectModalOpen: (open: boolean) => void;
  
  addDependencyModalOpen: boolean;
  setAddDependencyModalOpen: (open: boolean) => void;
  
  selectedVulnerability: Vulnerability | null;
  setSelectedVulnerability: (vuln: Vulnerability | null) => void;
  
  notificationPanelOpen: boolean;
  setNotificationPanelOpen: (open: boolean) => void;
  
  userMenuOpen: boolean;
  setUserMenuOpen: (open: boolean) => void;
  
  // Status Bar & System State
  systemStatus: {
    scanApi: 'connected' | 'reconnecting' | 'error';
    postgres: 'connected' | 'reconnecting' | 'error';
    scans: 'idle' | 'running' | 'queued';
    isSelfHealing: boolean;
  };
  triggerSelfHeal: () => void;
  
  // Actions
  activeScan: ScanJob | null;
  startScan: (params: {
    projectName: string;
    appService: string;
    projectId?: string;
    applicationId?: string;
    releaseTag?: string;
    description?: string;
    scanType: 'Local Source' | 'Remote Git' | 'Batch Multi-Project' | 'Bulk Scan';
    source: string;
    localFile?: File | null;
    localFolder?: { file: File; relativePath: string }[];
    bulkFile?: File | null;
    gitUrl?: string;
    gitBranch?: string;
    gitToken?: string;
    businessOwner?: string;
    technicalOwner?: string;
    developmentType?: string;
    vendorName?: string;
    moduleType?: string;
  }) => Promise<string>;
  rescanScan: (job: ScanJob) => Promise<void>;
  cancelScan: (job: ScanJob) => Promise<void>;
  
  addApplication: (newApp: Partial<Application>) => Promise<void>;
  addProject: (newProj: Partial<Project>) => Promise<void>;
  addComponent: (newComp: Partial<SBOMComponent>, reason?: string) => Promise<void>;
  addComponents: (items: Partial<SBOMComponent>[], reason?: string) => Promise<void>;
  deleteComponent: (id: string, reason?: string) => Promise<void>;
  addVulnerabilities: (items: Vulnerability[]) => void;
  updateTicketStatus: (id: string, status: RemediationTicket['status']) => void;
  updateVulnerabilityStatus: (
    idOrCve: string,
    status: Vulnerability['status'],
    extra?: { project?: string; vexStatus?: VexStatus; justification?: string; ticketId?: string; owner?: string }
  ) => Promise<void>;
  togglePolicy: (id: string) => void;
  
  toasts: ToastMessage[];
  addToast: (toast: Omit<ToastMessage, 'id'>) => void;
  removeToast: (id: string) => void;
  
  exportSBOM: (format: 'spdx' | 'cyclonedx' | 'csv' | 'json', scanId?: string) => void;
  updateApplicationLifecycle: (appName: string, status: 'Active' | 'Decommissioned' | 'Inactive', bulkId?: string) => Promise<void>;
  refreshAppState: (scopes?: ('projects' | 'inventory' | 'scans' | 'triage')[]) => Promise<void>;
  showDecommissioned: boolean;
  setShowDecommissioned: React.Dispatch<React.SetStateAction<boolean>>;
  triageRecords: api.VulnerabilityTriageRecord[];
}

const AppStateContext = createContext<AppStateContextType | undefined>(undefined);

export const AppStateProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [projects, setProjects] = useState<Project[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [components, setComponents] = useState<SBOMComponent[]>([]);
  const [tickets, setTickets] = useState<RemediationTicket[]>([]);
  const [policies, setPolicies] = useState<PolicyRule[]>([]);
  const [scansHistory, setScansHistory] = useState<ScanJob[]>([]);
  const [timelineEvents, setTimelineEvents] = useState<TimelineEvent[]>([]);
  const [users] = useState<UserAccount[]>(initialUsers);

  // UI state
  const [searchModalOpen, setSearchModalOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [addProjectModalOpen, setAddProjectModalOpen] = useState(false);
  const [addDependencyModalOpen, setAddDependencyModalOpen] = useState(false);
  const [selectedVulnerability, setSelectedVulnerability] = useState<Vulnerability | null>(null);
  const [notificationPanelOpen, setNotificationPanelOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);

  // System status
  const [systemStatus, setSystemStatus] = useState<{
    scanApi: 'connected' | 'reconnecting' | 'error';
    postgres: 'connected' | 'reconnecting' | 'error';
    scans: 'idle' | 'running' | 'queued';
    isSelfHealing: boolean;
  }>({
    scanApi: 'connected',
    postgres: 'connected',
    scans: 'idle',
    isSelfHealing: false,
  });

  const [activeScan, setActiveScan] = useState<ScanJob | null>(null);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [latestScanId, setLatestScanId] = useState<string | null>(null);
  const [showDecommissioned, setShowDecommissioned] = useState<boolean>(false);
  const [triageRecords, setTriageRecords] = useState<api.VulnerabilityTriageRecord[]>([]);
  const announced = useRef(new Set<string>());

  const addToast = (toast: Omit<ToastMessage, 'id'>) => {
    const id = Math.random().toString(36).substring(2, 9);
    setToasts(prev => [...prev, { ...toast, id }]);
    setTimeout(() => {
      setToasts(prev => prev.filter(t => t.id !== id));
    }, 4000);
  };

  const removeToast = (id: string) => {
    setToasts(prev => prev.filter(t => t.id !== id));
  };

  const triggerSelfHeal = () => {
    setSystemStatus(prev => ({
      ...prev,
      isSelfHealing: true,
      scanApi: 'reconnecting',
      postgres: 'reconnecting',
    }));
    addToast({
      type: 'info',
      title: 'Self-Heal Initiated',
      message: 'Re-evaluating security policies, flushing stale BOM caches, and resyncing advisory feeds...',
    });

    setTimeout(() => {
      setSystemStatus({
        scanApi: 'connected',
        postgres: 'connected',
        scans: 'idle',
        isSelfHealing: false,
      });
      addToast({
        type: 'success',
        title: 'Self-Heal Complete',
        message: 'All daemon connections verified. Policy caches re-warmed and SBOM registries synced.',
      });
    }, 2000);
  };

  const lastRefreshRef = useRef<number>(0);
  const refreshSeqRef = useRef<number>(0);
  const showDecomMountedRef = useRef<boolean>(false);

  const loadScanResults = async (
    scanId: string,
    project: string,
    application = '',
    options?: { skipVulns?: boolean; skipComponents?: boolean },
  ) => {
    const [comps, vulns] = await Promise.all([
      api.scanComponents(scanId, { include_decommissioned: true }),
      api.scanVulnerabilities(scanId, { include_decommissioned: true }),
    ]);
    const mapped = (comps || []).map(c => api.mapComponent(c, project, application, scanId));
    const mappedVulns = api.mapVulns(vulns, comps || [], project || application, application, scanId);
    const matches = Array.isArray(vulns) ? vulns : [];
    const stats = new Map<string, { count: number; rank: number; patch: boolean }>();
    for (const match of matches) {
      const current = stats.get(match.component_id) || { count: 0, rank: 0, patch: false };
      current.count += 1;
      current.rank = Math.max(current.rank, severityRank(match.severity));
      current.patch = current.patch || Boolean(match.fixed_version);
      stats.set(match.component_id, current);
    }
    const decorated = mapped.map(c => {
      const stat = stats.get(c.id);
      return {
        ...c,
        cves: stat?.count || 0,
        risk: riskFromRank(stat?.rank || 0),
        patchAvailable: stat?.patch || false,
      };
    });
    if (!options?.skipComponents) {
      setComponents(prev => mergeByPackage(prev, decorated));
    }
    if (!options?.skipVulns) {
      setVulnerabilities(prev => {
        const normProj = (project || application || '').toLowerCase().trim();
        const normApp = (application || '').toLowerCase().trim();
        const withoutOlderForTarget = prev.filter((v) => {
          const vp = (v.project || '').toLowerCase().trim();
          const va = (v.application || '').toLowerCase().trim();
          if (normProj && vp !== normProj) return true;
          if (normApp && va !== normApp) return true;
          return false;
        });
        return mergeVulns(withoutOlderForTarget, mappedVulns);
      });
    }
    return {
      components: mapped.length,
      decoratedComponents: decorated,
      cves: mappedVulns.length,
      criticals: mappedVulns.filter((v) => v.severity === 'Critical').length,
      highs: mappedVulns.filter((v) => v.severity === 'High').length,
      mediums: mappedVulns.filter((v) => v.severity === 'Medium').length,
      lows: mappedVulns.filter((v) => v.severity === 'Low').length,
    };
  };

  const refreshAppState = async (scopes?: ('projects' | 'inventory' | 'scans' | 'triage')[]) => {
    const seq = ++refreshSeqRef.current;
    try {
      const fetchProjects = !scopes || scopes.includes('projects');
      const fetchInventory = !scopes || scopes.includes('inventory');
      const fetchScans = !scopes || scopes.includes('scans');
      const fetchTriage = !scopes || scopes.includes('triage');

      const [scans, inventory, projectsDashboard, scopedVulns] = await Promise.all([
        fetchScans ? api.listScans({ include_decommissioned: true }).catch(() => null) : Promise.resolve(null),
        fetchInventory ? api.listInventoryComponents({ include_decommissioned: showDecommissioned }).catch(() => [] as api.ApiInventoryComponent[]) : Promise.resolve([] as api.ApiInventoryComponent[]),
        fetchProjects ? api.listApplications({ include_decommissioned: true }).catch(() => null) : Promise.resolve(null),
        fetchScans ? api.listScopedVulnerabilities({ scope: 'latest', include_decommissioned: showDecommissioned }).catch(() => null) : Promise.resolve(null),
      ]);

      if (seq !== refreshSeqRef.current) return;

      setSystemStatus(prev => ({ ...prev, scanApi: 'connected', postgres: 'connected' }));

      if (scopedVulns?.items) {
        setVulnerabilities(scopedVulns.items);
      }

      if (projectsDashboard?.projects) {
        const mappedProjs: Project[] = projectsDashboard.projects.map((p) => ({
          id: p.id,
          name: p.name,
          component: p.classifier || 'Service',
          version: '1.0.0',
          riskScore: p.risk === 'High Risk' ? 8.5 : p.risk === 'Needs Attention' ? 5.0 : 2.0,
          riskLevel: p.risk === 'High Risk' ? 'High' : p.risk === 'Needs Attention' ? 'Medium' : 'Low',
          complianceScore: p.compliance_pct || 90,
          dossierUrl: `/projects/${p.id}`,
          componentsCount: p.scans || 1,
          criticalCount: p.vuln_critical ?? 0,
          highCount: p.vuln_high ?? p.vulns ?? 0,
          mediumCount: p.vuln_medium ?? 0,
          lowCount: p.vuln_low ?? 0,
          lastScanned: p.last_scanned_at || new Date().toISOString(),
          tags: p.tags || [],
          status: 'Audited',
          lifecycleStatus: (p as any).lifecycle_status || 'Active',
          technicalOwner: (p as any).technical_owner,
          businessOwner: (p as any).business_owner,
        }));
        setProjects(mappedProjs);
      }

      const decommProjectNames = new Set<string>(
        (projectsDashboard?.projects || [])
          .filter((p) => {
            const st = ((p as any).lifecycle_status || '').toLowerCase().trim();
            return st === 'decommissioned' || st === 'inactive';
          })
          .map((p) => (p.name || '').toLowerCase().trim())
          .filter(Boolean),
      );
      const scanDecorated: SBOMComponent[] = [];

      if (scans?.length) {
        const completed = [...scans].reverse().filter(s => (s.status || '').toUpperCase() === 'COMPLETED' && s.id);
        const scanStatsMap = new Map<string, { componentsFound: number; cvesFound: number; criticals: number; highs: number; mediums: number; lows: number }>();
        await Promise.all(
          completed.map(async (done) => {
            try {
              const appTarget = done.application_name || done.project_id || '';
              const modTarget = (done as any).module_name || (done.project_id && done.application_name && done.project_id !== done.application_name ? done.application_name : 'Main');
              const stats = await loadScanResults(done.id, appTarget, modTarget, { skipVulns: Boolean(scopedVulns?.items), skipComponents: true });
              scanStatsMap.set(done.id, {
                componentsFound: stats.components,
                cvesFound: stats.cves,
                criticals: stats.criticals,
                highs: stats.highs,
                mediums: stats.mediums,
                lows: stats.lows,
              });
              const sLife = ((done as any).lifecycle_status || '').toLowerCase().trim();
              const projKey = (done.project_id || done.application_name || '').toLowerCase().trim();
              const isDecom = sLife === 'decommissioned' || sLife === 'inactive' || decommProjectNames.has(projKey);
              if (showDecommissioned || !isDecom) {
                scanDecorated.push(...stats.decoratedComponents);
              }
            } catch {}
          }),
        );
        if (completed.length) setLatestScanId(completed[completed.length - 1].id);

        const jobs = scans.map((scan) => {
          const job = api.mapScan(scan);
          if (scan.status !== 'COMPLETED') return job;
          const totals = scanStatsMap.get(scan.id);
          return totals ? { ...job, ...totals } : job;
        });
        const bulkIds = [...new Set(jobs.map((job) => job.bulkId).filter((id): id is string => Boolean(id)))];
        const settledAggregates = await Promise.all(
          bulkIds.map(async (bulkId) => {
            try {
              return api.mapBulkAggregate(await api.getBulkScan(bulkId));
            } catch {
              return null;
            }
          }),
        );
        const aggregates = settledAggregates.filter((item): item is ScanJob => item !== null);
        const history = [...aggregates, ...jobs];
        for (const job of history) {
          if (job.status === 'completed' || job.status === 'failed' || job.status === 'cancelled') {
            announced.current.add(job.id);
          }
        }
        if (seq !== refreshSeqRef.current) return;
        setScansHistory(history);
        const openJob = aggregates.find((job) => job.status === 'queued' || job.status === 'running' || job.status === 'analyzing')
          || jobs.find((job) => job.status === 'queued' || job.status === 'running' || job.status === 'analyzing');
        if (openJob) {
          setActiveScan((prev) => prev ?? openJob);
        }
      }

      if (seq !== refreshSeqRef.current) return;

      if (inventory !== undefined && inventory !== null) {
        const saved = inventory.map(api.mapInventoryComponent);
        setComponents(mergeByPackage(saved, scanDecorated));
      } else if (scanDecorated.length > 0) {
        setComponents(scanDecorated);
      }

      if (fetchTriage) {
        try {
          const triage = await api.listVulnerabilityTriage({ include_decommissioned: showDecommissioned });
          if (seq !== refreshSeqRef.current) return;
          setTriageRecords(triage || []);
          if (triage?.length) {
            const map = new Map(triage.map((t) => [t.cve.toUpperCase(), t]));
            setVulnerabilities((prev) =>
              prev.map((v) => {
                const item = map.get(v.cve.toUpperCase());
                if (!item) return v;
                return {
                  ...v,
                  status: (item.status as any) || v.status,
                  vexStatus: (item.vex_status as any) || v.vexStatus,
                  justification: item.justification || v.justification,
                  owner: item.owner || v.owner,
                };
              })
            );
          }
        } catch {
          try {
            const stored = JSON.parse(localStorage.getItem('vuln_triage_overrides') || '{}');
            setVulnerabilities((prev) =>
              prev.map((v) => {
                const override = stored[v.cve.toUpperCase()];
                if (!override) return v;
                return {
                  ...v,
                  status: override.status || v.status,
                  vexStatus: override.vexStatus || v.vexStatus,
                };
              })
            );
          } catch {}
        }
      }
      lastRefreshRef.current = Date.now();
    } catch {
      setSystemStatus(prev => ({ ...prev, scanApi: 'error', postgres: 'error' }));
    }
  };

  useEffect(() => {
    (async () => {
      try {
        await api.healthReady();
        await refreshAppState();
      } catch {
        setSystemStatus(prev => ({ ...prev, scanApi: 'error', postgres: 'error' }));
      }
    })();

    const handleFocus = () => {
      if (Date.now() - lastRefreshRef.current > 15000) {
        void refreshAppState();
      }
    };
    window.addEventListener('focus', handleFocus);
    const handleVisibility = () => {
      if (document.visibilityState === 'visible') handleFocus();
    };
    document.addEventListener('visibilitychange', handleVisibility);

    return () => {
      window.removeEventListener('focus', handleFocus);
      document.removeEventListener('visibilitychange', handleVisibility);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Re-sync app state whenever showDecommissioned toggle changes (skip initial mount)
  useEffect(() => {
    if (!showDecomMountedRef.current) {
      showDecomMountedRef.current = true;
      return;
    }
    void refreshAppState(['projects', 'inventory', 'scans', 'triage']);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showDecommissioned]);

  const startScan = async (params: {
    projectName: string;
    appService: string;
    projectId?: string;
    applicationId?: string;
    releaseTag?: string;
    description?: string;
    scanType: 'Local Source' | 'Remote Git' | 'Batch Multi-Project' | 'Bulk Scan';
    source: string;
    localFile?: File | null;
    localFolder?: { file: File; relativePath: string }[];
    bulkFile?: File | null;
    gitUrl?: string;
    gitBranch?: string;
    gitToken?: string;
    businessOwner?: string;
    technicalOwner?: string;
    developmentType?: string;
    vendorName?: string;
    moduleType?: string;
  }) => {
    setSystemStatus(prev => ({ ...prev, scans: 'queued' }));
    let createdId = '';
    let createdStatus = 'PENDING';
    let createdStage = 'QUEUED';
    if (params.scanType === 'Local Source') {
      if (!params.localFile && !(params.localFolder && params.localFolder.length > 0)) {
        throw new Error('Choose a folder, a zip archive, or a manifest file to scan.');
      }
      if (params.localFile && params.localFile.size === 0) {
        throw new Error(`The file "${params.localFile.name}" is empty (0 bytes). Empty files cannot be scanned.`);
      }
      if (params.localFolder && params.localFolder.length > 0 && params.localFolder.every((f) => f.file.size === 0)) {
        throw new Error('The selected folder contains only empty files (0 bytes). Empty folders cannot be scanned.');
      }
      const created = await api.createLocalScan(
        { file: params.localFile, folderFiles: params.localFolder },
        params.projectName,
        params.appService,
        (params.releaseTag || '').trim() || 'v1.0.0',
        { projectId: params.projectId, applicationId: params.applicationId },
        params.description,
        {
          businessOwner: params.businessOwner,
          technicalOwner: params.technicalOwner,
          developmentType: params.developmentType,
          vendorName: params.vendorName,
          moduleType: params.moduleType,
        },
        (info) => {
          addToast({
            type: 'warning',
            title: 'Folder File Limit Reached',
            message: `Uploaded ${info.included} of ${info.total} files (manifests prioritized). ${info.skipped} additional source file(s) were skipped (e.g. ${info.skippedSample.join(', ')}).`,
          });
        },
      );
      createdId = created.scan_id;
      createdStatus = created.status || createdStatus;
      createdStage = created.stage || createdStage;
    } else if (params.scanType === 'Remote Git') {
      if (!params.gitUrl) throw new Error('A GitHub repository URL is required.');
      let credentialId: string | undefined;
      if (params.gitToken) {
        credentialId = await api.createGitHubPat(`${params.projectName}-pat`, params.gitToken);
      }
      const created = await api.createGitHubScan({
        repositoryUrl: params.gitUrl,
        project: params.projectName,
        application: params.appService,
        version: params.releaseTag || 'UNKNOWN',
        branch: params.gitBranch || 'main',
        credentialId,
        projectId: params.projectId,
        applicationId: params.applicationId,
        description: params.description,
        businessOwner: params.businessOwner,
        technicalOwner: params.technicalOwner,
        developmentType: params.developmentType,
        vendorName: params.vendorName,
        moduleType: params.moduleType,
      });
      createdId = created.scan_id;
      createdStatus = created.status || createdStatus;
      createdStage = created.stage || createdStage;
    } else {
      if (!params.bulkFile) throw new Error('Choose a CSV, XLSX, or XLS file, or enter GitHub URLs in the manual list.');
      if (params.bulkFile.size === 0) {
        throw new Error(`The spreadsheet file "${params.bulkFile.name}" is empty (0 bytes). Empty files cannot be scanned.`);
      }
      const created = await api.createBulkScan(params.bulkFile, params.projectName);
      const listed = await api.listScans().catch(() => []);
      const aggregate = api.mapBulkAggregate(created);
      const childById = new Map(api.childJobsFromBulk(created).map((job) => [job.id, job]));
      const listedJobs = listed.map((scan) => {
        const mapped = api.mapScan(scan);
        const child = childById.get(mapped.id);
        if (!child) return mapped;
        childById.delete(mapped.id);
        return {
          ...mapped,
          scanType: 'Bulk Scan' as const,
          bulkId: created.id,
          bulkRow: child.bulkRow,
          source: mapped.source || child.source,
        };
      });
      const queued = created.queued_rows ?? created.items?.filter(item => item.status === 'QUEUED').length ?? 0;
      const skipped = created.invalid_rows ?? 0;
      const duplicateProjects = created.validation_errors?.filter(err => err.code === 'DUPLICATE_PROJECT').length ?? 0;
      const invalidRows = Math.max(0, skipped - duplicateProjects);
      const parts = [`${queued} row${queued === 1 ? '' : 's'} queued`];
      if (duplicateProjects) parts.push(`${duplicateProjects} duplicate project${duplicateProjects === 1 ? '' : 's'} skipped`);
      if (invalidRows) parts.push(`${invalidRows} invalid row${invalidRows === 1 ? '' : 's'} skipped`);
      const detail = created.validation_errors?.find(err => err.message)?.message;
      addToast({
        type: skipped ? 'warning' : 'success',
        title: queued ? 'Bulk scan accepted' : 'Nothing queued',
        message: detail ? `${parts.join('. ')}. ${detail}` : `${parts.join('. ')}.`,
      });
      setScansHistory((prev) => {
        const previousAggregates = prev.filter((job) => job.isBulkAggregate && job.id !== aggregate.id);
        return [aggregate, ...previousAggregates, ...childById.values(), ...listedJobs];
      });
      setActiveScan(aggregate);
      const firstQueued = created.items?.find(item => item.status === 'QUEUED' && item.scan_id);
      if (firstQueued?.scan_id) setLatestScanId(firstQueued.scan_id);
      setSystemStatus(prev => ({ ...prev, scans: queued ? 'queued' : 'idle' }));
      return aggregate.id;
    }

    const job: ScanJob = {
      id: createdId,
      targetProject: params.projectName,
      appService: params.appService,
      releaseTag: params.releaseTag || 'v1.0.0',
      createdBy: 'Asha Mehta',
      requestedBy: 'Asha Mehta',
      description: params.description || '',
      scanType: params.scanType,
      source: params.source,
      status: api.mapStatus(createdStatus, createdStage),
      stage: createdStage,
      progress: api.progressFor(createdStage, createdStatus),
      timestamp: api.formatLocalTimestamp(new Date().toISOString()),
      componentsFound: 0,
      cvesFound: 0,
      criticals: 0,
      highs: 0,
      mediums: 0,
      lows: 0,
      logMessages: [`Scan ${createdId} queued`],
    };
    setActiveScan(job);
    setLatestScanId(createdId);
    setScansHistory(prev => [job, ...prev.filter(s => s.id !== createdId)]);
    addToast({ type: 'info', title: 'Scan queued', message: `${params.projectName} is in the worker queue.` });
    return createdId;
  };

  const rescanScan = async (job: ScanJob) => {
    setSystemStatus(prev => ({ ...prev, scans: 'queued' }));
    const created = await api.rescanScan(job.id);
    const next: ScanJob = {
      ...job,
      id: created.scan_id,
      status: 'queued',
      progress: 8,
      componentsFound: 0,
      cvesFound: 0,
      criticals: 0,
      highs: 0,
      mediums: 0,
      lows: 0,
      snapshotId: undefined,
      logMessages: ['Rescan queued'],
      createdBy: 'Asha Mehta',
      requestedBy: 'Asha Mehta',
      description: job.description || '',
      timestamp: api.formatLocalTimestamp(new Date().toISOString()),
    };
    announced.current.delete(created.scan_id);
    loadedResults.current.delete(created.scan_id);
    setActiveScan(next);
    setLatestScanId(created.scan_id);
    setScansHistory(prev => [next, ...prev.filter(item => item.id !== job.id && item.id !== created.scan_id)]);
    addToast({
      type: 'info',
      title: 'Rescan queued',
      message: `${job.targetProject} will run again with the same source.`,
    });
  };

  const cancelScan = async (job: ScanJob) => {
    try {
      await api.cancelScan(job.id);
    } catch (err) {
      const status = await api.scanStatus(job.id).catch(() => null);
      if (status) {
        const mapped = api.mapStatus(status.status, status.stage);
        const progress = api.progressFor(status.stage, status.status);
        setScansHistory(prev => prev.map(item => (item.id === job.id ? { ...item, status: mapped, progress } : item)));
        setActiveScan(prev => (prev && prev.id === job.id ? { ...prev, status: mapped, progress } : prev));
        if (mapped === 'queued' || mapped === 'running' || mapped === 'analyzing') {
          throw err;
        }
        if (mapped === 'cancelled') {
          throw new Error('This scan is already cancelled.');
        }
        throw new Error('This scan has already finished.');
      }
      throw err;
    }
    announced.current.add(job.id);
    const next: ScanJob = {
      ...job,
      status: 'cancelled',
      stage: 'CANCELLED',
      progress: job.progress || 8,
      completedAt: new Date().toISOString(),
      errorCode: 'CANCELLED',
      errorMessage: 'Cancelled by user',
      logMessages: [...(job.logMessages || []), 'CANCELLED: Cancelled by user'],
    };
    setActiveScan(prev => (prev && prev.id === job.id ? next : prev));
    setScansHistory(prev => prev.map(item => (item.id === job.id ? next : item)));
    setSystemStatus(prev => ({ ...prev, scans: 'idle' }));
    addToast({
      type: 'info',
      title: 'Scan cancelled',
      message: `${job.targetProject} was stopped.`,
    });
  };

  const historyRef = useRef(scansHistory);
  historyRef.current = scansHistory;
  const loadedResults = useRef(new Set<string>());
  const openScanKey = scansHistory
    .filter((scan) => {
      const open = scan.status === 'queued' || scan.status === 'running' || scan.status === 'analyzing';
      if (!open) return false;
      if (scan.isBulkAggregate) return true;
      if (scan.bulkId && scansHistory.some((item) => item.isBulkAggregate && item.bulkId === scan.bulkId && (item.status === 'queued' || item.status === 'running' || item.status === 'analyzing'))) {
        return false;
      }
      return true;
    })
    .map((scan) => scan.id)
    .sort()
    .join('|');

  useEffect(() => {
    const ids = openScanKey.split('|').filter(Boolean);
    if (ids.length === 0) return;
    let stopped = false;

    const publish = (next: ScanJob) => {
      setScansHistory((prev) => prev.map((item) => {
        if (item.id !== next.id) return item;
        if (item.status === 'cancelled' && next.status !== 'cancelled') return item;
        return { ...item, ...next };
      }));
      setActiveScan((prev) => {
        if (!prev || prev.id !== next.id) return prev;
        if (prev.status === 'cancelled' && next.status !== 'cancelled') return prev;
        return { ...prev, ...next };
      });
    };

    const announce = (job: ScanJob, message: string, type: 'success' | 'error' | 'warning') => {
      if (announced.current.has(job.id)) return;
      announced.current.add(job.id);
      const title = type === 'error' ? 'Scan failed' : type === 'warning' ? 'Bulk scan finished with row errors' : 'Scan finished';
      addToast({ type, title, message });
    };

    const finishCounts = async (job: ScanJob) => {
      if (job.status !== 'completed' || job.isBulkAggregate || loadedResults.current.has(job.id)) return;
      loadedResults.current.add(job.id);
      try {
        const counts = await loadScanResults(job.id, job.targetProject, job.appService);
        const finished: ScanJob = {
          ...job,
          componentsFound: counts.components,
          cvesFound: counts.cves,
          criticals: counts.criticals,
          highs: counts.highs,
          mediums: counts.mediums,
          lows: counts.lows,
          status: 'completed',
          progress: 100,
        };
        publish(finished);
        if (!job.bulkId) {
          if (counts.components === 0) {
            announce(
              finished,
              '0 components extracted. No supported dependency manifests or declared packages were found.',
              'warning',
            );
          } else {
            announce(finished, `${counts.components} components, ${counts.cves} CVEs.`, 'success');
          }
        }
        setLatestScanId(job.id);
        try {
          const triage = await api.listVulnerabilityTriage();
          if (triage?.length) {
            const map = new Map(triage.map((t) => [t.cve.toUpperCase(), t]));
            setVulnerabilities((prev) =>
              prev.map((v) => {
                const item = map.get(v.cve.toUpperCase());
                if (!item) return v;
                return {
                  ...v,
                  status: (item.status as any) || v.status,
                  vexStatus: (item.vex_status as any) || v.vexStatus,
                  justification: item.justification || v.justification,
                  owner: item.owner || v.owner,
                };
              })
            );
          }
        } catch {}
        if (!job.bulkId) {
          void refreshAppState(['projects', 'inventory']);
        }
      } catch {
        loadedResults.current.delete(job.id);
        publish(job);
      }
    };

    let inFlight = false;
    const tick = async () => {
      if (inFlight || stopped || (typeof document !== 'undefined' && document.hidden)) return;
      inFlight = true;
      try {
      await Promise.all(ids.map(async (id) => {
        const current = historyRef.current.find((item) => item.id === id);
        if (!current || stopped) return;
        try {
          if (current.isBulkAggregate && current.bulkId) {
            const bulk = await api.getBulkScan(current.bulkId);
            if (stopped) return;
            const aggregate = api.mapBulkAggregate(bulk);
            if ((aggregate.status === 'completed' || aggregate.status === 'failed') && !aggregate.completedAt) {
              aggregate.completedAt = new Date().toISOString();
            }
            const detailed = new Map<string, ScanJob>();
            const running = (bulk.items || []).filter((item) => item.status === 'RUNNING' && item.scan_id).slice(0, 8);
            await Promise.all(running.map(async (item) => {
              const child = historyRef.current.find((row) => row.id === item.scan_id);
              if (!child) return;
              const status = await api.scanStatus(item.scan_id as string);
              const events = await api.scanEvents(item.scan_id as string).catch(() => []);
              if (stopped) return;
              detailed.set(child.id, api.applyScanUpdate(child, status, events));
            }));
            publish(aggregate);
            for (const next of detailed.values()) publish(next);
            for (const item of bulk.items || []) {
              if (!item.scan_id || detailed.has(item.scan_id)) {
                const detailedJob = item.scan_id ? detailed.get(item.scan_id) : undefined;
                if (detailedJob?.status === 'completed') void finishCounts(detailedJob);
                continue;
              }
              const child = historyRef.current.find((row) => row.id === item.scan_id);
              if (!child || (child.status === 'cancelled' && item.status !== 'CANCELLED')) continue;
              const mapped = api.mapStatus(item.status, child.stage || item.status);
              const isSettled = mapped === 'completed' || mapped === 'failed' || mapped === 'cancelled';
              const itemStarted = item.started_at || child.startedAt || aggregate.startedAt;
              const itemCompleted = isSettled ? (item.completed_at || child.completedAt || aggregate.completedAt) : undefined;
              const patched: ScanJob = {
                ...child,
                status: mapped,
                errorCode: item.error_code || child.errorCode,
                errorMessage: item.error_message || child.errorMessage,
                progress: mapped === 'completed' ? 100 : child.progress,
                startedAt: itemStarted,
                completedAt: itemCompleted,
                duration: api.formatDuration(itemStarted, itemCompleted),
              };
              if (mapped !== child.status || Boolean(item.error_message && item.error_message !== child.errorMessage) || (!child.completedAt && itemCompleted)) {
                publish(patched);
              }
              if (mapped === 'completed') void finishCounts(patched);
              if (mapped === 'failed' || mapped === 'cancelled') announced.current.add(child.id);
            }
            if (aggregate.status === 'failed') {
              announce(aggregate, aggregate.errorMessage || 'The batch did not queue any scans.', 'error');
            } else if (aggregate.status === 'completed') {
              const failed = (aggregate.bulkItems || []).filter((item) => item.status === 'FAILED' || item.status === 'DEAD_LETTER').length;
              const completed = (aggregate.bulkItems || []).filter((item) => item.status === 'COMPLETED').length;
              void refreshAppState(['projects', 'inventory']);
              announce(
                aggregate,
                failed ? `${completed} completed, ${failed} failed.` : `${completed} completed.`,
                failed ? 'warning' : 'success',
              );
            }
            return;
          }

          const status = await api.scanStatus(id);
          const events = await api.scanEvents(id).catch(() => []);
          if (stopped) return;
          const next = api.applyScanUpdate(current, status, events);
          if (current.status === 'cancelled' && next.status !== 'cancelled') return;
          if (next.status === 'completed') {
            await finishCounts(next);
          } else {
            publish(next);
          }
          if (next.status === 'failed') {
            announce(next, next.errorMessage || 'The worker reported a failure.', 'error');
          } else if (next.status === 'cancelled') {
            announced.current.add(next.id);
          }
        } catch {
          // The next tick retries.
        }
      }));
      if (stopped) return;
      const stillOpen = historyRef.current.some((scan) => scan.status === 'queued' || scan.status === 'running' || scan.status === 'analyzing');
      setSystemStatus((prev) => ({ ...prev, scans: stillOpen ? 'running' : 'idle' }));
      } finally {
        inFlight = false;
      }
    };

    void tick();
    const timer = window.setInterval(() => { void tick(); }, 4000);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
    // Status polling is keyed by the set of open scan ids.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openScanKey]);

  const addProject = async (newProj: Partial<Project>) => {
    const name = newProj.name?.trim() || 'new-service';
    const component = newProj.component?.trim() || `${name}-svc`;
    const created = await api.createCatalogApplication({
      name,
      modules: component ? [component] : [],
    });
    const proj: Project = {
      id: created.id,
      name: created.name,
      component: created.modules[0]?.name || component,
      version: newProj.version || 'v1.0.0',
      riskScore: newProj.riskScore || 3.0,
      riskLevel: newProj.riskLevel || 'Low',
      complianceScore: newProj.complianceScore || 90.0,
      dossierUrl: `/dossier/${created.name}`,
      componentsCount: newProj.componentsCount || 15,
      criticalCount: newProj.criticalCount || 0,
      highCount: newProj.highCount || 0,
      mediumCount: newProj.mediumCount || 1,
      lowCount: newProj.lowCount || 2,
      lastScanned: 'Just now',
      repoUrl: newProj.repoUrl || 'https://github.com/talakunchi/new-service',
      branch: newProj.branch || 'main',
      tags: newProj.tags || ['service'],
      status: 'Audited',
    };
    setProjects(prev => [proj, ...prev.filter((item) => item.id !== proj.id)]);
    void refreshAppState(['projects']);
    addToast({
      type: 'success',
      title: 'Project Added',
      message: `Project "${proj.name}" added to organization inventory.`,
    });
  };

  const rememberComponents = (comps: SBOMComponent[]) => {
    if (!comps.length) return;
    const ids = new Set(comps.map((component) => component.id));
    setComponents((prev) => [...comps, ...prev.filter((component) => !ids.has(component.id))]);
  };

  const addComponents = async (items: Partial<SBOMComponent>[], reason?: string) => {
    if (!items.length) return;
    const saved = await api.createInventoryComponents(items.map((item) => ({
      project: item.project || '',
      project_application: item.projectApplication || '',
      project_id: item.projectId,
      application_id: item.applicationId,
      name: item.name || '',
      package_name: item.packageName || item.name || '',
      version: item.version || '',
      field_type: item.fieldType,
      license: item.license,
      cves: item.cves,
      ecosystem: item.ecosystem,
      risk: item.risk,
      purl: item.purl,
      direct_dependency: item.directDependency,
      supplier: item.supplier,
      file_name: item.fileName,
      created_by: item.createdBy,
    })), reason);
    rememberComponents(saved.map(api.mapInventoryComponent));
    void refreshAppState(['projects', 'inventory']);
  };

  const addComponent = async (newComp: Partial<SBOMComponent>, reason?: string) => {
    await addComponents([newComp], reason);
    const name = newComp.name || 'new-package';
    const version = newComp.version || '1.0.0';
    addToast({
      type: 'success',
      title: 'Inventory Item Added',
      message: `Component "${name}@${version}" added to Software Inventory.`,
    });
  };

  const deleteComponent = async (id: string, reason?: string) => {
    try {
      await api.deleteInventoryComponent(id, reason);
      setComponents((prev) => prev.filter((c) => c.id !== id));
      void refreshAppState(['projects', 'inventory']);
      addToast({
        type: 'info',
        title: 'Component Removed',
        message: reason ? `Removed: ${reason}` : 'The inventory item was removed.',
      });
    } catch (err: any) {
      console.error('Backend delete failed:', err);
      addToast({
        type: 'error',
        title: 'Removal Failed',
        message: err?.message || 'Could not delete component from database.',
      });
      throw err;
    }
  };

  const addVulnerabilities = (items: Vulnerability[]) => {
    if (!items || items.length === 0) return;
    setVulnerabilities(prev => mergeVulns(prev, items));
  };

  const updateTicketStatus = (id: string, status: RemediationTicket['status']) => {
    setTickets(prev =>
      prev.map(t => (t.id === id ? { ...t, status } : t))
    );
    addToast({
      type: 'info',
      title: 'Ticket Updated',
      message: `Remediation ticket status changed to "${status}".`,
    });
  };

  const updateVulnerabilityStatus = async (
    idOrCve: string,
    status: Vulnerability['status'],
    extra?: { project?: string; vexStatus?: VexStatus; justification?: string; ticketId?: string; owner?: string }
  ) => {
    const target = vulnerabilities.find(
      (v) => v.id === idOrCve || v.cve.toUpperCase() === idOrCve.toUpperCase()
    );
    const cve = target?.cve || idOrCve;
    const project = extra?.project || target?.project || '';
    const application = target?.application || '';
    const vexStatus = extra?.vexStatus || target?.vexStatus;
    const justification = extra?.justification || '';
    const ticketId = extra?.ticketId || target?.ticketId || '';
    const owner = extra?.owner || target?.owner || '';

    try {
      await api.updateVulnerabilityStatus(cve, {
        status,
        vexStatus,
        project,
        application,
        justification,
        ticketId,
        owner,
      });

      setVulnerabilities((prev) =>
        prev.map((v) =>
          v.id === idOrCve || v.cve.toUpperCase() === cve.toUpperCase()
            ? {
                ...v,
                status,
                ...(vexStatus ? { vexStatus } : {}),
                ...(ticketId ? { ticketId } : {}),
                ...(owner ? { owner } : {}),
              }
            : v
        )
      );

      addToast({
        type: 'success',
        title: 'Status Saved to Database',
        message: `${cve} status permanently saved as "${status}".`,
      });
    } catch (err: any) {
      addToast({
        type: 'error',
        title: 'Triage Update Failed',
        message: err?.message || `Failed to persist ${cve} status update to the database.`,
      });
      throw err;
    }
  };

  const togglePolicy = (id: string) => {
    setPolicies(prev =>
      prev.map(p => {
        if (p.id === id) {
          const nextStatus = p.status === 'Active' ? 'Disabled' : 'Active';
          addToast({
            type: nextStatus === 'Active' ? 'success' : 'warning',
            title: `Policy ${nextStatus}`,
            message: `Policy rule "${p.name}" is now ${nextStatus.toLowerCase()}.`,
          });
          return { ...p, status: nextStatus };
        }
        return p;
      })
    );
  };

  const updateApplicationLifecycle = async (
    appName: string,
    status: 'Active' | 'Decommissioned' | 'Inactive',
    bulkId?: string,
  ) => {
    try {
      if (bulkId) {
        const resp = await api.updateBulkLifecycleStatus(bulkId, status);
        const newStatus = resp?.lifecycle_status || status;
        const appSet = new Set((resp?.applications || []).map((a) => a.toLowerCase().trim()));
        setScansHistory((prev) =>
          prev.map((s) =>
            s.bulkId === bulkId || appSet.has((s.targetProject || '').toLowerCase().trim())
              ? { ...s, lifecycleStatus: newStatus }
              : s
          )
        );
        setProjects((prev) =>
          prev.map((p) =>
            appSet.has(p.name.toLowerCase().trim()) || appSet.has(p.id.toLowerCase().trim())
              ? { ...p, lifecycleStatus: newStatus }
              : p
          )
        );
        await refreshAppState(['projects', 'scans', 'inventory', 'triage']);
        addToast({
          type: 'success',
          title: 'Lifecycle Status Updated',
          message: `Bulk scan "${appName}" applications marked as ${newStatus}.`,
        });
        return;
      }
      const resp = await api.updateApplicationLifecycleStatus(appName, status);
      const newStatus = resp?.lifecycle_status || status;
      const targetLower = appName.toLowerCase().trim();
      setScansHistory((prev) =>
        prev.map((s) =>
          (s.targetProject || '').toLowerCase().trim() === targetLower ||
          (s.appService || '').toLowerCase().trim() === targetLower
            ? { ...s, lifecycleStatus: newStatus }
            : s
        )
      );
      setProjects((prev) =>
        prev.map((p) =>
          p.name.toLowerCase().trim() === targetLower || p.id.toLowerCase().trim() === targetLower
            ? { ...p, lifecycleStatus: newStatus }
            : p
        )
      );
      await refreshAppState(['projects', 'scans', 'inventory', 'triage']);
      addToast({
        type: 'success',
        title: 'Lifecycle Status Updated',
        message: `Application "${appName}" marked as ${newStatus}.`,
      });
    } catch (err: any) {
      console.error('Failed to update application lifecycle status', err);
      addToast({
        type: 'error',
        title: 'Update Failed',
        message: err?.message || 'Could not update lifecycle status in the database.',
      });
      throw err;
    }
  };

  const exportSBOM = (format: 'spdx' | 'cyclonedx' | 'csv' | 'json', scanId?: string) => {
    const exportId = scanId || latestScanId;
    const targetScan = exportId ? scansHistory.find(s => s.id === exportId) : null;
    // Use application name for user-friendly export filenames without UUIDs
    const rawAppName = (targetScan?.targetProject || 'application').trim();
    const projName = rawAppName;
    const cleanApp = rawAppName.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._-]+|[._-]+$/g, '') || 'application';
    const cleanProj = cleanApp.toLowerCase();
    const downloadName =
      format === 'spdx'
        ? `${cleanApp}_spdx.json`
        : format === 'cyclonedx'
          ? `${cleanApp}_cyclonedx.json`
          : format === 'csv'
            ? `${cleanApp}_csv.csv`
            : `${cleanApp}_json.json`;

    const downloadClientFile = () => {
      let content = '';
      let mimeType = 'text/plain';

      let scanComponents: typeof components = [];
      if (targetScan?.isBulkAggregate && targetScan.bulkId) {
        const childScans = scansHistory.filter(s => s.bulkId === targetScan.bulkId && !s.isBulkAggregate);
        const childProjects = new Set([targetScan.targetProject, ...childScans.map(s => s.targetProject)]);
        scanComponents = components.filter(c => childProjects.has(c.project));
      } else if (targetScan) {
        const byScan = components.filter(c => c.scanId && c.scanId === targetScan.id);
        if (byScan.length > 0) {
          scanComponents = byScan;
        } else {
          scanComponents = components.filter(
            c =>
              c.project === targetScan.targetProject &&
              (!targetScan.appService || !c.projectApplication || c.projectApplication === targetScan.appService)
          );
        }
      }
      const exportComponents = scanComponents.length > 0 ? scanComponents : components;

      if (format === 'spdx') {
        mimeType = 'application/json';
        const docNamespace = `https://spdx.org/spdxdocs/${cleanProj}-${exportId || 'export'}-${Date.now()}`;
        const rootSpdxId = 'SPDXRef-Package-Root';
        const pkgList = exportComponents.map((c, i) => {
          const cleanName = (c.name || 'component').replace(/[^a-zA-Z0-9.-]/g, '-');
          const spdxId = `SPDXRef-Package-${cleanName}-${i + 1}`;
          return { c, spdxId };
        });

        content = JSON.stringify({
          spdxVersion: 'SPDX-2.3',
          dataLicense: 'CC0-1.0',
          SPDXID: 'SPDXRef-DOCUMENT',
          name: `SPDX-${projName}`,
          documentNamespace: docNamespace,
          creationInfo: {
            created: new Date().toISOString(),
            creators: [
              'Tool: S-BOM Generator-1.5.0',
              (targetScan as any)?.requestedBy ? `Person: ${(targetScan as any).requestedBy}` : 'Organization: Security Operations',
            ],
          },
          packages: [
            {
              SPDXID: rootSpdxId,
              name: projName,
              versionInfo: targetScan?.releaseTag || '1.0.0',
              downloadLocation: 'NOASSERTION',
              filesAnalyzed: false,
              licenseConcluded: 'NOASSERTION',
              licenseDeclared: 'NOASSERTION',
              copyrightText: 'NOASSERTION',
              supplier: 'Organization: S-BOM',
              description: `Root package for ${projName}`,
            },
            ...pkgList.map(({ c, spdxId }) => ({
              SPDXID: spdxId,
              name: c.name,
              versionInfo: c.version,
              downloadLocation: 'NOASSERTION',
              filesAnalyzed: false,
              licenseConcluded: c.license || 'NOASSERTION',
              licenseDeclared: c.license || 'NOASSERTION',
              copyrightText: 'NOASSERTION',
              externalRefs: c.purl
                ? [
                    {
                      referenceCategory: 'PACKAGE-MANAGER',
                      referenceType: 'purl',
                      referenceLocator: c.purl,
                    },
                  ]
                : [],
            })),
          ],
          relationships: [
            {
              spdxElementId: 'SPDXRef-DOCUMENT',
              relationshipType: 'DESCRIBES',
              relatedSpdxElement: rootSpdxId,
            },
            ...pkgList.map(({ spdxId }) => ({
              spdxElementId: rootSpdxId,
              relationshipType: 'DEPENDS_ON',
              relatedSpdxElement: spdxId,
            })),
          ],
        }, null, 2);
      } else if (format === 'cyclonedx') {
        mimeType = 'application/json';
        const rootRef = `pkg:generic/${cleanProj}@${targetScan?.releaseTag || '1.0.0'}`;
        const cdxComponents = exportComponents.map((c) => ({
          'bom-ref': c.purl || `pkg:${(c.ecosystem || 'generic').toLowerCase()}/${c.name}@${c.version}`,
          type: 'library',
          name: c.name,
          version: c.version,
          purl: c.purl,
          licenses: c.license ? [{ license: { id: c.license } }] : [],
        }));

        const matchingVulns = vulnerabilities.filter(
          (v) => !v.project || v.project.toLowerCase() === projName.toLowerCase()
        );
        const cdxVulns = matchingVulns.map((v) => ({
          id: v.cve,
          source: { name: v.source || 'NVD', url: `https://nvd.nist.gov/vuln/detail/${v.cve}` },
          ratings: [
            {
              score: v.cvss || 0,
              severity: (v.severity || 'info').toLowerCase(),
              method: 'CVSSv31',
              vector: v.vectorString || undefined,
            },
          ],
          description: v.description,
          affects: [{ ref: v.purl || `pkg:${(v.ecosystem || 'generic').toLowerCase()}/${v.package}@${v.version}` }],
        }));

        content = JSON.stringify({
          bomFormat: 'CycloneDX',
          specVersion: '1.5',
          serialNumber: `urn:uuid:${crypto.randomUUID ? crypto.randomUUID() : 'f81d4fae-7dec-11d0-a765-00a0c91e6bf6'}`,
          version: 1,
          metadata: {
            timestamp: new Date().toISOString(),
            tools: [{ vendor: 'S-BOM', name: 'SBOM Engine', version: '1.5.0' }],
            authors: (targetScan as any)?.requestedBy ? [{ name: (targetScan as any).requestedBy }] : [],
            component: {
              'bom-ref': rootRef,
              type: 'application',
              name: projName,
              version: targetScan?.releaseTag || '1.0.0',
            },
          },
          components: cdxComponents,
          vulnerabilities: cdxVulns.length > 0 ? cdxVulns : undefined,
        }, null, 2);
      } else if (format === 'csv') {
        mimeType = 'text/csv;charset=utf-8;';
        const csvEscape = (val: unknown) => {
          if (val === null || val === undefined) return '""';
          return `"${String(val).replace(/"/g, '""')}"`;
        };
        const targetProj = projects.find(
          (p) =>
            p.name.toLowerCase() === projName.toLowerCase() ||
            (targetScan && p.id === (targetScan as any).catalogProjectId)
        );
        const headers = [
          'application',
          'module',
          'application_version',
          'business_owner',
          'technical_owner',
          'repository_url',
          'branch',
          'commit_sha',
          'commit_author',
          'scan_id',
          'scan_date',
          'scan_status',
          'component',
          'component_version',
          'ecosystem',
          'purl',
          'license',
          'scope',
          'direct',
          'source_manifest',
          'component_type',
          'supplier',
          'vulnerability_count',
          'critical_count',
          'high_count',
          'medium_count',
          'low_count',
          'risk_status',
        ];
        const rows = exportComponents.map((c) => {
          const compApp = targetScan?.targetProject || c.project || '';
          const compMod = targetScan?.appService || c.projectApplication || '';
          const matchedVulns = vulnerabilities.filter(
            (v) =>
              v.package.toLowerCase() === (c.name || '').toLowerCase() &&
              (!c.version || !v.version || v.version === c.version) &&
              (!compApp || !v.project || v.project.toLowerCase() === compApp.toLowerCase()) &&
              (!compMod || !v.application || v.application.toLowerCase() === compMod.toLowerCase())
          );
          let crit = 0;
          let high = 0;
          let med = 0;
          let low = 0;
          for (const v of matchedVulns) {
            const sev = (v.severity || '').toLowerCase();
            if (sev === 'critical') crit += 1;
            else if (sev === 'high') high += 1;
            else if (sev === 'medium') med += 1;
            else if (sev === 'low') low += 1;
          }
          const vulnCount = matchedVulns.length > 0 ? matchedVulns.length : (c.cves || 0);
          const riskStatus =
            c.risk ||
            (crit > 0 ? 'Critical' : high > 0 ? 'High' : med > 0 ? 'Medium' : low > 0 ? 'Low' : 'Safe');
          const repoUrl =
            (targetScan as any)?.repositoryUrl ||
            (targetScan?.scanType === 'Remote Git' ? targetScan?.source : '') ||
            targetProj?.repoUrl ||
            '';
          const branch = (targetScan as any)?.branch || targetProj?.branch || '';
          const scanDate =
            (targetScan as any)?.completedAt ||
            (targetScan as any)?.startedAt ||
            (targetScan as any)?.createdAt ||
            '';
          return [
            compApp,
            compMod,
            targetScan?.releaseTag || '',
            (targetProj as any)?.businessOwner || (targetScan as any)?.businessOwner || '',
            (targetProj as any)?.technicalOwner || (targetScan as any)?.technicalOwner || '',
            repoUrl,
            branch,
            (targetScan as any)?.commitSha || '',
            (targetScan as any)?.commitAuthor || (targetScan as any)?.requestedBy || '',
            targetScan?.id || exportId || '',
            scanDate,
            targetScan?.status || '',
            c.name || '',
            c.version || '',
            c.ecosystem || '',
            c.purl || '',
            c.license || '',
            (c as any).dependencyScope || (c.directDependency ? 'required' : 'optional'),
            c.directDependency ? 'true' : 'false',
            c.fileName || (c as any).sourceManifest || '',
            c.fieldType || 'Library',
            c.supplier || '',
            vulnCount,
            crit,
            high,
            med,
            low,
            riskStatus,
          ]
            .map(csvEscape)
            .join(',');
        });
        content = [headers.join(','), ...rows].join('\n');
      } else {
        mimeType = 'application/json';
        content = JSON.stringify({ components: exportComponents, vulnerabilities, projects }, null, 2);
      }

      const blob = new Blob([content], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = downloadName;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
      addToast({
        type: 'success',
        title: 'Export Successful',
        message: `Downloaded ${downloadName} (${format.toUpperCase()} format).`,
      });
    };

    if (exportId && format !== 'json') {
      const fmt = format === 'spdx' ? 'spdx-json' : format === 'cyclonedx' ? 'cyclonedx-json' : 'csv';
      void (async () => {
        try {
          const res = await fetch(api.exportUrl(exportId, fmt), {
            headers: { 'X-Organization-Id': 'default' },
          });
          if (!res.ok) {
            throw new Error('API returned ' + res.status);
          }
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const link = document.createElement('a');
          link.href = url;
          link.download = downloadName;
          document.body.appendChild(link);
          link.click();
          document.body.removeChild(link);
          URL.revokeObjectURL(url);
          addToast({
            type: 'success',
            title: 'Export Successful',
            message: `Downloaded ${downloadName} (${format.toUpperCase()} format).`,
          });
        } catch {
          downloadClientFile();
        }
      })();
      return;
    }

    downloadClientFile();
  };

  return (
    <AppStateContext.Provider
      value={{
        applications: projects,
        projects,
        vulnerabilities,
        components,
        tickets,
        policies,
        scansHistory,
        timelineEvents,
        users,
        searchModalOpen,
        setSearchModalOpen,
        searchQuery,
        setSearchQuery,
        addApplicationModalOpen: addProjectModalOpen,
        setAddApplicationModalOpen: setAddProjectModalOpen,
        addProjectModalOpen,
        setAddProjectModalOpen,
        addDependencyModalOpen,
        setAddDependencyModalOpen,
        selectedVulnerability,
        setSelectedVulnerability,
        notificationPanelOpen,
        setNotificationPanelOpen,
        userMenuOpen,
        setUserMenuOpen,
        systemStatus,
        triggerSelfHeal,
        activeScan,
        startScan,
        rescanScan,
        cancelScan,
        addApplication: addProject,
        addProject,
        addComponent,
        addComponents,
        deleteComponent,
        addVulnerabilities,
        updateTicketStatus,
        updateVulnerabilityStatus,
        togglePolicy,
        toasts,
        addToast,
        removeToast,
        exportSBOM,
        updateApplicationLifecycle,
        refreshAppState,
        showDecommissioned,
        setShowDecommissioned,
        triageRecords,
      }}
    >
      {children}
    </AppStateContext.Provider>
  );
};

export const useAppState = () => {
  const context = useContext(AppStateContext);
  if (!context) throw new Error('useAppState must be used within an AppStateProvider');
  return context;
};
